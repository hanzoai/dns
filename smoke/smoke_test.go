// Package smoke builds the Hanzo DNS binary the way the Dockerfile does and
// verifies branding, plugins, Dnsfile/Corefile compatibility, standard UDP/TCP
// resolution, and native Pure-PQ ZAP (ML-KEM-1024 + ML-DSA-65) forwarding.
//
// The pod that runs the image (hanzo-inc/universe infra/lan/bare-metal-k3s/04-hanzo-dns.yaml)
// is non-root, read-only and capability-free, and its Corefile names plugins a build can
// leave out. The server blocks below exercise that configuration on loopback ports an
// unprivileged user may bind (with the kubernetes block asserted compiled in).
package smoke

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The Dockerfile and hanzo.yml build with the same tags.
const tags = "grpcnotrace metrics"

// Every plugin the cluster resolver manifest uses plus Hanzo-native plugins.
var manifestPlugins = []string{
	"cache", "errors", "forward", "hanzodns", "health", "hosts", "kubernetes",
	"loop", "prometheus", "ready", "reload", "rewrite", "template", "zap",
}

const corefile = `. {
    errors
    health 127.0.0.1:%[1]d {
        lameduck 5s
    }
    ready 127.0.0.1:%[2]d
    rewrite name exact edge.zt.hanzo.ai zt-ha.hanzo.svc.cluster.local
    hosts {
        192.0.2.19 node-a
        192.0.2.57 node-b
        192.0.2.235 node-c
        198.51.100.7 zt-ha.hanzo.svc.cluster.local
        ttl 60
        fallthrough
    }
    prometheus 127.0.0.1:%[3]d
    cache 300 {
        serve_stale 1h verify 200ms
        prefetch 10
    }
    loop
    reload
    zap zap.hanzo.test zap://127.0.0.1:%[5]d {
        tls %[6]s %[7]s %[8]s
        tls_servername localhost
    }
    forward . %[4]s {
        policy sequential
        health_check 5s
    }
}
zap://.:%[5]d {
    tls %[9]s %[10]s %[8]s
    hosts {
        203.0.113.53 pq.zap.hanzo.test
        ttl 60
    }
}
digitalocean.com ondigitalocean.com digitaloceanspaces.com do-ai.run {
    template ANY ANY {
        rcode NXDOMAIN
    }
}
`

func TestBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "dns")
	build := exec.Command("go", "build", "-tags", tags, "-trimpath", "-ldflags=-s -w", "-o", bin, ".")
	build.Dir = ".."
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	verOut, err := exec.Command(bin, "-version").Output()
	if err != nil {
		t.Fatalf("-version: %v", err)
	}
	verStr := string(verOut)
	if !strings.Contains(verStr, "Hanzo DNS") {
		t.Errorf("-version = %q, want Hanzo DNS branding", verStr)
	}
	if strings.Contains(verStr, "CoreDNS") {
		t.Errorf("-version = %q, must not contain CoreDNS branding", verStr)
	}

	out, err := exec.Command(bin, "-plugins").Output()
	if err != nil {
		t.Fatalf("-plugins: %v", err)
	}
	compiled := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		compiled[strings.TrimSpace(line)] = true
	}
	for _, p := range manifestPlugins {
		if !compiled[p] {
			t.Errorf("plugin %q is not compiled in", p)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	certDir := t.TempDir()
	caPath, srvCert, srvKey, cliCert, cliKey := generateSmokeMLDSA65(t, certDir)

	upstream := serveUpstream(t)
	port, health, ready, metrics, zapPort := freePort(t), freePort(t), freePort(t), freePort(t), freePort(t)
	confDir := t.TempDir()
	conf := filepath.Join(confDir, "Dnsfile")
	cfgText := fmt.Sprintf(corefile, health, ready, metrics, upstream, zapPort, cliCert, cliKey, caPath, srvCert, srvKey)
	if err := os.WriteFile(conf, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	var log bytes.Buffer
	srv := exec.Command(bin, "-conf", conf, "-dns.port", fmt.Sprint(port))
	srv.Stdout, srv.Stderr = &log, &log
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- srv.Wait() }()
	t.Cleanup(func() {
		_ = srv.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("dns output:\n%s", log.String())
		}
	})

	probe := func(p int, path string) (int, string) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", p, path))
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case err := <-exited:
			t.Fatalf("dns exited before it was ready: %v", err)
		default:
		}
		if code, _ := probe(ready, "/ready"); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("dns was not ready in 30s")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The pod's liveness probe: the health listener answers while the server runs.
	if code, body := probe(health, "/health"); code != http.StatusOK || !strings.HasPrefix(body, "OK") {
		t.Errorf("health: %d %q", code, body)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	cases := []struct {
		name, net, qname string
		rcode            int
		a                string
	}{
		{"hosts over udp", "udp", "node-a.", dns.RcodeSuccess, "192.0.2.19"},
		{"hosts over tcp", "tcp", "node-c.", dns.RcodeSuccess, "192.0.2.235"},
		{"rewrite", "udp", "edge.zt.hanzo.ai.", dns.RcodeSuccess, "198.51.100.7"},
		{"forward", "udp", "example.test.", dns.RcodeSuccess, "192.0.2.7"},
		{"pure-pq zap forward to zap server", "udp", "pq.zap.hanzo.test.", dns.RcodeSuccess, "203.0.113.53"},
		{"template", "udp", "api.digitalocean.com.", dns.RcodeNameError, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := new(dns.Msg).SetQuestion(c.qname, dns.TypeA)
			r, _, err := (&dns.Client{Net: c.net, Timeout: 5 * time.Second}).Exchange(q, addr)
			if err != nil {
				t.Fatal(err)
			}
			if r.Rcode != c.rcode {
				t.Fatalf("rcode %s, want %s", dns.RcodeToString[r.Rcode], dns.RcodeToString[c.rcode])
			}
			if c.a == "" {
				return
			}
			if len(r.Answer) != 1 {
				t.Fatalf("answer %v, want one record", r.Answer)
			}
			a, ok := r.Answer[0].(*dns.A)
			if !ok || a.A.String() != c.a || a.Hdr.Name != c.qname {
				t.Fatalf("answer %v, want %s A %s", r.Answer[0], c.qname, c.a)
			}
		})
	}

	// The prometheus listener serves the counters the queries above recorded.
	if _, body := probe(metrics, "/metrics"); !strings.Contains(body, "coredns_dns_requests_total{") {
		t.Errorf("no coredns_dns_requests_total sample in /metrics:\n%s", body)
	}
}

func generateSmokeMLDSA65(t *testing.T, dir string) (caPath, srvCert, srvKey, cliCert, cliKey string) {
	t.Helper()
	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "smoke-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPriv.Public(), caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	issue := func(serial int64, name string, eku x509.ExtKeyUsage) (string, string) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, priv.Public(), caPriv)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		cPath := filepath.Join(dir, name+".crt")
		kPath := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
		return cPath, kPath
	}

	srvCert, srvKey = issue(2, "server", x509.ExtKeyUsageServerAuth)
	cliCert, cliKey = issue(3, "client", x509.ExtKeyUsageClientAuth)
	return caPath, srvCert, srvKey, cliCert, cliKey
}

// serveUpstream answers example.test with 192.0.2.7 and everything else NXDOMAIN, which is
// also what the loop plugin's probe needs to see to find no loop.
func serveUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		if q.Question[0].Name == "example.test." && q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.7"),
			}}
		} else {
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	})}
	go s.ActivateAndServe()
	t.Cleanup(func() { s.Shutdown() })
	return pc.LocalAddr().String()
}

// freePort returns a port free for both TCP and UDP on loopback.
func freePort(t *testing.T) int {
	t.Helper()
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			pc.Close()
			return port
		}
	}
	t.Fatal("no port free for both TCP and UDP")
	return 0
}
