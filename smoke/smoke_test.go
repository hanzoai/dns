// Package smoke builds the binary the way the Dockerfile does and has it answer queries.
//
// The pod that runs the image (hanzo-inc/universe infra/lan/bare-metal-k3s/04-hanzo-dns.yaml)
// is non-root, read-only and capability-free, and its Corefile names plugins a build can
// leave out. The server blocks below are that Corefile with the listeners moved to
// loopback ports an unprivileged user may bind, and the kubernetes block left out because
// it needs an API server; the plugin is asserted compiled in instead.
package smoke

import (
	"bytes"
	"fmt"
	"io"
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

// Every plugin the manifest's Corefile uses.
var manifestPlugins = []string{
	"cache", "errors", "forward", "health", "hosts", "kubernetes", "loop",
	"prometheus", "ready", "reload", "rewrite", "template",
}

const corefile = `. {
    errors
    health 127.0.0.1:%[1]d {
        lameduck 5s
    }
    ready 127.0.0.1:%[2]d
    rewrite name exact edge.zt.hanzo.ai zt-ha.hanzo.svc.cluster.local
    hosts {
        10.0.0.19 dgx
        10.0.0.57 evo
        10.0.0.235 van
        10.43.7.7 zt-ha.hanzo.svc.cluster.local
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
    forward . %[4]s {
        policy sequential
        health_check 5s
    }
}
digitalocean.com ondigitalocean.com digitaloceanspaces.com do-ai.run {
    template ANY ANY {
        rcode NXDOMAIN
    }
}
`

func TestBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "coredns")
	build := exec.Command("go", "build", "-tags", tags, "-trimpath", "-ldflags=-s -w", "-o", bin, ".")
	build.Dir = ".."
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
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

	upstream := serveUpstream(t)
	port, health, ready, metrics := freePort(t), freePort(t), freePort(t), freePort(t)
	conf := filepath.Join(t.TempDir(), "Corefile")
	if err := os.WriteFile(conf, []byte(fmt.Sprintf(corefile, health, ready, metrics, upstream)), 0o600); err != nil {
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
		srv.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("coredns output:\n%s", log.String())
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
			t.Fatalf("coredns exited before it was ready: %v", err)
		default:
		}
		if code, _ := probe(ready, "/ready"); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("coredns was not ready in 30s")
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
		{"hosts over udp", "udp", "dgx.", dns.RcodeSuccess, "10.0.0.19"},
		{"hosts over tcp", "tcp", "van.", dns.RcodeSuccess, "10.0.0.235"},
		{"rewrite", "udp", "edge.zt.hanzo.ai.", dns.RcodeSuccess, "10.43.7.7"},
		{"forward", "udp", "example.test.", dns.RcodeSuccess, "192.0.2.7"},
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
