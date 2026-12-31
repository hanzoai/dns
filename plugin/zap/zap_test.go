package zap

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/dnstest"
	"github.com/hanzoai/dns/plugin/pkg/transport"
	"github.com/hanzoai/dns/plugin/test"

	"github.com/miekg/dns"
	zaptransport "zap-proto.io/go/transport"
)

type mldsaBundle struct {
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientCert tls.Certificate
	caPath     string
	certPath   string
	keyPath    string
}

func writeMLDSA65Bundle(t *testing.T, dnsNames ...string) mldsaBundle {
	t.Helper()
	if len(dnsNames) == 0 {
		dnsNames = []string{"localhost"}
	}
	dir := t.TempDir()

	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-zap-plugin-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPriv.Public(), caPriv)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	makeLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage) (tls.Certificate, string, string) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey(%s): %v", cn, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     dnsNames,
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, priv.Public(), caPriv)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", cn, err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate(%s): %v", cn, err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey(%s): %v", cn, err)
		}
		cPath := filepath.Join(dir, cn+".crt")
		kPath := filepath.Join(dir, cn+".key")
		if err := os.WriteFile(cPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, cPath, kPath
	}

	serverCert, _, _ := makeLeaf(2, "server", x509.ExtKeyUsageServerAuth)
	clientCert, certPath, keyPath := makeLeaf(3, "client", x509.ExtKeyUsageClientAuth)
	return mldsaBundle{
		caPool:     pool,
		serverCert: serverCert,
		clientCert: clientCert,
		caPath:     caPath,
		certPath:   certPath,
		keyPath:    keyPath,
	}
}

func writeClassicalEd25519Files(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "classical"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "classical.crt")
	keyPath = filepath.Join(dir, "classical.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in       string
		wantAddr string
		wantHost string
		wantZT   bool
		wantErr  bool
	}{
		{"zap://dns.zt:9654", "dns.zt:9654", "dns.zt", true, false},
		{"zap://dns.zt", "dns.zt:9999", "dns.zt", true, false},
		{"dns.zt", "dns.zt:9999", "dns.zt", true, false},
		{"dns.zt:19654", "dns.zt:19654", "dns.zt", true, false},
		{"zap://dns.hanzo.zt", "dns.hanzo.zt:9999", "dns.hanzo.zt", true, false},
		{"zap://dns.hanzo.zt:9654", "dns.hanzo.zt:9654", "dns.hanzo.zt", true, false},
		{"zap://dns.myorg.zt", "dns.myorg.zt:9999", "dns.myorg.zt", true, false},
		{"zap://dns.myorg.zt:9654", "dns.myorg.zt:9654", "dns.myorg.zt", true, false},
		{"dns.myorg.zt", "dns.myorg.zt:9999", "dns.myorg.zt", true, false},
		{"ssh.myorg.zt.:9654", "ssh.myorg.zt:9654", "ssh.myorg.zt", true, false},
		{"zap://127.0.0.1", "127.0.0.1:9999", "127.0.0.1", false, false},
		{"zap://127.0.0.1:9654", "127.0.0.1:9654", "127.0.0.1", false, false},
		{"127.0.0.1:9654", "127.0.0.1:9654", "127.0.0.1", false, false},
		{"127.0.0.1", "127.0.0.1:9999", "127.0.0.1", false, false},
		{"zap://[::1]", "[::1]:9999", "::1", false, false},
		{"zap://[::1]:9654", "[::1]:9654", "::1", false, false},
		{"[::1]:9654", "[::1]:9654", "::1", false, false},
		{"localhost:9654", "localhost:9654", "localhost", false, false},
		{"http://127.0.0.1:9654", "", "", false, true},
		{"dns://127.0.0.1:53", "", "", false, true},
		{"zap://", "", "", false, true},
		{"zap://127.0.0.1:99999", "", "", false, true},
		{"", "", "", false, true},
	}

	for _, tc := range tests {
		got, err := parseTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseTarget(%q) succeeded (%+v), want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseTarget(%q) error = %v", tc.in, err)
			continue
		}
		if got.addr != tc.wantAddr || got.host != tc.wantHost || got.isZT != tc.wantZT {
			t.Errorf("parseTarget(%q) = %+v, want addr=%q host=%q isZT=%v", tc.in, got, tc.wantAddr, tc.wantHost, tc.wantZT)
		}
	}
}

func TestSetupParsing(t *testing.T) {
	bundle := writeMLDSA65Bundle(t)
	classicalCert, classicalKey := writeClassicalEd25519Files(t)

	t.Run("valid full stanza with short and org-qualified .zt targets", func(t *testing.T) {
		input := fmt.Sprintf(`zap . zap://dns.zt zap://dns.hanzo.zt zap://dns.myorg.zt:9654 {
			tls %s %s %s
			tls_servername localhost
			policy sequential
			except internal.test
			expire 3s
			fallthrough
		}`, bundle.certPath, bundle.keyPath, bundle.caPath)

		c := caddy.NewTestController("dns", input)
		z, err := parseZAP(c)
		if err != nil {
			t.Fatalf("parseZAP failed: %v", err)
		}
		defer z.Close()
		if z.len() != 3 {
			t.Fatalf("len(proxies) = %d, want 3", z.len())
		}
		wantProxies := []struct {
			host string
			addr string
		}{
			{"dns.zt", "dns.zt:9999"},
			{"dns.hanzo.zt", "dns.hanzo.zt:9999"},
			{"dns.myorg.zt", "dns.myorg.zt:9654"},
		}
		for i, want := range wantProxies {
			if !z.proxies[i].isZT || z.proxies[i].host != want.host || z.proxies[i].addr != want.addr {
				t.Errorf("proxy[%d] = (%q, %q, isZT=%v), want (%q, %q, isZT=true)",
					i, z.proxies[i].host, z.proxies[i].addr, z.proxies[i].isZT, want.host, want.addr)
			}
		}
		if z.p.String() != "sequential" {
			t.Errorf("policy = %q, want sequential", z.p.String())
		}
		if z.timeout != 3*time.Second {
			t.Errorf("timeout = %v, want 3s", z.timeout)
		}
	})

	t.Run("rejects classical Ed25519 client certificate", func(t *testing.T) {
		input := fmt.Sprintf(`zap . 127.0.0.1:9654 {
			tls %s %s %s
		}`, classicalCert, classicalKey, bundle.caPath)

		c := caddy.NewTestController("dns", input)
		_, err := parseZAP(c)
		if err == nil || !errors.Is(err, zaptransport.ErrPurePQRequired) {
			t.Fatalf("expected ErrPurePQRequired for classical cert, got %v", err)
		}
	})

	t.Run("rejects invalid policy and unknown properties", func(t *testing.T) {
		for _, cfg := range []string{
			`zap . 127.0.0.1:9654 { policy bogus }`,
			`zap . 127.0.0.1:9654 { bogus_opt }`,
			`zap . 127.0.0.1:9654 { expire -1s }`,
			`zap .`,
		} {
			c := caddy.NewTestController("dns", cfg)
			if _, err := parseZAP(c); err == nil {
				t.Errorf("expected error for %q, got nil", cfg)
			}
		}
	})
}

type authPlugin struct {
	records map[string]string
}

func (a authPlugin) Name() string { return "auth" }

func (a authPlugin) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	m := new(dns.Msg).SetReply(r)
	m.Authoritative = true
	if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
		if ip, ok := a.records[r.Question[0].Name]; ok {
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip),
			}}
			_ = w.WriteMsg(m)
			return dns.RcodeSuccess, nil
		}
	}
	m.Rcode = dns.RcodeNameError
	_ = w.WriteMsg(m)
	return dns.RcodeSuccess, nil
}

func startTestZAPServer(t *testing.T, bundle mldsaBundle, records map[string]string) (*dnsserver.ServerZAP, string) {
	t.Helper()
	cfg := &dnsserver.Config{
		Zone:        ".",
		ListenHosts: []string{"127.0.0.1"},
		Port:        "0",
		Transport:   transport.ZAP,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{bundle.serverCert},
			ClientCAs:    bundle.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
		Plugin: []plugin.Plugin{
			func(plugin.Handler) plugin.Handler { return authPlugin{records: records} },
		},
	}
	srv, err := dnsserver.NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*dnsserver.Config{cfg})
	if err != nil {
		t.Fatalf("NewServerZAP: %v", err)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Stop()
		<-done
	})
	return srv, ln.Addr().String()
}

func TestZAP_EndToEnd_PurePQ(t *testing.T) {
	bundle := writeMLDSA65Bundle(t, "localhost")
	_, addr := startTestZAPServer(t, bundle, map[string]string{
		"api.hanzo.ai.": "192.0.2.53",
	})

	input := fmt.Sprintf(`zap . zap://%s {
		tls %s %s %s
		tls_servername localhost
		except bypass.hanzo.ai
		policy round_robin
		fallthrough
	}`, addr, bundle.certPath, bundle.keyPath, bundle.caPath)

	c := caddy.NewTestController("dns", input)
	z, err := parseZAP(c)
	if err != nil {
		t.Fatalf("parseZAP: %v", err)
	}
	defer z.Close()

	fallbackCalled := atomic.Int32{}
	z.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		fallbackCalled.Add(1)
		m := new(dns.Msg).SetReply(r)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("198.51.100.1"),
		}}
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})

	// Concurrent Pure-PQ queries through plugin/zap -> ServerZAP.
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			req := new(dns.Msg).SetQuestion("api.hanzo.ai.", dns.TypeA)
			req.Id = 2000 + id
			rec := dnstest.NewRecorder(&test.ResponseWriter{})
			rc, err := z.ServeDNS(context.Background(), rec, req)
			if err != nil || rc != dns.RcodeSuccess {
				errCh <- fmt.Errorf("ServeDNS rc=%d err=%v", rc, err)
				return
			}
			if rec.Msg == nil || len(rec.Msg.Answer) != 1 {
				errCh <- fmt.Errorf("unexpected answer %+v", rec.Msg)
				return
			}
			if a, ok := rec.Msg.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.53" {
				errCh <- fmt.Errorf("got %v, want 192.0.2.53", rec.Msg.Answer[0])
			}
		}(uint16(i))
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify fallthrough on NXDOMAIN.
	reqNX := new(dns.Msg).SetQuestion("missing.hanzo.ai.", dns.TypeA)
	recNX := dnstest.NewRecorder(&test.ResponseWriter{})
	if rc, err := z.ServeDNS(context.Background(), recNX, reqNX); err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("fallthrough NXDOMAIN failed: rc=%d err=%v", rc, err)
	}
	if a, ok := recNX.Msg.Answer[0].(*dns.A); !ok || a.A.String() != "198.51.100.1" {
		t.Fatalf("expected fallthrough answer 198.51.100.1, got %v", recNX.Msg.Answer)
	}

	// Verify except bypasses upstream.
	reqExcept := new(dns.Msg).SetQuestion("bypass.hanzo.ai.", dns.TypeA)
	recExcept := dnstest.NewRecorder(&test.ResponseWriter{})
	if rc, err := z.ServeDNS(context.Background(), recExcept, reqExcept); err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("except bypass failed: rc=%d err=%v", rc, err)
	}
	if fallbackCalled.Load() != 2 {
		t.Fatalf("fallbackCalled = %d, want 2", fallbackCalled.Load())
	}
}

func TestZAP_ZTTargets_ShortAndOrgQualified(t *testing.T) {
	ztHosts := []string{"dns.zt", "dns.hanzo.zt", "dns.myorg.zt"}
	bundle := writeMLDSA65Bundle(t, ztHosts...)
	_, serverAddr := startTestZAPServer(t, bundle, map[string]string{
		"zt-check.hanzo.ai.": "203.0.113.9",
	})

	for _, tc := range []struct {
		target   string
		wantAddr string
	}{
		{"zap://dns.zt", "dns.zt:9999"},
		{"zap://dns.hanzo.zt", "dns.hanzo.zt:9999"},
		{"zap://dns.myorg.zt", "dns.myorg.zt:9999"},
		{"zap://dns.zt:9654", "dns.zt:9654"},
	} {
		t.Run(tc.target, func(t *testing.T) {
			input := fmt.Sprintf(`zap . %s {
				tls %s %s %s
			}`, tc.target, bundle.certPath, bundle.keyPath, bundle.caPath)

			c := caddy.NewTestController("dns", input)
			z, err := parseZAP(c)
			if err != nil {
				t.Fatalf("parseZAP(%s): %v", tc.target, err)
			}
			defer z.Close()

			if !z.proxies[0].isZT {
				t.Fatalf("expected isZT=true for %s", tc.target)
			}
			if z.proxies[0].addr != tc.wantAddr {
				t.Fatalf("proxy addr for %s = %q, want %q", tc.target, z.proxies[0].addr, tc.wantAddr)
			}
			// Route the ZT dial hook to the local Pure-PQ ServerZAP for deterministic E2E testing.
			z.proxies[0].dialRaw = func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", serverAddr)
			}

			req := new(dns.Msg).SetQuestion("zt-check.hanzo.ai.", dns.TypeA)
			rec := dnstest.NewRecorder(&test.ResponseWriter{})
			rc, err := z.ServeDNS(context.Background(), rec, req)
			if err != nil || rc != dns.RcodeSuccess {
				t.Fatalf("ServeDNS(%s) rc=%d err=%v", tc.target, rc, err)
			}
			if rec.Msg == nil || len(rec.Msg.Answer) != 1 {
				t.Fatalf("unexpected reply %+v", rec.Msg)
			}
			if a, ok := rec.Msg.Answer[0].(*dns.A); !ok || a.A.String() != "203.0.113.9" {
				t.Fatalf("got %v, want 203.0.113.9", rec.Msg.Answer[0])
			}
		})
	}
}

func TestPolicies(t *testing.T) {
	p1, p2, p3 := &Proxy{addr: "1"}, &Proxy{addr: "2"}, &Proxy{addr: "3"}
	list := []*Proxy{p1, p2, p3}

	seq := (&sequential{}).List(list)
	if seq[0] != p1 || seq[1] != p2 || seq[2] != p3 {
		t.Fatalf("sequential order mutated: %v", seq)
	}

	rr := &roundRobin{}
	r1 := rr.List(list)
	r2 := rr.List(list)
	if r1[0] == r2[0] {
		t.Fatalf("round_robin did not rotate: %v vs %v", r1[0].addr, r2[0].addr)
	}

	rnd := (&random{}).List(list)
	if len(rnd) != 3 {
		t.Fatalf("random returned len %d, want 3", len(rnd))
	}
}
