package dnsserver

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/transport"

	"github.com/miekg/dns"
	"zap-proto.io/go/rpc"
	zaptransport "zap-proto.io/go/transport"
)

type testZAPPKI struct {
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientCert tls.Certificate
}

func generateMLDSA65PKI(t *testing.T, dnsNames ...string) testZAPPKI {
	t.Helper()
	if len(dnsNames) == 0 {
		dnsNames = []string{"localhost"}
	}
	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-dns-test-ca"},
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

	signLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage) tls.Certificate {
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
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
	}

	return testZAPPKI{
		caPool:     pool,
		serverCert: signLeaf(2, "hanzo-dns-server", x509.ExtKeyUsageServerAuth),
		clientCert: signLeaf(3, "hanzo-dns-client", x509.ExtKeyUsageClientAuth),
	}
}

func generateEd25519Cert(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "classical-ed25519"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate(Ed25519): %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(Ed25519): %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

type staticAnswerPlugin struct {
	name string
	ip   string
}

func (p staticAnswerPlugin) Name() string { return "static" }

func (p staticAnswerPlugin) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	m := new(dns.Msg).SetReply(r)
	m.Authoritative = true
	if len(r.Question) > 0 && r.Question[0].Name == p.name && r.Question[0].Qtype == dns.TypeA {
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: p.name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP(p.ip),
		}}
	} else {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
	return dns.RcodeSuccess, nil
}

func zapTestConfig(h plugin.Handler, tlsCfg *tls.Config) *Config {
	c := testConfig(transport.ZAP, h)
	c.Zone = "."
	c.TLSConfig = tlsCfg
	return c
}

func TestNewServerZAP_RequiresPurePQTLS(t *testing.T) {
	t.Run("rejects nil TLSConfig", func(t *testing.T) {
		_, err := NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*Config{zapTestConfig(testPlugin{}, nil)})
		if err == nil {
			t.Fatal("expected error for nil TLSConfig, got nil")
		}
	})

	t.Run("rejects classical Ed25519 certificate", func(t *testing.T) {
		edCert := generateEd25519Cert(t)
		_, err := NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*Config{zapTestConfig(testPlugin{}, &tls.Config{
			Certificates: []tls.Certificate{edCert},
		})})
		if err == nil || !errors.Is(err, zaptransport.ErrPurePQRequired) {
			t.Fatalf("expected ErrPurePQRequired for classical cert, got %v", err)
		}
	})

	t.Run("rejects InsecureSkipVerify", func(t *testing.T) {
		pki := generateMLDSA65PKI(t)
		_, err := NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*Config{zapTestConfig(testPlugin{}, &tls.Config{
			Certificates:       []tls.Certificate{pki.serverCert},
			InsecureSkipVerify: true,
		})})
		if err == nil {
			t.Fatal("expected error for InsecureSkipVerify, got nil")
		}
	})

	t.Run("enables mTLS automatically when ClientCAs is set", func(t *testing.T) {
		pki := generateMLDSA65PKI(t)
		srv, err := NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*Config{zapTestConfig(testPlugin{}, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
		})})
		if err != nil {
			t.Fatalf("NewServerZAP failed: %v", err)
		}
		if srv.tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert {
			t.Fatalf("ClientAuth = %v, want RequireAndVerifyClientCert", srv.tlsConfig.ClientAuth)
		}
		if len(srv.tlsConfig.CurvePreferences) != 1 || srv.tlsConfig.CurvePreferences[0] != tls.MLKEM1024 {
			t.Fatalf("CurvePreferences = %v, want [MLKEM1024]", srv.tlsConfig.CurvePreferences)
		}
	})
}

func TestServerZAP_PurePQEndToEnd(t *testing.T) {
	pki := generateMLDSA65PKI(t, "localhost")

	srvCfg := zapTestConfig(
		staticAnswerPlugin{name: "service.hanzo.ai.", ip: "192.0.2.42"},
		&tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
	)
	srv, err := NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*Config{srvCfg})
	if err != nil {
		t.Fatalf("NewServerZAP: %v", err)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Stop()
		<-serveDone
	})

	addr := ln.Addr().String()

	t.Run("multiplexed Pure-PQ mTLS queries", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		conn, err := zaptransport.DialContextPurePQ(ctx, "tcp", addr, &tls.Config{
			Certificates: []tls.Certificate{pki.clientCert},
			RootCAs:      pki.caPool,
			ServerName:   "localhost",
		})
		if err != nil {
			t.Fatalf("DialContextPurePQ: %v", err)
		}
		defer conn.Close()

		st := conn.TLS()
		if err := zaptransport.VerifyPurePQTLSState(st); err != nil {
			t.Fatalf("VerifyPurePQTLSState: %v", err)
		}
		if st.CurveID != tls.MLKEM1024 {
			t.Fatalf("negotiated CurveID = %v, want MLKEM1024", st.CurveID)
		}

		// Multiplex 32 concurrent DNS queries over one Pure-PQ ZAP connection.
		var wg sync.WaitGroup
		errCh := make(chan error, 32)
		for i := range 32 {
			wg.Add(1)
			go func(id uint16) {
				defer wg.Done()
				q := new(dns.Msg).SetQuestion("service.hanzo.ai.", dns.TypeA)
				q.Id = 1000 + id
				wire, err := q.Pack()
				if err != nil {
					errCh <- err
					return
				}
				resp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
					Method:    transport.ZAPMethodQuery,
					PromiseID: conn.NextPromiseID(),
					Payload:   wire,
				})
				if err != nil {
					errCh <- err
					return
				}
				if resp.Status != rpc.StatusOK {
					errCh <- errors.New("unexpected ZAP status")
					return
				}
				ans := new(dns.Msg)
				if err := ans.Unpack(resp.Body); err != nil {
					errCh <- err
					return
				}
				if ans.Id != q.Id || len(ans.Answer) != 1 {
					errCh <- errors.New("mismatched reply id or answer count")
					return
				}
				if a, ok := ans.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.42" {
					errCh <- errors.New("unexpected A record")
					return
				}
			}(uint16(i))
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		// Protocol error handling: unknown method, corrupt wire, oversized payload.
		if resp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
			Method:    99,
			PromiseID: conn.NextPromiseID(),
			Payload:   []byte{1, 2, 3},
		}); err != nil || resp.Status != rpc.StatusNotFound {
			t.Fatalf("unknown method: resp=%+v err=%v, want StatusNotFound", resp, err)
		}
		if resp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
			Method:    transport.ZAPMethodQuery,
			PromiseID: conn.NextPromiseID(),
			Payload:   []byte("bad-dns"),
		}); err != nil || resp.Status != rpc.StatusBadRequest {
			t.Fatalf("invalid wire: resp=%+v err=%v, want StatusBadRequest", resp, err)
		}
		if resp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
			Method:    transport.ZAPMethodQuery,
			PromiseID: conn.NextPromiseID(),
			Payload:   make([]byte, dns.MaxMsgSize+1),
		}); err != nil || resp.Status != rpc.StatusBadRequest {
			t.Fatalf("oversized wire: resp=%+v err=%v, want StatusBadRequest", resp, err)
		}
	})

	t.Run("rejects classical curve handshake", func(t *testing.T) {
		raw, err := tls.Dial("tcp", addr, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519},
			Certificates:     []tls.Certificate{pki.clientCert},
			RootCAs:          pki.caPool,
			ServerName:       "localhost",
		})
		if err == nil {
			_ = raw.Close()
			t.Fatal("expected classical X25519 handshake to fail, but succeeded")
		}
	})

	t.Run("rejects missing client cert under mTLS", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := zaptransport.DialContextPurePQ(ctx, "tcp", addr, &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "localhost",
		})
		if err != nil {
			return // rejected during handshake
		}
		defer conn.Close()
		q := new(dns.Msg).SetQuestion("service.hanzo.ai.", dns.TypeA)
		wire, _ := q.Pack()
		if _, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
			Method:    transport.ZAPMethodQuery,
			PromiseID: conn.NextPromiseID(),
			Payload:   wire,
		}); err == nil {
			t.Fatal("expected server to reject unauthenticated client call")
		}
	})
}

func TestServerZAP_TSIG(t *testing.T) {
	const keyName = "tsig-key."
	const secret = "MTIzNDU2Nzg5MDEyMzQ1Ng=="

	pki := generateMLDSA65PKI(t, "localhost")
	called := make(chan error, 1)

	cfg := zapTestConfig(tsigStatusCheckPlugin{
		t:      t,
		called: make(chan struct{}, 1),
		check: func(_ *testing.T, got error) {
			called <- got
		},
	}, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	cfg.TsigSecret = map[string]string{keyName: secret}

	srv, err := NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*Config{cfg})
	if err != nil {
		t.Fatalf("NewServerZAP: %v", err)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Stop()
		<-serveDone
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := zaptransport.DialContextPurePQ(ctx, "tcp", ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{pki.clientCert},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
	})
	if err != nil {
		t.Fatalf("DialContextPurePQ: %v", err)
	}
	defer conn.Close()

	wire := mustPackSignedTSIGQuery(t, keyName, secret, time.Now().Unix())
	resp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
		Method:    transport.ZAPMethodQuery,
		PromiseID: conn.NextPromiseID(),
		Payload:   wire,
	})
	if err != nil || resp.Status != rpc.StatusOK {
		t.Fatalf("TSIG query failed: resp=%+v err=%v", resp, err)
	}
	if tsigErr := <-called; tsigErr != nil {
		t.Fatalf("expected valid TSIG status nil, got %v", tsigErr)
	}
}
