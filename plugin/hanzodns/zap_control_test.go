package hanzodns

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/transport"
	"github.com/miekg/dns"
	"zap-proto.io/go/rpc"
	zaptransport "zap-proto.io/go/transport"
)

func generateTestPQPKI(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzodns-zap-test-ca"},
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

	sign := func(serial int64, cn string, eku x509.ExtKeyUsage) tls.Certificate {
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
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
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
	return pool, sign(2, "hanzo-dns-server", x509.ExtKeyUsageServerAuth), sign(3, "hanzo-cloud-client", x509.ExtKeyUsageClientAuth)
}

func TestZAPControlPlane_EndToEnd(t *testing.T) {
	t.Setenv("HANZO_DNS_OIDC_ISSUER", "")
	t.Setenv("HANZO_DNS_API_KEY", "test-zap-key")
	t.Setenv("HANZO_DNS_DEV_INSECURE", "")

	store := NewStore()
	hPlugin := &HanzoDNS{Store: store}
	caPool, srvCert, cliCert := generateTestPQPKI(t)

	cfg := &dnsserver.Config{
		Zone:      ".",
		Transport: transport.ZAP,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientCAs:    caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
	}
	cfg.AddPlugin(func(next plugin.Handler) plugin.Handler {
		hPlugin.Next = next
		return hPlugin
	})

	srv, err := dnsserver.NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*dnsserver.Config{cfg})
	if err != nil {
		t.Fatalf("NewServerZAP: %v", err)
	}
	srv.SetControlHandler(NewControlHandler(store))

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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := zaptransport.DialContextPurePQ(ctx, "tcp", ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{cliCert},
		RootCAs:      caPool,
		ServerName:   "localhost",
	})
	if err != nil {
		t.Fatalf("DialContextPurePQ: %v", err)
	}
	defer conn.Close()

	callControl := func(method uint32, bearer string, req transport.ControlRequest) (uint32, transport.ControlResponse) {
		t.Helper()
		var payload []byte
		if req.Method != "" || req.Path != "" || len(req.Body) > 0 {
			var err error
			payload, err = transport.EncodeControlRequest(req)
			if err != nil {
				t.Fatalf("EncodeControlRequest: %v", err)
			}
		}
		resp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
			Method:    method,
			PromiseID: conn.NextPromiseID(),
			Cap:       []byte(bearer),
			Payload:   payload,
		})
		if err != nil {
			t.Fatalf("CallDirect(0x%x): %v", method, err)
		}
		var out transport.ControlResponse
		if len(resp.Body) > 0 {
			out, err = transport.DecodeControlResponse(resp.Body)
			if err != nil {
				t.Fatalf("DecodeControlResponse: %v", err)
			}
		}
		return resp.Status, out
	}

	// 1. Health check requires zero auth and answers 200 {"status":"ok"}.
	status, res := callControl(transport.ZAPMethodControlHealth, "", transport.ControlRequest{})
	if status != http.StatusOK {
		t.Fatalf("health status = %d, want 200 (body=%s)", status, res.Body)
	}
	if string(res.Body) == "" {
		t.Fatal("health body is empty")
	}

	// 2. Missing bearer on zones is refused 401.
	status, _ = callControl(transport.ZAPMethodControlListZones, "", transport.ControlRequest{})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthed list zones status = %d, want 401", status)
	}

	// 3. Create zone over Pure-PQ ZAP.
	status, res = callControl(transport.ZAPMethodControlCreateZone, "test-zap-key", transport.ControlRequest{
		Method:      http.MethodPost,
		Path:        "/v1/dns/zones",
		ContentType: "application/json",
		Body:        []byte(`{"zone":"zap.hanzo.ai"}`),
	})
	if status != http.StatusCreated {
		t.Fatalf("create zone status = %d, want 201 (body=%s)", status, res.Body)
	}

	// 4. List & get zone.
	status, res = callControl(transport.ZAPMethodControlListZones, "test-zap-key", transport.ControlRequest{})
	if status != http.StatusOK {
		t.Fatalf("list zones status = %d, want 200", status)
	}
	status, res = callControl(transport.ZAPMethodControlGetZone, "test-zap-key", transport.ControlRequest{
		Method: http.MethodGet,
		Path:   "/v1/dns/zones/zap.hanzo.ai",
	})
	if status != http.StatusOK {
		t.Fatalf("get zone status = %d, want 200 (body=%s)", status, res.Body)
	}

	// 5. Create record over Pure-PQ ZAP.
	status, res = callControl(transport.ZAPMethodControlUpsertRecord, "test-zap-key", transport.ControlRequest{
		Method:      http.MethodPost,
		Path:        "/v1/dns/zones/zap.hanzo.ai/records",
		ContentType: "application/json",
		Body:        []byte(`{"name":"api","type":"A","ttl":60,"content":"198.51.100.7"}`),
	})
	if status != http.StatusCreated {
		t.Fatalf("create record status = %d, want 201 (body=%s)", status, res.Body)
	}
	var created Record
	if err := json.Unmarshal(res.Body, &created); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}

	// 6. Resolve that exact record over the SAME Pure-PQ ZAP connection via ZAPMethodQuery!
	q := new(dns.Msg).SetQuestion("api.zap.hanzo.ai.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	qResp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
		Method:    transport.ZAPMethodQuery,
		PromiseID: conn.NextPromiseID(),
		Payload:   wire,
	})
	if err != nil || qResp.Status != rpc.StatusOK {
		t.Fatalf("ZAP DNS query failed: resp=%+v err=%v", qResp, err)
	}
	ans := new(dns.Msg)
	if err := ans.Unpack(qResp.Body); err != nil {
		t.Fatalf("Unpack answer: %v", err)
	}
	if len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "198.51.100.7" {
		t.Fatalf("unexpected DNS answer after ZAP control write: %+v", ans.Answer)
	}

	// 7. Update record (PATCH), list records, delete record.
	status, res = callControl(transport.ZAPMethodControlUpsertRecord, "test-zap-key", transport.ControlRequest{
		Method:      http.MethodPatch,
		Path:        "/v1/dns/zones/zap.hanzo.ai/records/" + created.ID,
		ContentType: "application/json",
		Body:        []byte(`{"content":"198.51.100.8"}`),
	})
	if status != http.StatusOK {
		t.Fatalf("patch record status = %d, want 200 (body=%s)", status, res.Body)
	}
	status, res = callControl(transport.ZAPMethodControlListRecords, "test-zap-key", transport.ControlRequest{
		Method: http.MethodGet,
		Path:   "/v1/dns/zones/zap.hanzo.ai/records",
	})
	if status != http.StatusOK {
		t.Fatalf("list records status = %d, want 200", status)
	}
	status, _ = callControl(transport.ZAPMethodControlDeleteRecord, "test-zap-key", transport.ControlRequest{
		Method: http.MethodDelete,
		Path:   "/v1/dns/zones/zap.hanzo.ai/records/" + created.ID,
	})
	if status != http.StatusOK {
		t.Fatalf("delete record status = %d, want 200", status)
	}

	// 8. Bulk sync over Pure-PQ ZAP.
	status, res = callControl(transport.ZAPMethodControlSync, "test-zap-key", transport.ControlRequest{
		Method:      http.MethodPost,
		Path:        "/v1/dns/sync",
		ContentType: "application/json",
		Body:        []byte(`{"zones":[{"zone":"synced.hanzo.ai","records":[{"name":"@","type":"A","ttl":60,"content":"203.0.113.5"}]}]}`),
	})
	if status != http.StatusOK {
		t.Fatalf("sync status = %d, want 200 (body=%s)", status, res.Body)
	}

	// 9. Path traversal over ZAP is rejected fail-closed with 400.
	status, _ = callControl(transport.ZAPMethodControlCall, "test-zap-key", transport.ControlRequest{
		Method: http.MethodGet,
		Path:   "/v1/dns/../admin",
	})
	if status != rpc.StatusBadRequest {
		t.Fatalf("traversal status = %d, want 400", status)
	}
}
