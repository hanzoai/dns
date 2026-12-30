package rnszt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/dnstest"
	"github.com/hanzoai/dns/plugin/test"

	"github.com/miekg/dns"
	zaptransport "zap-proto.io/go/transport"
)

type pqAuthority struct {
	caCert *x509.Certificate
	caPriv *mldsa.PrivateKey
	caPEM  []byte
	caPool *x509.CertPool
}

func newMLDSAAuthority(t *testing.T, cn string, params mldsa.Parameters, permittedDNSDomains []string) pqAuthority {
	t.Helper()
	caPriv, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA %s): %v", cn, err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: cn},
		NotBefore:                   time.Now().Add(-time.Hour),
		NotAfter:                    time.Now().Add(time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		PermittedDNSDomainsCritical: len(permittedDNSDomains) > 0,
		PermittedDNSDomains:         permittedDNSDomains,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPriv.Public(), caPriv)
	if err != nil {
		t.Fatalf("CreateCertificate(CA %s): %v", cn, err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA %s): %v", cn, err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pqAuthority{
		caCert: caCert,
		caPriv: caPriv,
		caPEM:  caPEM,
		caPool: pool,
	}
}

func (a pqAuthority) issueLeaf(t *testing.T, serial int64, cn string, eku x509.ExtKeyUsage, dnsNames []string) (tls.Certificate, []byte, []byte) {
	t.Helper()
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.caCert, priv.Public(), a.caPriv)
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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, certPEM, keyPEM
}

func writePQTLSDir(t *testing.T, auth pqAuthority, clientDNSNames []string) string {
	t.Helper()
	dir := t.TempDir()
	_, certPEM, keyPEM := auth.issueLeaf(t, 10, "hanzo-dns-client", x509.ExtKeyUsageClientAuth, clientDNSNames)
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), auth.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func generateClassicalP256Cert(t *testing.T, cn string, isCA bool, dnsNames []string) (tls.Certificate, []byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256): %v", err)
	}
	ku := x509.KeyUsageDigitalSignature
	if isCA {
		ku |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              ku,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate(P256): %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(P256): %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey(P256): %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, certPEM, keyPEM
}

// mockHanzodServer speaks hanzod:9182 Pure-PQ mTLS 1.3 + ZAP v2 NodeID
// handshake + correlated ZAP_OP_MESH_RESOLVE (0x56) matching mesh_rns.rs.
type mockHanzodServer struct {
	addr          string
	ln            net.Listener
	mu            sync.Mutex
	records       map[string][]ZtRecord
	scopedRecords map[string]map[string][]ZtRecord // org -> qname -> records
	lastScope     CallerScope
	conns         map[net.Conn]struct{}
	queries       atomic.Int64
	wg            sync.WaitGroup
}

func startMockHanzod(t *testing.T, serverCert tls.Certificate, clientCAs *x509.CertPool, records map[string][]ZtRecord) *mockHanzodServer {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	tlsCfg := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates:           []tls.Certificate{serverCert},
		ClientCAs:              clientCAs,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		NextProtos:             nil,
		SessionTicketsDisabled: true,
	})
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	recCopy := make(map[string][]ZtRecord, len(records))
	for k, v := range records {
		recCopy[strings.ToLower(strings.TrimSuffix(k, "."))] = append([]ZtRecord(nil), v...)
	}

	srv := &mockHanzodServer{
		addr:    rawLn.Addr().String(),
		ln:      tlsLn,
		records: recCopy,
		conns:   make(map[net.Conn]struct{}),
	}

	srv.wg.Add(1)
	go srv.acceptLoop()
	t.Cleanup(srv.Stop)
	return srv
}

func (s *mockHanzodServer) Stop() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *mockHanzodServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				_ = conn.Close()
			}()
			s.handleConn(conn)
		}(c)
	}
}

func (s *mockHanzodServer) handleConn(conn net.Conn) {
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			return
		}
		st := tc.ConnectionState()
		if st.Version != tls.VersionTLS13 || st.CurveID != tls.MLKEM1024 {
			return
		}
	}

	// 1. ZAP v2 NodeID handshake.
	cliHS, err := readLEFrame(conn)
	if err != nil {
		return
	}
	if _, ok := decodeNodeIDHandshake(cliHS); !ok {
		return
	}
	if err := writeLEFrame(conn, encodeNodeIDHandshake("hanzod-mock")); err != nil {
		return
	}

	// 2. Correlated ZAP_OP_MESH_RESOLVE (0x56 -> 0x56) RPC loop matching mesh_rns.rs.
	for {
		raw, err := readLEFrame(conn)
		if err != nil {
			return
		}
		cid, flag, op, payload, ok := decodeCorrelatedFrame(raw)
		if !ok || flag != zapReqFlagReq || op != zapOpMeshResolve {
			return
		}
		name, scope, err := decodeMeshResolveReq(payload)
		if err != nil {
			return
		}
		s.queries.Add(1)

		key := strings.ToLower(strings.TrimSuffix(name, "."))
		s.mu.Lock()
		s.lastScope = scope
		var recs []ZtRecord
		if s.scopedRecords != nil {
			if orgMap, ok := s.scopedRecords[scope.Org]; ok {
				recs = orgMap[key]
			}
		}
		if len(recs) == 0 {
			recs = s.records[key]
		}
		s.mu.Unlock()

		resp := RnsResolveResponse{
			OK:      true,
			QName:   name,
			Records: recs,
		}
		respBytes, err := encodeMeshResolveResp(resp)
		if err != nil {
			return
		}
		reply := encodeCorrelatedFrame(cid, zapReqFlagResp, zapOpMeshResolve, respBytes)
		if err := writeLEFrame(conn, reply); err != nil {
			return
		}
	}
}

func TestWireCodec_QuasarZAPCompatibility(t *testing.T) {
	// 1. NodeID handshake matches quasar_zap.rs 80-byte ZAP v2 layout.
	hs := encodeNodeIDHandshake("hanzo-dns")
	if len(hs) != 80 {
		t.Fatalf("handshake len = %d, want 80", len(hs))
	}
	if string(hs[0:4]) != "ZAP\x00" {
		t.Fatalf("magic = %q, want ZAP\\x00", hs[0:4])
	}
	if got := binary.LittleEndian.Uint16(hs[4:6]); got != 2 {
		t.Fatalf("version = %d, want 2", got)
	}
	if got := binary.LittleEndian.Uint32(hs[8:12]); got != 16 {
		t.Fatalf("root_off = %d, want 16", got)
	}
	if got := binary.LittleEndian.Uint32(hs[12:16]); got != 80 {
		t.Fatalf("total_sz = %d, want 80", got)
	}
	if got := binary.LittleEndian.Uint32(hs[76:80]); got != uint32(len("hanzo-dns")) {
		t.Fatalf("id_len = %d, want %d", got, len("hanzo-dns"))
	}
	nodeID, ok := decodeNodeIDHandshake(hs)
	if !ok || nodeID != "hanzo-dns" {
		t.Fatalf("decodeNodeIDHandshake = (%q, %v), want (hanzo-dns, true)", nodeID, ok)
	}

	// 2. Correlated ZAP_OP_MESH_RESOLVE (0x56) request framing matches quasar_zap.rs + mesh_rns.rs.
	reqPayload, err := encodeMeshResolveReq("git.zt", CallerScope{})
	if err != nil {
		t.Fatalf("encodeMeshResolveReq: %v", err)
	}
	frame := encodeCorrelatedFrame(11, zapReqFlagReq, zapOpMeshResolve, reqPayload)
	if binary.LittleEndian.Uint32(frame[0:4]) != 11 {
		t.Fatalf("corr_id mismatch")
	}
	if binary.LittleEndian.Uint32(frame[4:8]) != 1 {
		t.Fatalf("flag mismatch")
	}
	if string(frame[8:12]) != "ZAP\x00" {
		t.Fatalf("inner ZAP magic mismatch")
	}
	if flags := binary.LittleEndian.Uint16(frame[14:16]); flags != (0x56 << 8) {
		t.Fatalf("flags = 0x%04x, want 0x5600", flags)
	}

	var buf bytes.Buffer
	if err := writeLEFrame(&buf, frame); err != nil {
		t.Fatalf("writeLEFrame: %v", err)
	}
	wireBytes := buf.Bytes()
	if binary.LittleEndian.Uint32(wireBytes[:4]) != uint32(len(frame)) {
		t.Fatalf("u32 LE length prefix mismatch")
	}
	readBack, err := readLEFrame(&buf)
	if err != nil {
		t.Fatalf("readLEFrame: %v", err)
	}
	cid, flag, op, payload, ok := decodeCorrelatedFrame(readBack)
	if !ok || cid != 11 || flag != zapReqFlagReq || op != zapOpMeshResolve {
		t.Fatalf("decodeCorrelatedFrame = (%d, %d, 0x%02x, %v)", cid, flag, op, ok)
	}
	decodedName, decodedScope, err := decodeMeshResolveReq(payload)
	if err != nil || decodedName != "git.zt" || !decodedScope.IsEmpty() {
		t.Fatalf("decodeMeshResolveReq = (%q, %+v, %v), want (git.zt, empty, nil)", decodedName, decodedScope, err)
	}

	// Authenticated 0x56 request carries (org, sub) caller identity.
	authPayload, err := encodeMeshResolveReq("app.acme.hanzo.zt", CallerScope{Org: "acme", Sub: "alice"})
	if err != nil {
		t.Fatalf("encodeMeshResolveReq(auth): %v", err)
	}
	authName, authScope, err := decodeMeshResolveReq(authPayload)
	if err != nil || authName != "app.acme.hanzo.zt" || authScope.Org != "acme" || authScope.Sub != "alice" {
		t.Fatalf("decodeMeshResolveReq(auth) = (%q, %+v, %v)", authName, authScope, err)
	}

	// 3. RnsResolveResponse round-trip matches mesh_rns.rs::RnsResolveResponse.
	wantResp := RnsResolveResponse{
		OK:    true,
		QName: "git.zt",
		Records: []ZtRecord{
			{
				DestHash:    "0123456789abcdef0123456789abcdef",
				RnsFQDN:     "0123456789abcdef0123456789abcdef.rns.zt",
				NodeName:    "dgx",
				IPs:         []string{"10.0.0.19", "fd00:1::19"},
				Ports:       []uint16{9182},
				Endpoints:   []string{"zap+pq://10.0.0.19:9182"},
				Services:    []string{"git"},
				Hops:        1,
				TTLSecs:     15,
				TimestampMs: 1798660800000,
			},
		},
	}
	encoded, err := encodeMeshResolveResp(wantResp)
	if err != nil {
		t.Fatalf("encodeMeshResolveResp: %v", err)
	}
	gotResp, err := decodeMeshResolveResp(encoded)
	if err != nil {
		t.Fatalf("decodeMeshResolveResp: %v", err)
	}
	if !gotResp.OK || gotResp.QName != "git.zt" || len(gotResp.Records) != 1 ||
		gotResp.Records[0].DestHash != "0123456789abcdef0123456789abcdef" ||
		gotResp.Records[0].NodeName != "dgx" ||
		len(gotResp.Records[0].IPs) != 2 || gotResp.Records[0].IPs[0] != "10.0.0.19" ||
		gotResp.Records[0].Ports[0] != 9182 || gotResp.Records[0].Hops != 1 ||
		gotResp.Records[0].Endpoints[0] != "zap+pq://10.0.0.19:9182" {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", gotResp, wantResp)
	}
}

func TestSetupParsing(t *testing.T) {
	auth := newMLDSAAuthority(t, "hanzo-mesh-ca", mldsa.MLDSA65(), nil)
	tlsDir := writePQTLSDir(t, auth, []string{"hanzo-dns.zt"})

	input := fmt.Sprintf(`rnszt zt. {
		endpoints zap+pq://dgx.zt:9182 zap+pq://evo.zt:9182 zap+pq://van.zt:9182
		tls_dir %s
		server_name hanzo-pq-zap.internal
		ttl 15s
		stale_ttl 5m
	}`, tlsDir)

	c := caddy.NewTestController("dns", input)
	r, err := parseRNSZT(c)
	if err != nil {
		t.Fatalf("parseRNSZT failed: %v", err)
	}
	defer r.Close()

	if len(r.endpoints) != 3 {
		t.Fatalf("len(endpoints) = %d, want 3", len(r.endpoints))
	}
	if r.ttl != 15*time.Second || r.staleTTL != 5*time.Minute {
		t.Fatalf("ttl=%v stale_ttl=%v, want 15s / 5m", r.ttl, r.staleTTL)
	}
	if r.serverName != "hanzo-pq-zap.internal" {
		t.Fatalf("server_name = %q, want hanzo-pq-zap.internal", r.serverName)
	}
	// Verify all 5 federated zones are covered.
	for _, probe := range []string{"git.zt.", "0123456789abcdef0123456789abcdef.rns.zt.", "dgx.hanzo.zt.", "validator-0.lux.zt.", "node-0.zoo.zt."} {
		if z := plugin.Zones(r.zones).Matches(probe); z == "" {
			t.Errorf("zone list %v failed to match %q", r.zones, probe)
		}
	}

	// Verify HANZO_PQ_FEDERATED_CA_DIR env var fallback when directive is omitted.
	fedDir := t.TempDir()
	luxCA := newMLDSAAuthority(t, "lux-env-ca", mldsa.MLDSA87(), []string{"lux.zt", ".lux.zt"})
	if err := os.WriteFile(filepath.Join(fedDir, "lux-root.crt"), luxCA.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvFederatedCADir, fedDir)
	envInput := fmt.Sprintf(`rnszt {
		endpoints zap+pq://validator-0.lux.zt:9182
		tls_dir %s
	}`, tlsDir)
	envR, err := parseRNSZT(caddy.NewTestController("dns", envInput))
	if err != nil {
		t.Fatalf("parseRNSZT with %s failed: %v", EnvFederatedCADir, err)
	}
	defer envR.Close()
	if envR.federatedCADir != fedDir {
		t.Fatalf("federatedCADir = %q, want %q", envR.federatedCADir, fedDir)
	}

	// Verify invalid configs fail closed.
	for _, bad := range []string{
		fmt.Sprintf(`rnszt zt. { tls_dir %s }`, tlsDir),
		fmt.Sprintf(`rnszt zt. { endpoints http://dgx.zt:9182; tls_dir %s }`, tlsDir),
		fmt.Sprintf(`rnszt zt. { endpoints grpc://dgx.zt:9182; tls_dir %s }`, tlsDir),
		fmt.Sprintf(`rnszt zt. { endpoints zap+pq://dgx.zt:9182; tls_dir %s; ttl -5s }`, tlsDir),
		fmt.Sprintf(`rnszt zt. { endpoints zap+pq://dgx.zt:9182; tls_dir %s; bogus_opt 1 }`, tlsDir),
	} {
		if _, err := parseRNSZT(caddy.NewTestController("dns", bad)); err == nil {
			t.Errorf("expected parse error for %q, got nil", bad)
		}
	}
}

func TestRNSZT_Synthesis_GitZT_And_RnsZT(t *testing.T) {
	auth := newMLDSAAuthority(t, "hanzo-mesh-ca", mldsa.MLDSA65(), nil)
	tlsDir := writePQTLSDir(t, auth, []string{"hanzo-dns.zt"})
	srvCert, _, _ := auth.issueLeaf(t, 2, "hanzod", x509.ExtKeyUsageServerAuth, []string{"hanzo-pq-zap.internal"})

	rnsHash := "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	rnsName := rnsHash + ".rns.zt"

	records := map[string][]ZtRecord{
		"git.zt": {
			{
				DestHash:  "11223344556677889900aabbccddeeff",
				RnsFQDN:   "11223344556677889900aabbccddeeff.rns.zt",
				NodeName:  "dgx",
				IPs:       []string{"10.0.0.19", "fd00:485a::19"},
				Ports:     []uint16{9182},
				Endpoints: []string{"zap+pq://10.0.0.19:9182"},
				Services:  []string{"git"},
				Hops:      1,
				TTLSecs:   15,
			},
		},
		rnsName: {
			{
				DestHash:  rnsHash,
				RnsFQDN:   rnsName,
				NodeName:  "evo",
				IPs:       []string{"10.0.0.57", "fd00:485a::57"},
				Ports:     []uint16{9654},
				Endpoints: []string{"zap+pq://10.0.0.57:9654"},
				Hops:      2,
				TTLSecs:   15,
			},
		},
	}

	srv := startMockHanzod(t, srvCert, auth.caPool, records)

	// Configure a dead first endpoint + live second endpoint to verify failover.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cfg := fmt.Sprintf(`rnszt zt. {
		endpoints zap+pq://%s zap+pq://%s
		tls_dir %s
		server_name hanzo-pq-zap.internal
		ttl 15s
		stale_ttl 5m
		fallthrough zt.
	}`, deadAddr, srv.addr, tlsDir)

	r, err := parseRNSZT(caddy.NewTestController("dns", cfg))
	if err != nil {
		t.Fatalf("parseRNSZT: %v", err)
	}
	defer r.Close()

	fallthroughHits := atomic.Int32{}
	r.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, req *dns.Msg) (int, error) {
		fallthroughHits.Add(1)
		m := new(dns.Msg).SetRcode(req, dns.RcodeNameError)
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})

	query := func(qname string, qtype uint16) *dns.Msg {
		t.Helper()
		req := new(dns.Msg).SetQuestion(qname, qtype)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		rc, err := r.ServeDNS(context.Background(), rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS(%s %s) rc=%d err=%v", qname, dns.TypeToString[qtype], rc, err)
		}
		if rec.Msg == nil {
			t.Fatalf("ServeDNS(%s %s) wrote nil reply", qname, dns.TypeToString[qtype])
		}
		return rec.Msg
	}

	// 1. git.zt A / AAAA / SRV (_zap._tcp.git.zt.) / TXT
	mA := query("git.zt.", dns.TypeA)
	if len(mA.Answer) != 1 || mA.Answer[0].(*dns.A).A.String() != "10.0.0.19" {
		t.Fatalf("git.zt A = %v, want 10.0.0.19", mA.Answer)
	}
	mAAAA := query("git.zt.", dns.TypeAAAA)
	if len(mAAAA.Answer) != 1 || mAAAA.Answer[0].(*dns.AAAA).AAAA.String() != "fd00:485a::19" {
		t.Fatalf("git.zt AAAA = %v, want fd00:485a::19", mAAAA.Answer)
	}
	mSRV := query("_zap._tcp.git.zt.", dns.TypeSRV)
	if len(mSRV.Answer) != 1 {
		t.Fatalf("_zap._tcp.git.zt SRV = %v, want 1 record", mSRV.Answer)
	}
	srvRR := mSRV.Answer[0].(*dns.SRV)
	if srvRR.Port != 9182 || srvRR.Target != "git.zt." {
		t.Fatalf("_zap._tcp.git.zt SRV = port=%d target=%q, want 9182 git.zt.", srvRR.Port, srvRR.Target)
	}
	if len(mSRV.Extra) != 2 {
		t.Fatalf("_zap._tcp.git.zt SRV extra glue = %v, want A+AAAA", mSRV.Extra)
	}
	mTXT := query("git.zt.", dns.TypeTXT)
	wantTXT := "dest_hash=11223344556677889900aabbccddeeff endpoint=zap+pq://10.0.0.19:9182 hops=1"
	if len(mTXT.Answer) != 1 || len(mTXT.Answer[0].(*dns.TXT).Txt) != 1 || mTXT.Answer[0].(*dns.TXT).Txt[0] != wantTXT {
		t.Fatalf("git.zt TXT = %v, want %q", mTXT.Answer, wantTXT)
	}

	// 2. <32hex>.rns.zt A / AAAA / SRV (_zap._tcp.<32hex>.rns.zt.) / TXT
	rnsFQDN := rnsName + "."
	mRnsA := query(rnsFQDN, dns.TypeA)
	if len(mRnsA.Answer) != 1 || mRnsA.Answer[0].(*dns.A).A.String() != "10.0.0.57" {
		t.Fatalf("%s A = %v, want 10.0.0.57", rnsFQDN, mRnsA.Answer)
	}
	mRnsAAAA := query(rnsFQDN, dns.TypeAAAA)
	if len(mRnsAAAA.Answer) != 1 || mRnsAAAA.Answer[0].(*dns.AAAA).AAAA.String() != "fd00:485a::57" {
		t.Fatalf("%s AAAA = %v, want fd00:485a::57", rnsFQDN, mRnsAAAA.Answer)
	}
	mRnsSRV := query("_zap._tcp."+rnsFQDN, dns.TypeSRV)
	if len(mRnsSRV.Answer) != 1 || mRnsSRV.Answer[0].(*dns.SRV).Port != 9654 || mRnsSRV.Answer[0].(*dns.SRV).Target != rnsFQDN {
		t.Fatalf("_zap._tcp.%s SRV = %v, want port=9654 target=%s", rnsFQDN, mRnsSRV.Answer, rnsFQDN)
	}
	mRnsTXT := query(rnsFQDN, dns.TypeTXT)
	wantRnsTXT := fmt.Sprintf("dest_hash=%s endpoint=zap+pq://10.0.0.57:9654 hops=2", rnsHash)
	if len(mRnsTXT.Answer) != 1 || mRnsTXT.Answer[0].(*dns.TXT).Txt[0] != wantRnsTXT {
		t.Fatalf("%s TXT = %v, want %q", rnsFQDN, mRnsTXT.Answer, wantRnsTXT)
	}

	// 3. NXDOMAIN triggers fallthrough.
	mMiss := query("missing.zt.", dns.TypeA)
	if mMiss.Rcode != dns.RcodeNameError || fallthroughHits.Load() != 1 {
		t.Fatalf("missing.zt rcode=%d fallthroughHits=%d, want NXDOMAIN and 1", mMiss.Rcode, fallthroughHits.Load())
	}
}

func TestRNSZT_FederatedCrossOrgResolution_And_NameConstraints(t *testing.T) {
	// Primary local mesh CA (for client identity + .rns.zt peer).
	primaryCA := newMLDSAAuthority(t, "hanzo-primary-ca", mldsa.MLDSA65(), nil)
	tlsDir := writePQTLSDir(t, primaryCA, []string{"hanzo-dns.zt"})

	// Three isolated per-org ML-DSA-87 root CAs with strict RFC 5280 Name Constraints.
	hanzoCA := newMLDSAAuthority(t, "hanzo-org-root", mldsa.MLDSA87(), []string{"hanzo.zt", ".hanzo.zt"})
	luxCA := newMLDSAAuthority(t, "lux-org-root", mldsa.MLDSA87(), []string{"lux.zt", ".lux.zt"})
	zooCA := newMLDSAAuthority(t, "zoo-org-root", mldsa.MLDSA87(), []string{"zoo.zt", ".zoo.zt"})

	fedDir := t.TempDir()
	for org, ca := range map[string]pqAuthority{"hanzo": hanzoCA, "lux": luxCA, "zoo": zooCA} {
		if err := os.WriteFile(filepath.Join(fedDir, org+".crt"), ca.caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	destHashHex := "f0e1d2c3b4a5968778695a4b3c2d1e0f"
	rnsFQDN := destHashHex + ".rns.zt"

	hanzoSrvCert, _, _ := hanzoCA.issueLeaf(t, 20, "dgx.hanzo.zt", x509.ExtKeyUsageServerAuth, []string{"dgx.hanzo.zt"})
	luxSrvCert, _, _ := luxCA.issueLeaf(t, 21, "validator-0.lux.zt", x509.ExtKeyUsageServerAuth, []string{"validator-0.lux.zt"})
	zooSrvCert, _, _ := zooCA.issueLeaf(t, 22, "node-0.zoo.zt", x509.ExtKeyUsageServerAuth, []string{"node-0.zoo.zt"})
	rnsSrvCert, _, _ := primaryCA.issueLeaf(t, 23, "rns-relay", x509.ExtKeyUsageServerAuth, []string{"hanzo-pq-zap.internal"})

	hanzoSrv := startMockHanzod(t, hanzoSrvCert, primaryCA.caPool, map[string][]ZtRecord{
		"dgx.hanzo.zt": {{
			DestHash:  "10101010101010101010101010101010",
			RnsFQDN:   "10101010101010101010101010101010.rns.zt",
			NodeName:  "dgx",
			IPs:       []string{"10.0.0.19", "fd00:1::19"},
			Ports:     []uint16{9182},
			Endpoints: []string{"zap+pq://10.0.0.19:9182"},
			Hops:      1,
		}},
	})
	luxSrv := startMockHanzod(t, luxSrvCert, primaryCA.caPool, map[string][]ZtRecord{
		"validator-0.lux.zt": {{
			DestHash:  "20202020202020202020202020202020",
			RnsFQDN:   "20202020202020202020202020202020.rns.zt",
			NodeName:  "validator-0",
			IPs:       []string{"10.10.0.10", "fd00:2::10"},
			Ports:     []uint16{9182},
			Endpoints: []string{"zap+pq://10.10.0.10:9182"},
			Hops:      2,
		}},
	})
	zooSrv := startMockHanzod(t, zooSrvCert, primaryCA.caPool, map[string][]ZtRecord{
		"node-0.zoo.zt": {{
			DestHash:  "30303030303030303030303030303030",
			RnsFQDN:   "30303030303030303030303030303030.rns.zt",
			NodeName:  "node-0",
			IPs:       []string{"10.20.0.20", "fd00:3::20"},
			Ports:     []uint16{9182},
			Endpoints: []string{"zap+pq://10.20.0.20:9182"},
			Hops:      3,
		}},
	})
	rnsSrv := startMockHanzod(t, rnsSrvCert, primaryCA.caPool, map[string][]ZtRecord{
		rnsFQDN: {{
			DestHash:  destHashHex,
			RnsFQDN:   rnsFQDN,
			NodeName:  "ext-peer",
			IPs:       []string{"10.30.0.30", "fd00:4::30"},
			Ports:     []uint16{9182},
			Endpoints: []string{"zap+pq://10.30.0.30:9182"},
			Hops:      4,
		}},
	})

	cfg := fmt.Sprintf(`rnszt zt. {
		endpoints zap+pq://dgx.hanzo.zt:9182 zap+pq://validator-0.lux.zt:9182 zap+pq://node-0.zoo.zt:9182 zap+pq://%s
		tls_dir %s
		federated_ca_dir %s
		server_name hanzo-pq-zap.internal
		ttl 15s
		stale_ttl 5m
	}`, rnsSrv.addr, tlsDir, fedDir)

	r, err := parseRNSZT(caddy.NewTestController("dns", cfg))
	if err != nil {
		t.Fatalf("parseRNSZT federated: %v", err)
	}
	defer r.Close()

	// Route org-scoped virtual endpoints to their loopback Pure-PQ servers.
	meshClient := r.backend.(*zapMeshClient)
	routeMap := map[string]string{
		"dgx.hanzo.zt:9182":       hanzoSrv.addr,
		"validator-0.lux.zt:9182": luxSrv.addr,
		"node-0.zoo.zt:9182":      zooSrv.addr,
	}
	for _, peer := range meshClient.peers {
		if target, ok := routeMap[peer.ep.addr]; ok {
			dst := target
			peer.dialRaw = func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", dst)
			}
		}
	}

	cases := []struct {
		name     string
		wantIPv4 string
		wantIPv6 string
		wantTXT  string
	}{
		{
			name:     "dgx.hanzo.zt.",
			wantIPv4: "10.0.0.19",
			wantIPv6: "fd00:1::19",
			wantTXT:  "dest_hash=10101010101010101010101010101010 endpoint=zap+pq://10.0.0.19:9182 hops=1",
		},
		{
			name:     "validator-0.lux.zt.",
			wantIPv4: "10.10.0.10",
			wantIPv6: "fd00:2::10",
			wantTXT:  "dest_hash=20202020202020202020202020202020 endpoint=zap+pq://10.10.0.10:9182 hops=2",
		},
		{
			name:     "node-0.zoo.zt.",
			wantIPv4: "10.20.0.20",
			wantIPv6: "fd00:3::20",
			wantTXT:  "dest_hash=30303030303030303030303030303030 endpoint=zap+pq://10.20.0.20:9182 hops=3",
		},
		{
			name:     rnsFQDN + ".",
			wantIPv4: "10.30.0.30",
			wantIPv6: "fd00:4::30",
			wantTXT:  fmt.Sprintf("dest_hash=%s endpoint=zap+pq://10.30.0.30:9182 hops=4", destHashHex),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recA := dnstest.NewRecorder(&test.ResponseWriter{})
			rc, err := r.ServeDNS(context.Background(), recA, new(dns.Msg).SetQuestion(tc.name, dns.TypeA))
			if err != nil || rc != dns.RcodeSuccess || len(recA.Msg.Answer) != 1 || recA.Msg.Answer[0].(*dns.A).A.String() != tc.wantIPv4 {
				t.Fatalf("A %s: rc=%d err=%v ans=%v want %s", tc.name, rc, err, recA.Msg, tc.wantIPv4)
			}

			recAAAA := dnstest.NewRecorder(&test.ResponseWriter{})
			rc, err = r.ServeDNS(context.Background(), recAAAA, new(dns.Msg).SetQuestion(tc.name, dns.TypeAAAA))
			if err != nil || rc != dns.RcodeSuccess || len(recAAAA.Msg.Answer) != 1 || recAAAA.Msg.Answer[0].(*dns.AAAA).AAAA.String() != tc.wantIPv6 {
				t.Fatalf("AAAA %s: rc=%d err=%v ans=%v want %s", tc.name, rc, err, recAAAA.Msg, tc.wantIPv6)
			}

			recSRV := dnstest.NewRecorder(&test.ResponseWriter{})
			rc, err = r.ServeDNS(context.Background(), recSRV, new(dns.Msg).SetQuestion("_zap._tcp."+tc.name, dns.TypeSRV))
			if err != nil || rc != dns.RcodeSuccess || len(recSRV.Msg.Answer) != 1 || recSRV.Msg.Answer[0].(*dns.SRV).Target != tc.name {
				t.Fatalf("SRV %s: rc=%d err=%v ans=%v", tc.name, rc, err, recSRV.Msg)
			}

			recTXT := dnstest.NewRecorder(&test.ResponseWriter{})
			rc, err = r.ServeDNS(context.Background(), recTXT, new(dns.Msg).SetQuestion(tc.name, dns.TypeTXT))
			if err != nil || rc != dns.RcodeSuccess || len(recTXT.Msg.Answer) != 1 || recTXT.Msg.Answer[0].(*dns.TXT).Txt[0] != tc.wantTXT {
				t.Fatalf("TXT %s: rc=%d err=%v ans=%v want %q", tc.name, rc, err, recTXT.Msg, tc.wantTXT)
			}
		})
	}

	// Verify strict Name Constraint scoping rejects an overly broad / cross-org CA at load time.
	t.Run("rejects cross-org permitted DNS domain on federated CA", func(t *testing.T) {
		badFedDir := t.TempDir()
		rogueLuxCA := newMLDSAAuthority(t, "rogue-lux-ca", mldsa.MLDSA87(), []string{"hanzo.zt"})
		if err := os.WriteFile(filepath.Join(badFedDir, "lux.crt"), rogueLuxCA.caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		badCfg := fmt.Sprintf(`rnszt zt. {
			endpoints zap+pq://validator-0.lux.zt:9182
			tls_dir %s
			federated_ca_dir %s
		}`, tlsDir, badFedDir)
		_, err := parseRNSZT(caddy.NewTestController("dns", badCfg))
		if err == nil || !errors.Is(err, ErrNameConstraintViolation) {
			t.Fatalf("expected ErrNameConstraintViolation, got %v", err)
		}
	})

	// Verify cross-org forged leaf cert (Lux CA attempting to sign dgx.hanzo.zt) fails closed.
	t.Run("rejects cross-org forged server certificate", func(t *testing.T) {
		unconstrainedLux := newMLDSAAuthority(t, "lux-unconstrained-ca", mldsa.MLDSA87(), nil)
		forgedCert, _, _ := unconstrainedLux.issueLeaf(t, 99, "dgx.hanzo.zt", x509.ExtKeyUsageServerAuth, []string{"dgx.hanzo.zt"})
		forgedSrv := startMockHanzod(t, forgedCert, primaryCA.caPool, map[string][]ZtRecord{
			"dgx.hanzo.zt": {{NodeName: "dgx", IPs: []string{"198.51.100.99"}}},
		})

		isoCfg := fmt.Sprintf(`rnszt hanzo.zt. {
			endpoints zap+pq://dgx.hanzo.zt:9182
			tls_dir %s
			federated_ca_dir %s
			timeout 2s
		}`, tlsDir, fedDir)
		isoR, err := parseRNSZT(caddy.NewTestController("dns", isoCfg))
		if err != nil {
			t.Fatalf("parseRNSZT: %v", err)
		}
		defer isoR.Close()

		isoClient := isoR.backend.(*zapMeshClient)
		isoClient.peers[0].dialRaw = func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", forgedSrv.addr)
		}

		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		rc, err := isoR.ServeDNS(context.Background(), rec, new(dns.Msg).SetQuestion("dgx.hanzo.zt.", dns.TypeA))
		if err == nil || rc != dns.RcodeServerFailure {
			t.Fatalf("expected SERVFAIL on cross-org forged cert, got rc=%d err=%v", rc, err)
		}
		if forgedSrv.queries.Load() != 0 {
			t.Fatalf("forged server received %d queries, want 0", forgedSrv.queries.Load())
		}
	})

	// Verify verifyPeerOrgScope rejects multi-SAN cross-org certificate even if signed by org CA.
	t.Run("rejects out-of-scope SAN on org leaf certificate", func(t *testing.T) {
		unconstrainedLux := newMLDSAAuthority(t, "lux-ca-nosub", mldsa.MLDSA87(), nil)
		badLeaf, _, _ := unconstrainedLux.issueLeaf(t, 100, "validator-0.lux.zt", x509.ExtKeyUsageServerAuth, []string{"validator-0.lux.zt", "dgx.hanzo.zt"})
		if err := verifyPeerOrgScope(badLeaf.Leaf, "lux"); !errors.Is(err, ErrNameConstraintViolation) {
			t.Fatalf("expected ErrNameConstraintViolation for cross-org SAN, got %v", err)
		}
		rnsLeaf, _, _ := unconstrainedLux.issueLeaf(t, 101, "ext.rns.zt", x509.ExtKeyUsageServerAuth, []string{rnsFQDN})
		if err := verifyPeerOrgScope(rnsLeaf.Leaf, "lux"); !errors.Is(err, ErrNameConstraintViolation) {
			t.Fatalf("expected ErrNameConstraintViolation for .rns.zt SAN under org CA, got %v", err)
		}
	})
}

func TestRNSZT_StaleCacheSurvival_OnBackendOutage(t *testing.T) {
	auth := newMLDSAAuthority(t, "hanzo-stale-ca", mldsa.MLDSA65(), nil)
	tlsDir := writePQTLSDir(t, auth, []string{"hanzo-dns.zt"})
	srvCert, _, _ := auth.issueLeaf(t, 2, "hanzod", x509.ExtKeyUsageServerAuth, []string{"hanzo-pq-zap.internal"})

	rnsHash := "00112233445566778899aabbccddeeff"
	rnsName := rnsHash + ".rns.zt"

	srv := startMockHanzod(t, srvCert, auth.caPool, map[string][]ZtRecord{
		"git.zt": {{
			DestHash:  "aabbccddeeff00112233445566778899",
			RnsFQDN:   "aabbccddeeff00112233445566778899.rns.zt",
			NodeName:  "dgx",
			IPs:       []string{"10.0.0.19"},
			Ports:     []uint16{9182},
			Endpoints: []string{"zap+pq://10.0.0.19:9182"},
			Hops:      1,
		}},
		rnsName: {{
			DestHash:  rnsHash,
			RnsFQDN:   rnsName,
			NodeName:  "van",
			IPs:       []string{"10.0.0.235"},
			Ports:     []uint16{9182},
			Endpoints: []string{"zap+pq://10.0.0.235:9182"},
			Hops:      2,
		}},
	})

	cfg := fmt.Sprintf(`rnszt zt. {
		endpoints zap+pq://%s
		tls_dir %s
		server_name hanzo-pq-zap.internal
		ttl 15s
		stale_ttl 5m
		timeout 500ms
	}`, srv.addr, tlsDir)

	r, err := parseRNSZT(caddy.NewTestController("dns", cfg))
	if err != nil {
		t.Fatalf("parseRNSZT: %v", err)
	}
	defer r.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC)
	r.cache.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	// 1. Prime cache while hanzod is online.
	for _, tc := range []struct{ q, ip string }{
		{"git.zt.", "10.0.0.19"},
		{rnsName + ".", "10.0.0.235"},
	} {
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		rc, err := r.ServeDNS(context.Background(), rec, new(dns.Msg).SetQuestion(tc.q, dns.TypeA))
		if err != nil || rc != dns.RcodeSuccess || len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.A).A.String() != tc.ip {
			t.Fatalf("prime %s failed: rc=%d err=%v msg=%v", tc.q, rc, err, rec.Msg)
		}
	}

	// 2. Kill mock hanzod completely (simulates backend outage / peer flap).
	srv.Stop()

	// 3. Within fresh ttl (+5s): served from fresh cache.
	advance(5 * time.Second)
	recFresh := dnstest.NewRecorder(&test.ResponseWriter{})
	if rc, err := r.ServeDNS(context.Background(), recFresh, new(dns.Msg).SetQuestion("git.zt.", dns.TypeA)); err != nil || rc != dns.RcodeSuccess || recFresh.Msg.Answer[0].(*dns.A).A.String() != "10.0.0.19" {
		t.Fatalf("fresh cache hit failed during outage: rc=%d err=%v msg=%v", rc, err, recFresh.Msg)
	}

	// 4. Past ttl (+60s total), within stale_ttl (5m): stale-while-revalidate MUST survive outage!
	advance(55 * time.Second)
	for _, tc := range []struct{ q, ip string }{
		{"git.zt.", "10.0.0.19"},
		{rnsName + ".", "10.0.0.235"},
	} {
		recStale := dnstest.NewRecorder(&test.ResponseWriter{})
		rc, err := r.ServeDNS(context.Background(), recStale, new(dns.Msg).SetQuestion(tc.q, dns.TypeA))
		if err != nil || rc != dns.RcodeSuccess || len(recStale.Msg.Answer) != 1 || recStale.Msg.Answer[0].(*dns.A).A.String() != tc.ip {
			t.Fatalf("stale survival %s failed: rc=%d err=%v msg=%v", tc.q, rc, err, recStale.Msg)
		}
	}

	// 5. Past ttl + stale_ttl (+10m): cache expired and backend still dead -> SERVFAIL.
	advance(10 * time.Minute)
	recExpired := dnstest.NewRecorder(&test.ResponseWriter{})
	rc, err := r.ServeDNS(context.Background(), recExpired, new(dns.Msg).SetQuestion("git.zt.", dns.TypeA))
	if err == nil || rc != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL after stale_ttl expiry with dead backend, got rc=%d err=%v", rc, err)
	}
}

func TestRNSZT_FailClosed_RejectsClassicalP256(t *testing.T) {
	pqAuth := newMLDSAAuthority(t, "hanzo-pq-ca", mldsa.MLDSA65(), nil)
	_, p256CertPEM, p256KeyPEM := generateClassicalP256Cert(t, "p256-client", false, []string{"hanzo-dns.zt"})
	_, p256CAPEM, _ := generateClassicalP256Cert(t, "p256-ca", true, nil)

	t.Run("rejects ECDSA P-256 client certificate in tls_dir", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "ca.crt"), pqAuth.caPEM, 0o600)
		_ = os.WriteFile(filepath.Join(dir, "tls.crt"), p256CertPEM, 0o600)
		_ = os.WriteFile(filepath.Join(dir, "tls.key"), p256KeyPEM, 0o600)

		cfg := fmt.Sprintf(`rnszt zt. {
			endpoints zap+pq://127.0.0.1:9182
			tls_dir %s
		}`, dir)
		_, err := parseRNSZT(caddy.NewTestController("dns", cfg))
		if err == nil || !errors.Is(err, zaptransport.ErrPurePQRequired) {
			t.Fatalf("expected ErrPurePQRequired for P-256 client cert, got %v", err)
		}
	})

	t.Run("rejects ECDSA P-256 CA certificate in tls_dir", func(t *testing.T) {
		dir := writePQTLSDir(t, pqAuth, []string{"hanzo-dns.zt"})
		_ = os.WriteFile(filepath.Join(dir, "ca.crt"), p256CAPEM, 0o600)

		cfg := fmt.Sprintf(`rnszt zt. {
			endpoints zap+pq://127.0.0.1:9182
			tls_dir %s
		}`, dir)
		_, err := parseRNSZT(caddy.NewTestController("dns", cfg))
		if err == nil || !errors.Is(err, zaptransport.ErrPurePQRequired) {
			t.Fatalf("expected ErrPurePQRequired for P-256 CA cert, got %v", err)
		}
	})

	t.Run("rejects ECDSA P-256 federated CA in federated_ca_dir", func(t *testing.T) {
		tlsDir := writePQTLSDir(t, pqAuth, []string{"hanzo-dns.zt"})
		fedDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(fedDir, "lux.crt"), p256CAPEM, 0o600)

		cfg := fmt.Sprintf(`rnszt zt. {
			endpoints zap+pq://validator-0.lux.zt:9182
			tls_dir %s
			federated_ca_dir %s
		}`, tlsDir, fedDir)
		_, err := parseRNSZT(caddy.NewTestController("dns", cfg))
		if err == nil || !errors.Is(err, zaptransport.ErrPurePQRequired) {
			t.Fatalf("expected ErrPurePQRequired for P-256 federated CA, got %v", err)
		}
	})

	t.Run("rejects classical P-256 TLS 1.3 server handshake on wire", func(t *testing.T) {
		tlsDir := writePQTLSDir(t, pqAuth, []string{"hanzo-dns.zt"})
		p256SrvCert, _, _ := generateClassicalP256Cert(t, "hanzo-pq-zap.internal", false, []string{"hanzo-pq-zap.internal"})

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		// Classical P-256-only TLS 1.3 server (banned key exchange + banned cert).
		classicalLn := tls.NewListener(rawLn, &tls.Config{
			Certificates:     []tls.Certificate{p256SrvCert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		})
		var serverHandled atomic.Int32
		go func() {
			for {
				c, acceptErr := classicalLn.Accept()
				if acceptErr != nil {
					return
				}
				go func(nc net.Conn) {
					defer nc.Close()
					if err := nc.(*tls.Conn).Handshake(); err == nil {
						serverHandled.Add(1)
					}
				}(c)
			}
		}()
		t.Cleanup(func() { _ = classicalLn.Close() })

		cfg := fmt.Sprintf(`rnszt zt. {
			endpoints zap+pq://%s
			tls_dir %s
			server_name hanzo-pq-zap.internal
			timeout 2s
		}`, rawLn.Addr().String(), tlsDir)
		r, err := parseRNSZT(caddy.NewTestController("dns", cfg))
		if err != nil {
			t.Fatalf("parseRNSZT: %v", err)
		}
		defer r.Close()

		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		rc, err := r.ServeDNS(context.Background(), rec, new(dns.Msg).SetQuestion("git.zt.", dns.TypeA))
		if err == nil || rc != dns.RcodeServerFailure {
			t.Fatalf("expected SERVFAIL against classical P-256 server, got rc=%d err=%v", rc, err)
		}
		if serverHandled.Load() != 0 {
			t.Fatalf("classical P-256 handshake unexpectedly succeeded %d times", serverHandled.Load())
		}
	})
}

func TestRNSZT_MultiTenantPrivacy_ZeroEnumeration(t *testing.T) {
	auth := newMLDSAAuthority(t, "hanzo-tenant-ca", mldsa.MLDSA65(), nil)
	tlsDir := writePQTLSDir(t, auth, []string{"hanzo-dns.zt"})
	srvCert, _, _ := auth.issueLeaf(t, 2, "hanzod", x509.ExtKeyUsageServerAuth, []string{"hanzo-pq-zap.internal"})

	srv := startMockHanzod(t, srvCert, auth.caPool, nil)
	srv.mu.Lock()
	srv.scopedRecords = map[string]map[string][]ZtRecord{
		"acme": {
			"app.acme.hanzo.zt": {{
				DestHash:  "aaaa1111bbbb2222cccc3333dddd4444",
				RnsFQDN:   "aaaa1111bbbb2222cccc3333dddd4444.rns.zt",
				NodeName:  "app",
				IPs:       []string{"10.99.1.10", "fd00:99::10"},
				Ports:     []uint16{9182},
				Endpoints: []string{"zap+pq://10.99.1.10:9182"},
				Hops:      1,
			}},
			"vault.zt": {{
				DestHash:  "eeee5555ffff66660000111122223333",
				RnsFQDN:   "eeee5555ffff66660000111122223333.rns.zt",
				NodeName:  "vault",
				IPs:       []string{"10.99.2.20"},
				Ports:     []uint16{9182},
				Endpoints: []string{"zap+pq://10.99.2.20:9182"},
				Hops:      1,
			}},
		},
	}
	srv.mu.Unlock()

	cfg := fmt.Sprintf(`rnszt zt. {
		endpoints zap+pq://%s
		tls_dir %s
		server_name hanzo-pq-zap.internal
		ttl 15s
		stale_ttl 5m
		fallthrough zt.
	}`, srv.addr, tlsDir)

	r, err := parseRNSZT(caddy.NewTestController("dns", cfg))
	if err != nil {
		t.Fatalf("parseRNSZT: %v", err)
	}
	defer r.Close()

	// Ensure private tenant NXDOMAIN never leaks through fallthrough.
	fallthroughCalled := atomic.Int32{}
	r.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, req *dns.Msg) (int, error) {
		fallthroughCalled.Add(1)
		m := new(dns.Msg).SetReply(req)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("203.0.113.250"),
		}}
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})

	// 1. Tenant A (org="acme", sub="alice" propagated via ServerZAP CallerIdentity)
	//    resolves app.acme.hanzo.zt -> succeeds and populates Tenant A's scoped cache.
	ctxTenantA := dnsserver.WithCallerIdentity(context.Background(), dnsserver.CallerIdentity{
		Org: "acme",
		Sub: "alice",
	})
	recA := dnstest.NewRecorder(&test.ResponseWriter{})
	rc, err := r.ServeDNS(ctxTenantA, recA, new(dns.Msg).SetQuestion("app.acme.hanzo.zt.", dns.TypeA))
	if err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("Tenant A ServeDNS failed: rc=%d err=%v", rc, err)
	}
	if recA.Msg == nil || recA.Msg.Rcode != dns.RcodeSuccess || len(recA.Msg.Answer) != 1 || recA.Msg.Answer[0].(*dns.A).A.String() != "10.99.1.10" {
		t.Fatalf("Tenant A answer = %v, want 10.99.1.10", recA.Msg)
	}
	srv.mu.Lock()
	gotScope := srv.lastScope
	srv.mu.Unlock()
	if gotScope.Org != "acme" || gotScope.Sub != "alice" {
		t.Fatalf("backend received caller scope %+v, want {Org:acme Sub:alice}", gotScope)
	}

	queriesAfterA := srv.queries.Load()

	// 2. Tenant B (org="beta", sub="bob") queries the EXACT SAME cached name
	//    app.acme.hanzo.zt -> MUST NEVER receive Tenant A's cache entry, MUST get
	//    blind NXDOMAIN identical to a non-existent name (zero existence oracle).
	ctxTenantB := dnsserver.WithCallerIdentity(context.Background(), dnsserver.CallerIdentity{
		Org: "beta",
		Sub: "bob",
	})
	recB := dnstest.NewRecorder(&test.ResponseWriter{})
	rc, err = r.ServeDNS(ctxTenantB, recB, new(dns.Msg).SetQuestion("app.acme.hanzo.zt.", dns.TypeA))
	if err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("Tenant B ServeDNS unexpected error: rc=%d err=%v", rc, err)
	}
	if recB.Msg == nil || recB.Msg.Rcode != dns.RcodeNameError || len(recB.Msg.Answer) != 0 {
		t.Fatalf("Tenant B MUST receive blind NXDOMAIN for app.acme.hanzo.zt, got %v", recB.Msg)
	}
	if srv.queries.Load() != queriesAfterA {
		t.Fatalf("unauthorized Tenant B query hit backend (queries %d -> %d)", queriesAfterA, srv.queries.Load())
	}

	// Compare against a truly non-existent private name: identical Rcode, empty
	// Answer, identical authoritative SOA (zero existence oracle).
	recNonExist := dnstest.NewRecorder(&test.ResponseWriter{})
	rc, err = r.ServeDNS(ctxTenantB, recNonExist, new(dns.Msg).SetQuestion("nonexistent.acme.hanzo.zt.", dns.TypeA))
	if err != nil || rc != dns.RcodeSuccess || recNonExist.Msg.Rcode != recB.Msg.Rcode || len(recNonExist.Msg.Ns) != len(recB.Msg.Ns) {
		t.Fatalf("existence oracle mismatch: unauth=%v vs nonexistent=%v", recB.Msg, recNonExist.Msg)
	}

	// 3. Unauthenticated caller querying app.acme.hanzo.zt -> blind NXDOMAIN.
	recAnon := dnstest.NewRecorder(&test.ResponseWriter{})
	rc, err = r.ServeDNS(context.Background(), recAnon, new(dns.Msg).SetQuestion("app.acme.hanzo.zt.", dns.TypeA))
	if err != nil || rc != dns.RcodeSuccess || recAnon.Msg.Rcode != dns.RcodeNameError || len(recAnon.Msg.Answer) != 0 {
		t.Fatalf("anonymous caller MUST receive blind NXDOMAIN, got rc=%d err=%v msg=%v", rc, err, recAnon.Msg)
	}
	if fallthroughCalled.Load() != 0 {
		t.Fatalf("private tenant query leaked into fallthrough %d times", fallthroughCalled.Load())
	}

	// 4. Backend-scoped private 2-label name (vault.zt): Tenant A caches it under
	//    (acme/alice, vault.zt); Tenant B MUST miss Tenant A's cache, send its own
	//    (beta/bob) scope over 0x56, and receive NXDOMAIN without reading Tenant A's IP.
	recVaultA := dnstest.NewRecorder(&test.ResponseWriter{})
	rc, err = r.ServeDNS(ctxTenantA, recVaultA, new(dns.Msg).SetQuestion("vault.zt.", dns.TypeA))
	if err != nil || rc != dns.RcodeSuccess || len(recVaultA.Msg.Answer) != 1 || recVaultA.Msg.Answer[0].(*dns.A).A.String() != "10.99.2.20" {
		t.Fatalf("Tenant A vault.zt = %v, want 10.99.2.20", recVaultA.Msg)
	}
	// Disable fallthrough so NXDOMAIN is returned directly by rnszt.
	r.Fall.Zones = nil
	recVaultB := dnstest.NewRecorder(&test.ResponseWriter{})
	rc, err = r.ServeDNS(ctxTenantB, recVaultB, new(dns.Msg).SetQuestion("vault.zt.", dns.TypeA))
	if err != nil || rc != dns.RcodeSuccess || recVaultB.Msg.Rcode != dns.RcodeNameError || len(recVaultB.Msg.Answer) != 0 {
		t.Fatalf("Tenant B MUST NOT read Tenant A cached vault.zt, got rc=%d err=%v msg=%v", rc, err, recVaultB.Msg)
	}
	srv.mu.Lock()
	gotScopeB := srv.lastScope
	srv.mu.Unlock()
	if gotScopeB.Org != "beta" || gotScopeB.Sub != "bob" {
		t.Fatalf("backend received scope %+v for Tenant B, want {Org:beta Sub:bob}", gotScopeB)
	}
}
