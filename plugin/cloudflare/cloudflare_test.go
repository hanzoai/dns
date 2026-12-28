package cloudflare

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/dnstest"
	"github.com/hanzoai/dns/plugin/pkg/fall"
	"github.com/hanzoai/dns/plugin/pkg/transport"
	"github.com/hanzoai/dns/plugin/test"
	"github.com/miekg/dns"
	"zap-proto.io/go/rpc"
	zaptransport "zap-proto.io/go/transport"
)

// mockCloudflareServer simulates Cloudflare API v4 with strict bearer auth,
// pagination, record CRUD, and write-call telemetry.
type mockCloudflareServer struct {
	server *httptest.Server

	mu         sync.Mutex
	token      string
	zones      map[string]Zone
	records    map[string][]Record
	nextID     int
	writeCalls int
	pageSize   int
}

func newMockCloudflareServer(t *testing.T, token string) *mockCloudflareServer {
	t.Helper()
	m := &mockCloudflareServer{
		token:    token,
		zones:    make(map[string]Zone),
		records:  make(map[string][]Record),
		nextID:   100,
		pageSize: 100,
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockCloudflareServer) addZone(z Zone, recs ...Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.zones[z.ID] = z
	copied := make([]Record, len(recs))
	for i, r := range recs {
		r.ZoneID = z.ID
		r.ZoneName = z.Name
		copied[i] = r
	}
	m.records[z.ID] = copied
}

func (m *mockCloudflareServer) writes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.writeCalls
}

func (m *mockCloudflareServer) resetWrites() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeCalls = 0
}

func (m *mockCloudflareServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Header.Get("Authorization") != "Bearer "+m.token {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": false,
			"errors":  []map[string]any{{"code": 10000, "message": "Authentication error"}},
		})
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	path = strings.TrimSuffix(path, "/")
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")

	m.mu.Lock()
	defer m.mu.Unlock()

	// GET /zones
	if len(parts) == 1 && parts[0] == "zones" && r.Method == http.MethodGet {
		nameFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("name")))
		var list []Zone
		for _, z := range m.zones {
			if nameFilter != "" && !strings.EqualFold(z.Name, nameFilter) {
				continue
			}
			list = append(list, z)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  list,
			"result_info": map[string]int{
				"page": 1, "per_page": 50, "count": len(list), "total_count": len(list), "total_pages": 1,
			},
		})
		return
	}

	// GET /zones/{id}
	if len(parts) == 2 && parts[0] == "zones" && r.Method == http.MethodGet {
		z, ok := m.zones[parts[1]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"errors":  []map[string]any{{"code": 7003, "message": "Could not route to /zones/" + parts[1]}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": z})
		return
	}

	// /zones/{id}/dns_records
	if len(parts) == 3 && parts[0] == "zones" && parts[2] == "dns_records" {
		z, ok := m.zones[parts[1]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"errors":  []map[string]any{{"code": 7003, "message": "Zone not found"}},
			})
			return
		}
		switch r.Method {
		case http.MethodGet:
			all := m.records[z.ID]
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page < 1 {
				page = 1
			}
			perPage := m.pageSize
			if perPage <= 0 {
				perPage = 100
			}
			totalPages := (len(all) + perPage - 1) / perPage
			if totalPages == 0 {
				totalPages = 1
			}
			start := (page - 1) * perPage
			end := start + perPage
			if start > len(all) {
				start = len(all)
			}
			if end > len(all) {
				end = len(all)
			}
			batch := all[start:end]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  batch,
				"result_info": map[string]int{
					"page": page, "per_page": perPage, "count": len(batch),
					"total_count": len(all), "total_pages": totalPages,
				},
			})
			return

		case http.MethodPost:
			m.writeCalls++
			var rec Record
			if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 1004, "message": "bad json"}}})
				return
			}
			m.nextID++
			rec.ID = fmt.Sprintf("rec%d", m.nextID)
			rec.ZoneID = z.ID
			rec.ZoneName = z.Name
			rec.Name = canonicalRecordName(rec.Name, z.Name)
			if rec.TTL == 0 {
				rec.TTL = 1
			}
			m.records[z.ID] = append(m.records[z.ID], rec)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": rec})
			return
		}
	}

	// /zones/{id}/dns_records/{recID}
	if len(parts) == 4 && parts[0] == "zones" && parts[2] == "dns_records" {
		z, ok := m.zones[parts[1]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 7003, "message": "Zone not found"}}})
			return
		}
		recID := parts[3]
		recs := m.records[z.ID]
		idx := -1
		for i := range recs {
			if recs[i].ID == recID {
				idx = i
				break
			}
		}
		if idx < 0 {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 81044, "message": "Record does not exist"}}})
			return
		}

		switch r.Method {
		case http.MethodPatch:
			m.writeCalls++
			var patch RecordPatch
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			cur := recs[idx]
			if patch.Name != nil {
				cur.Name = canonicalRecordName(*patch.Name, z.Name)
			}
			if patch.Type != nil {
				cur.Type = strings.ToUpper(*patch.Type)
			}
			if patch.Content != nil {
				cur.Content = *patch.Content
			}
			if patch.TTL != nil {
				cur.TTL = *patch.TTL
			}
			if patch.Proxied != nil {
				cur.Proxied = *patch.Proxied
			}
			if patch.Priority != nil {
				cur.Priority = *patch.Priority
			}
			if patch.Comment != nil {
				cur.Comment = *patch.Comment
			}
			if len(patch.Data) > 0 {
				cur.Data = patch.Data
			}
			recs[idx] = cur
			m.records[z.ID] = recs
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": cur})
			return

		case http.MethodDelete:
			m.writeCalls++
			m.records[z.ID] = append(recs[:idx], recs[idx+1:]...)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": recID}})
			return
		}
	}

	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 404, "message": "not found"}}})
}

func TestCorefileParseAndSetup(t *testing.T) {
	t.Run("full valid corefile block", func(t *testing.T) {
		input := `cloudflare example.com hanzo.ai:zone002 {
			api_base https://cf.example.test/client/v4/
			kms_path integrations/cloudflare/api_token
			kms_url https://kms.example.test
			token_env CUSTOM_CF_TOKEN
			refresh 45s
			fallthrough example.com
		}`
		c := caddy.NewTestController("dns", input)
		cfg, err := parse(c)
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		if len(cfg.zones) != 2 || cfg.zones[0] != "example.com." || cfg.zones[1] != "hanzo.ai." {
			t.Fatalf("zones = %v", cfg.zones)
		}
		if cfg.zoneIDs["hanzo.ai."] != "zone002" {
			t.Fatalf("zoneIDs = %v", cfg.zoneIDs)
		}
		if cfg.apiBase != "https://cf.example.test/client/v4" {
			t.Fatalf("apiBase = %q", cfg.apiBase)
		}
		if cfg.kmsPath != "integrations/cloudflare/api_token" {
			t.Fatalf("kmsPath = %q", cfg.kmsPath)
		}
		if cfg.kmsURL != "https://kms.example.test" {
			t.Fatalf("kmsURL = %q", cfg.kmsURL)
		}
		if cfg.tokenEnv != "CUSTOM_CF_TOKEN" {
			t.Fatalf("tokenEnv = %q", cfg.tokenEnv)
		}
		if cfg.refresh != 45*time.Second {
			t.Fatalf("refresh = %v", cfg.refresh)
		}
		if !cfg.fall.Through("api.example.com.") || cfg.fall.Through("api.hanzo.ai.") {
			t.Fatalf("unexpected fallthrough behavior")
		}
	})

	t.Run("defaults and integer refresh seconds", func(t *testing.T) {
		c := caddy.NewTestController("dns", `cloudflare {
			refresh 30
		}`)
		cfg, err := parse(c)
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		if cfg.apiBase != DefaultAPIBase || cfg.tokenEnv != DefaultTokenEnv || cfg.refresh != 30*time.Second {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	t.Run("setup registers plugin", func(t *testing.T) {
		c := caddy.NewTestController("dns", `cloudflare example.com {
			api_base http://127.0.0.1:19999/client/v4
			token_env TEST_SETUP_CF_TOKEN
			refresh 10s
			fallthrough
		}`)
		if err := setup(c); err != nil {
			t.Fatalf("setup failed: %v", err)
		}
	})

	badCases := []struct {
		name  string
		input string
	}{
		{"invalid api_base scheme", `cloudflare { api_base ftp://bad.test }`},
		{"api_base with userinfo", `cloudflare { api_base https://user:pass@api.cloudflare.com/client/v4 }`},
		{"kms_path traversal", `cloudflare { kms_path ../../etc/passwd }`},
		{"invalid token_env", `cloudflare { token_env 123BAD-NAME }`},
		{"zero refresh", `cloudflare { refresh 0s }`},
		{"negative refresh", `cloudflare { refresh -5s }`},
		{"invalid zone id traversal", `cloudflare example.com:../evil`},
		{"unknown directive", `cloudflare { bogus_opt true }`},
		{"duplicate block", "cloudflare example.com\ncloudflare other.com"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			c := caddy.NewTestController("dns", tc.input)
			if _, err := parse(c); err == nil {
				t.Fatalf("expected parse error for %s, got nil", tc.name)
			}
		})
	}
}

func TestTokenProviders_KMSAndFailClosed(t *testing.T) {
	const kmsBearer = "kms-machine-bearer-secret-999"
	const cfSecret = "cf-scoped-api-token-secret-777"

	t.Run("KMS token provider reads secret via HANZO_KMS_URL and machine bearer", func(t *testing.T) {
		var gotPath, gotAuth string
		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.RequestURI()
			gotAuth = r.Header.Get("Authorization")
			if gotAuth != "Bearer "+kmsBearer {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": cfSecret})
		}))
		defer kmsSrv.Close()

		t.Setenv("HANZO_KMS_URL", kmsSrv.URL)
		t.Setenv("HANZO_KMS_ORG", "hanzo")
		t.Setenv("HANZO_KMS_TOKEN", kmsBearer)
		t.Setenv("CF_API_TOKEN", "")

		rp := &ResolverTokenProvider{
			KMS:    &KMSTokenProvider{SecretPath: "integrations/cloudflare/api_token"},
			EnvVar: DefaultTokenEnv,
		}
		tok, err := rp.Token(context.Background())
		if err != nil {
			t.Fatalf("Token() failed: %v", err)
		}
		if tok != cfSecret {
			t.Fatalf("unexpected token value")
		}
		if gotPath != "/v1/kms/orgs/hanzo/secrets/integrations/cloudflare/api_token?env=default" {
			t.Fatalf("unexpected KMS path: %q", gotPath)
		}
	})

	t.Run("KMS token provider uses context bearer and fails closed on 401/404 without leaking secrets", func(t *testing.T) {
		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/kms/secrets/missing" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"denied"}`))
		}))
		defer kmsSrv.Close()

		t.Setenv("HANZO_KMS_URL", kmsSrv.URL)
		t.Setenv("HANZO_KMS_TOKEN", "")
		t.Setenv("HANZO_KMS_MACHINE_TOKEN", "")
		t.Setenv("HANZO_KMS_ORG", "")
		t.Setenv("CF_API_TOKEN", "should-not-bypass-kms")

		// Missing KMS auth must fail closed even if CF_API_TOKEN is set.
		rp := &ResolverTokenProvider{
			KMS:    &KMSTokenProvider{SecretPath: "integrations/cloudflare/api_token"},
			EnvVar: DefaultTokenEnv,
		}
		if _, err := rp.Token(context.Background()); !errors.Is(err, ErrKMSAuthMissing) {
			t.Fatalf("expected ErrKMSAuthMissing, got %v", err)
		}

		// With bearer in ctx, 403 must fail closed and never echo bearer.
		ctx := WithKMSBearer(context.Background(), kmsBearer)
		_, err := rp.Token(ctx)
		if err == nil {
			t.Fatal("expected error on 403")
		}
		if strings.Contains(err.Error(), kmsBearer) {
			t.Fatalf("error leaked KMS bearer token")
		}

		// 404 maps to ErrMissingToken.
		rpMissing := &ResolverTokenProvider{
			KMS: &KMSTokenProvider{SecretPath: "missing"},
		}
		if _, err := rpMissing.Token(ctx); !errors.Is(err, ErrMissingToken) {
			t.Fatalf("expected ErrMissingToken on 404, got %v", err)
		}
	})

	t.Run("env fallback and fail-closed when missing", func(t *testing.T) {
		t.Setenv("HANZO_KMS_URL", "")
		t.Setenv("HANZO_DNS_KMS_URL", "")
		t.Setenv("HANZO_KMS_TOKEN", "")
		t.Setenv("HANZO_KMS_MACHINE_TOKEN", "")
		t.Setenv("CF_API_TOKEN", "")

		rp := &ResolverTokenProvider{EnvVar: DefaultTokenEnv}
		if _, err := rp.Token(context.Background()); !errors.Is(err, ErrMissingToken) {
			t.Fatalf("expected ErrMissingToken when env unset, got %v", err)
		}

		t.Setenv("CF_API_TOKEN", cfSecret)
		tok, err := rp.Token(context.Background())
		if err != nil || tok != cfSecret {
			t.Fatalf("expected env fallback token, got err=%v", err)
		}
	})

	t.Run("strict input validation rejects traversal before HTTP", func(t *testing.T) {
		mock := newMockCloudflareServer(t, cfSecret)
		client, err := NewClient(mock.server.URL+"/client/v4", StaticTokenProvider{Value: cfSecret}, nil)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		ctx := context.Background()
		if _, err := client.GetZone(ctx, "../zones"); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("GetZone traversal err = %v, want ErrInvalidID", err)
		}
		if _, err := client.ListRecords(ctx, "z1/../../etc"); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("ListRecords traversal err = %v, want ErrInvalidID", err)
		}
		if err := client.DeleteRecord(ctx, "zone1", "rec%2f1"); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("DeleteRecord traversal err = %v, want ErrInvalidID", err)
		}
		if _, err := client.ListZones(ctx, "bad/../zone.com"); !errors.Is(err, ErrInvalidZone) {
			t.Fatalf("ListZones traversal err = %v, want ErrInvalidZone", err)
		}
	})
}

func TestServeDNS_AuthoritativeAndFallthrough(t *testing.T) {
	const token = "cf-test-serve-token"
	mock := newMockCloudflareServer(t, token)
	mock.pageSize = 2 // Exercise multi-page pagination!
	mock.addZone(Zone{
		ID:          "zone001",
		Name:        "example.com",
		Status:      "active",
		NameServers: []string{"ns1.cloudflare.com", "ns2.cloudflare.com"},
	},
		Record{ID: "r1", Name: "example.com", Type: "A", Content: "198.51.100.1", TTL: 1},
		Record{ID: "r2", Name: "ipv6.example.com", Type: "AAAA", Content: "2001:db8::1", TTL: 120},
		Record{ID: "r3", Name: "www.example.com", Type: "CNAME", Content: "example.com", TTL: 60},
		Record{ID: "r4", Name: "txt.example.com", Type: "TXT", Content: "v=spf1 include:_spf.example.com ~all", TTL: 300},
		Record{ID: "r5", Name: "example.com", Type: "MX", Content: "mail.example.com", Priority: 10, TTL: 300},
		Record{ID: "r6", Name: "example.com", Type: "NS", Content: "ns1.cloudflare.com", TTL: 3600},
		Record{ID: "r7", Name: "_sip._tcp.example.com", Type: "SRV", Priority: 5, Content: "10 5060 sip.example.com", TTL: 300},
		Record{ID: "r8", Name: "example.com", Type: "CAA", Content: `0 issue "letsencrypt.org"`, TTL: 300},
		Record{ID: "r9", Name: "*.app.example.com", Type: "A", Content: "198.51.100.55", TTL: 60},
	)

	client, err := NewClient(mock.server.URL+"/client/v4", StaticTokenProvider{Value: token}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cf, err := New(client, []string{"example.com"}, nil, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := cf.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}
	defer cf.Stop()

	if !cf.Ready() {
		t.Fatal("expected plugin to report Ready() == true after initial sync")
	}

	query := func(h plugin.Handler, qname string, qtype uint16) (int, *dns.Msg) {
		t.Helper()
		req := new(dns.Msg).SetQuestion(qname, qtype)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		rcode, err := h.ServeDNS(context.Background(), rec, req)
		if err != nil {
			t.Fatalf("ServeDNS(%s %s): %v", qname, dns.TypeToString[qtype], err)
		}
		return rcode, rec.Msg
	}

	// A record with Auto TTL (1 -> 300).
	rcode, msg := query(cf, "example.com.", dns.TypeA)
	if rcode != dns.RcodeSuccess || !msg.Authoritative || len(msg.Answer) != 1 {
		t.Fatalf("A query failed: rcode=%d msg=%+v", rcode, msg)
	}
	aRec := msg.Answer[0].(*dns.A)
	if aRec.A.String() != "198.51.100.1" || aRec.Hdr.Ttl != autoTTLDefaultSeconds {
		t.Fatalf("unexpected A record: %+v", aRec)
	}

	// AAAA record.
	rcode, msg = query(cf, "ipv6.example.com.", dns.TypeAAAA)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || msg.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::1" {
		t.Fatalf("AAAA query failed: %+v", msg)
	}

	// CNAME query + A query chasing in-zone CNAME.
	rcode, msg = query(cf, "www.example.com.", dns.TypeCNAME)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || msg.Answer[0].(*dns.CNAME).Target != "example.com." {
		t.Fatalf("CNAME query failed: %+v", msg)
	}
	rcode, msg = query(cf, "www.example.com.", dns.TypeA)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 2 {
		t.Fatalf("CNAME+A chase failed: %+v", msg.Answer)
	}

	// TXT, MX, NS, SRV, CAA, Wildcard.
	rcode, msg = query(cf, "txt.example.com.", dns.TypeTXT)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || msg.Answer[0].(*dns.TXT).Txt[0] != "v=spf1 include:_spf.example.com ~all" {
		t.Fatalf("TXT query failed: %+v", msg)
	}
	rcode, msg = query(cf, "example.com.", dns.TypeMX)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || msg.Answer[0].(*dns.MX).Preference != 10 || msg.Answer[0].(*dns.MX).Mx != "mail.example.com." {
		t.Fatalf("MX query failed: %+v", msg)
	}
	rcode, msg = query(cf, "example.com.", dns.TypeNS)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || msg.Answer[0].(*dns.NS).Ns != "ns1.cloudflare.com." {
		t.Fatalf("NS query failed: %+v", msg)
	}
	rcode, msg = query(cf, "_sip._tcp.example.com.", dns.TypeSRV)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 {
		t.Fatalf("SRV query failed: %+v", msg)
	}
	srv := msg.Answer[0].(*dns.SRV)
	if srv.Priority != 5 || srv.Weight != 10 || srv.Port != 5060 || srv.Target != "sip.example.com." {
		t.Fatalf("unexpected SRV: %+v", srv)
	}
	rcode, msg = query(cf, "example.com.", dns.TypeCAA)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 {
		t.Fatalf("CAA query failed: %+v", msg)
	}
	caa := msg.Answer[0].(*dns.CAA)
	if caa.Flag != 0 || caa.Tag != "issue" || caa.Value != "letsencrypt.org" {
		t.Fatalf("unexpected CAA: %+v", caa)
	}
	rcode, msg = query(cf, "tenant1.app.example.com.", dns.TypeA)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || msg.Answer[0].(*dns.A).A.String() != "198.51.100.55" {
		t.Fatalf("wildcard query failed: %+v", msg)
	}

	// NODATA (existing owner, missing type) vs NXDOMAIN (missing owner).
	rcode, msg = query(cf, "txt.example.com.", dns.TypeA)
	if rcode != dns.RcodeSuccess || len(msg.Answer) != 0 || len(msg.Ns) != 1 {
		t.Fatalf("expected NODATA with SOA, got rcode=%d ans=%v ns=%v", rcode, msg.Answer, msg.Ns)
	}
	rcode, msg = query(cf, "doesnotexist.example.com.", dns.TypeA)
	if rcode != dns.RcodeNameError || len(msg.Ns) != 1 {
		t.Fatalf("expected NXDOMAIN with SOA, got rcode=%d ns=%v", rcode, msg.Ns)
	}

	// Fallthrough to next plugin on missing in-zone name and out-of-zone name.
	nextCalled := 0
	cf.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		nextCalled++
		m := new(dns.Msg).SetReply(r)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("203.0.113.9"),
		}}
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})
	cf.Fall = fall.Root // fallthrough all zones

	rcode, msg = query(cf, "missing.example.com.", dns.TypeA)
	if rcode != dns.RcodeSuccess || nextCalled != 1 || msg.Answer[0].(*dns.A).A.String() != "203.0.113.9" {
		t.Fatalf("in-zone fallthrough failed: rcode=%d nextCalled=%d", rcode, nextCalled)
	}
	rcode, msg = query(cf, "other.org.", dns.TypeA)
	if rcode != dns.RcodeSuccess || nextCalled != 2 {
		t.Fatalf("out-of-zone fallthrough failed: rcode=%d nextCalled=%d", rcode, nextCalled)
	}

	// Concurrent reads while background refresh runs (verified by -race).
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				req := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
				rec := dnstest.NewRecorder(&test.ResponseWriter{})
				_, _ = cf.ServeDNS(context.Background(), rec, req)
			}
		}()
	}
	wg.Wait()
}

func TestCRUDAndWriteThroughCacheInvalidation(t *testing.T) {
	const token = "cf-crud-token-secret"
	mock := newMockCloudflareServer(t, token)
	mock.addZone(Zone{ID: "zoneA", Name: "hanzo.test", Status: "active"},
		Record{ID: "r1", Name: "api.hanzo.test", Type: "A", Content: "198.51.100.10", TTL: 60},
	)

	client, err := NewClient(mock.server.URL+"/client/v4", StaticTokenProvider{Value: token}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	// Long refresh interval proves cache updates come from instant write-through, not polling.
	cf, err := New(client, []string{"hanzo.test"}, nil, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	if err := cf.RefreshNow(ctx); err != nil {
		t.Fatalf("RefreshNow: %v", err)
	}

	resolveA := func(name string) (int, string) {
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		rcode, _ := cf.ServeDNS(ctx, rec, req)
		if rec.Msg != nil && len(rec.Msg.Answer) > 0 {
			if a, ok := rec.Msg.Answer[0].(*dns.A); ok {
				return rcode, a.A.String()
			}
		}
		return rcode, ""
	}

	// 1. CreateRecord -> instant write-through.
	created, err := cf.CreateRecord(ctx, "hanzo.test", Record{
		Name: "edge.hanzo.test", Type: "A", Content: "198.51.100.20", TTL: 60,
	})
	if err != nil {
		t.Fatalf("CreateRecord: %v", err)
	}
	if rcode, ip := resolveA("edge.hanzo.test."); rcode != dns.RcodeSuccess || ip != "198.51.100.20" {
		t.Fatalf("post-create ServeDNS = (%d, %q), want (NOERROR, 198.51.100.20)", rcode, ip)
	}

	// 2. UpdateRecord -> instant write-through.
	newIP := "198.51.100.99"
	if _, err := cf.UpdateRecord(ctx, "zoneA", created.ID, RecordPatch{Content: &newIP}); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	if rcode, ip := resolveA("edge.hanzo.test."); rcode != dns.RcodeSuccess || ip != "198.51.100.99" {
		t.Fatalf("post-update ServeDNS = (%d, %q), want (NOERROR, 198.51.100.99)", rcode, ip)
	}

	// 3. DeleteRecord -> instant write-through invalidation.
	if err := cf.DeleteRecord(ctx, "zoneA", created.ID); err != nil {
		t.Fatalf("DeleteRecord: %v", err)
	}
	if rcode, ip := resolveA("edge.hanzo.test."); rcode != dns.RcodeNameError || ip != "" {
		t.Fatalf("post-delete ServeDNS = (%d, %q), want (NXDOMAIN, '')", rcode, ip)
	}

	// 4. InvalidateZone clears snapshot; RefreshZone restores it.
	cf.InvalidateZone("hanzo.test")
	if cf.CachedZoneCount() != 0 {
		t.Fatalf("expected 0 cached zones after InvalidateZone, got %d", cf.CachedZoneCount())
	}
	if _, err := cf.RefreshZone(ctx, "hanzo.test"); err != nil {
		t.Fatalf("RefreshZone: %v", err)
	}
	if rcode, ip := resolveA("api.hanzo.test."); rcode != dns.RcodeSuccess || ip != "198.51.100.10" {
		t.Fatalf("post-refresh ServeDNS = (%d, %q), want (NOERROR, 198.51.100.10)", rcode, ip)
	}

	// 5. Failed auth error never leaks token.
	badClient, _ := NewClient(mock.server.URL+"/client/v4", StaticTokenProvider{Value: "wrong-secret-token-xyz"}, nil)
	_, err = badClient.ListZones(ctx)
	if err == nil {
		t.Fatal("expected auth error")
	}
	if strings.Contains(err.Error(), "wrong-secret-token-xyz") {
		t.Fatalf("API error leaked bearer token: %v", err)
	}
}

func TestSyncRecords_DryRunAndIdempotentApply(t *testing.T) {
	const token = "cf-sync-token"
	mock := newMockCloudflareServer(t, token)
	mock.addZone(Zone{ID: "zoneSync", Name: "sync.test", Status: "active"},
		Record{ID: "keep1", Name: "keep.sync.test", Type: "A", Content: "198.51.100.1", TTL: 300},
		Record{ID: "upd1", Name: "app.sync.test", Type: "A", Content: "198.51.100.2", TTL: 300},
		Record{ID: "del1", Name: "stale.sync.test", Type: "A", Content: "198.51.100.3", TTL: 300},
		Record{ID: "ns1", Name: "sync.test", Type: "NS", Content: "ns1.cloudflare.com", TTL: 3600},
	)

	client, err := NewClient(mock.server.URL+"/client/v4", StaticTokenProvider{Value: token}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cf, err := New(client, []string{"sync.test"}, nil, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	if err := cf.RefreshNow(ctx); err != nil {
		t.Fatalf("RefreshNow: %v", err)
	}

	desired := []Record{
		{Name: "keep", Type: "A", Content: "198.51.100.1", TTL: 300},
		{Name: "app.sync.test", Type: "A", Content: "198.51.100.22", TTL: 300},
		{Name: "fresh", Type: "TXT", Content: "hello-sync", TTL: 120},
	}

	// 1. Dry-run: accurate diff, zero API writes.
	dryRes, err := cf.SyncZoneRecords(ctx, "zoneSync", desired, SyncOptions{DryRun: true, Prune: true})
	if err != nil {
		t.Fatalf("SyncRecords dry-run: %v", err)
	}
	if !dryRes.DryRun || dryRes.Created != 1 || dryRes.Updated != 1 || dryRes.Deleted != 1 || dryRes.Unchanged != 1 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if mock.writes() != 0 {
		t.Fatalf("dry-run performed %d writes, want 0", mock.writes())
	}

	// 2. Apply: executes 1 create + 1 update + 1 delete (apex NS preserved!) and refreshes cache.
	applyRes, err := cf.SyncZoneRecords(ctx, "zoneSync", desired, SyncOptions{DryRun: false, Prune: true})
	if err != nil {
		t.Fatalf("SyncRecords apply: %v", err)
	}
	if applyRes.DryRun || applyRes.Created != 1 || applyRes.Updated != 1 || applyRes.Deleted != 1 || applyRes.Unchanged != 1 {
		t.Fatalf("unexpected apply result: %+v", applyRes)
	}
	if mock.writes() != 3 {
		t.Fatalf("apply performed %d writes, want 3", mock.writes())
	}

	// Verify instant cache reflects updated A, created TXT, pruned stale A, and kept apex NS.
	req := new(dns.Msg).SetQuestion("app.sync.test.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	rcode, _ := cf.ServeDNS(ctx, rec, req)
	if rcode != dns.RcodeSuccess || len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.A).A.String() != "198.51.100.22" {
		t.Fatalf("post-sync app.sync.test A = %+v", rec.Msg)
	}
	req = new(dns.Msg).SetQuestion("fresh.sync.test.", dns.TypeTXT)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	rcode, _ = cf.ServeDNS(ctx, rec, req)
	if rcode != dns.RcodeSuccess || len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.TXT).Txt[0] != "hello-sync" {
		t.Fatalf("post-sync fresh.sync.test TXT = %+v", rec.Msg)
	}
	req = new(dns.Msg).SetQuestion("stale.sync.test.", dns.TypeA)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	rcode, _ = cf.ServeDNS(ctx, rec, req)
	if rcode != dns.RcodeNameError {
		t.Fatalf("expected pruned stale.sync.test NXDOMAIN, got %d", rcode)
	}
	req = new(dns.Msg).SetQuestion("sync.test.", dns.TypeNS)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	rcode, _ = cf.ServeDNS(ctx, rec, req)
	if rcode != dns.RcodeSuccess || len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected apex NS preserved after prune, got %+v", rec.Msg)
	}

	// 3. Second apply with identical desired set must be 100% idempotent (0 writes).
	mock.resetWrites()
	idemRes, err := cf.SyncZoneRecords(ctx, "zoneSync", desired, SyncOptions{DryRun: false, Prune: true})
	if err != nil {
		t.Fatalf("idempotent SyncRecords: %v", err)
	}
	if idemRes.Created != 0 || idemRes.Updated != 0 || idemRes.Deleted != 0 || idemRes.Unchanged != 3 {
		t.Fatalf("second sync was not idempotent: %+v", idemRes)
	}
	if mock.writes() != 0 {
		t.Fatalf("idempotent sync performed %d writes, want 0", mock.writes())
	}
}

func generateTestPQPKI(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	caPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cloudflare-zap-test-ca"},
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
	return pool, sign(2, "hanzo-dns-cf-server", x509.ExtKeyUsageServerAuth), sign(3, "hanzo-cloud-cf-client", x509.ExtKeyUsageClientAuth)
}

func TestZAPControlPlane_RoundTrip(t *testing.T) {
	t.Setenv("HANZO_DNS_API_KEY", "test-cf-zap-key")
	t.Setenv("HANZO_DNS_DEV_INSECURE", "")

	const cfToken = "cf-zap-upstream-token"
	mock := newMockCloudflareServer(t, cfToken)
	mock.addZone(Zone{
		ID:          "cfzone42",
		Name:        "cf.hanzo.test",
		Status:      "active",
		NameServers: []string{"ns1.cloudflare.com"},
	},
		Record{ID: "init1", Name: "seed.cf.hanzo.test", Type: "A", Content: "198.51.100.5", TTL: 60},
	)

	client, err := NewClient(mock.server.URL+"/client/v4", StaticTokenProvider{Value: cfToken}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cf, err := New(client, []string{"cf.hanzo.test"}, nil, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := cf.RefreshNow(context.Background()); err != nil {
		t.Fatalf("RefreshNow: %v", err)
	}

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
		cf.Next = next
		return cf
	})

	srv, err := dnsserver.NewServerZAP(transport.ZAP+"://127.0.0.1:0", []*dnsserver.Config{cfg})
	if err != nil {
		t.Fatalf("NewServerZAP: %v", err)
	}
	srv.SetControlHandler(cf.ControlHandler())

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

	queryZAP := func(qname string, qtype uint16) *dns.Msg {
		t.Helper()
		q := new(dns.Msg).SetQuestion(qname, qtype)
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
			t.Fatalf("ZAPMethodQuery(%s): resp=%+v err=%v", qname, qResp, err)
		}
		ans := new(dns.Msg)
		if err := ans.Unpack(qResp.Body); err != nil {
			t.Fatalf("Unpack: %v", err)
		}
		return ans
	}

	// 1. 0x0010 Health (no auth required).
	status, res := callControl(transport.ZAPMethodControlHealth, "", transport.ControlRequest{})
	if status != http.StatusOK || !strings.Contains(string(res.Body), `"plugin":"cloudflare"`) {
		t.Fatalf("health = (%d, %s)", status, res.Body)
	}

	// 2. Missing bearer on ListZones fails closed with 401.
	status, _ = callControl(transport.ZAPMethodControlListZones, "", transport.ControlRequest{})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthed ListZones status = %d, want 401", status)
	}

	// 3. 0x0012 ListZones & 0x0013 GetZone.
	status, res = callControl(transport.ZAPMethodControlListZones, "test-cf-zap-key", transport.ControlRequest{})
	if status != http.StatusOK || !strings.Contains(string(res.Body), "cf.hanzo.test") {
		t.Fatalf("ListZones = (%d, %s)", status, res.Body)
	}
	status, res = callControl(transport.ZAPMethodControlGetZone, "test-cf-zap-key", transport.ControlRequest{
		Method: http.MethodGet,
		Path:   "/v1/dns/zones/cf.hanzo.test",
	})
	if status != http.StatusOK || !strings.Contains(string(res.Body), "cfzone42") {
		t.Fatalf("GetZone = (%d, %s)", status, res.Body)
	}

	// 4. 0x0016 ListRecords.
	status, res = callControl(transport.ZAPMethodControlListRecords, "test-cf-zap-key", transport.ControlRequest{
		Method: http.MethodGet,
		Path:   "/v1/dns/zones/cf.hanzo.test/records",
	})
	if status != http.StatusOK || !strings.Contains(string(res.Body), "seed.cf.hanzo.test") {
		t.Fatalf("ListRecords = (%d, %s)", status, res.Body)
	}

	// 5. 0x0017 CreateRecord + immediate ZAP DNS query resolution.
	status, res = callControl(transport.ZAPMethodControlUpsertRecord, "test-cf-zap-key", transport.ControlRequest{
		Method:      http.MethodPost,
		Path:        "/v1/dns/zones/cf.hanzo.test/records",
		ContentType: "application/json",
		Body:        []byte(`{"name":"api","type":"A","ttl":60,"content":"198.51.100.77"}`),
	})
	if status != http.StatusCreated {
		t.Fatalf("CreateRecord = (%d, %s), want 201", status, res.Body)
	}
	var created Record
	if err := json.Unmarshal(res.Body, &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	ans := queryZAP("api.cf.hanzo.test.", dns.TypeA)
	if len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "198.51.100.77" {
		t.Fatalf("ZAP DNS answer after ZAP CreateRecord: %+v", ans.Answer)
	}

	// 6. 0x0017 UpdateRecord (PATCH) + immediate ZAP DNS query resolution.
	status, res = callControl(transport.ZAPMethodControlUpsertRecord, "test-cf-zap-key", transport.ControlRequest{
		Method:      http.MethodPatch,
		Path:        "/v1/dns/zones/cf.hanzo.test/records/" + created.ID,
		ContentType: "application/json",
		Body:        []byte(`{"content":"198.51.100.88"}`),
	})
	if status != http.StatusOK {
		t.Fatalf("UpdateRecord = (%d, %s), want 200", status, res.Body)
	}
	ans = queryZAP("api.cf.hanzo.test.", dns.TypeA)
	if len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "198.51.100.88" {
		t.Fatalf("ZAP DNS answer after ZAP UpdateRecord: %+v", ans.Answer)
	}

	// 7. 0x0018 DeleteRecord + immediate NXDOMAIN over ZAP DNS query.
	status, res = callControl(transport.ZAPMethodControlDeleteRecord, "test-cf-zap-key", transport.ControlRequest{
		Method: http.MethodDelete,
		Path:   "/v1/dns/zones/cf.hanzo.test/records/" + created.ID,
	})
	if status != http.StatusOK {
		t.Fatalf("DeleteRecord = (%d, %s), want 200", status, res.Body)
	}
	ans = queryZAP("api.cf.hanzo.test.", dns.TypeA)
	if ans.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN after ZAP DeleteRecord, got rcode=%d", ans.Rcode)
	}

	// 8. 0x0019 Bulk Sync (dry-run then apply) + immediate ZAP DNS query resolution.
	status, res = callControl(transport.ZAPMethodControlSync, "test-cf-zap-key", transport.ControlRequest{
		Method:      http.MethodPost,
		Path:        "/v1/dns/sync",
		ContentType: "application/json",
		Body:        []byte(`{"zone":"cf.hanzo.test","dry_run":true,"records":[{"name":"synced","type":"A","ttl":60,"content":"203.0.113.42"}]}`),
	})
	if status != http.StatusOK || !strings.Contains(string(res.Body), `"dry_run":true`) {
		t.Fatalf("Sync dry-run = (%d, %s)", status, res.Body)
	}
	ans = queryZAP("synced.cf.hanzo.test.", dns.TypeA)
	if ans.Rcode != dns.RcodeNameError {
		t.Fatalf("dry-run should not have created record, got rcode=%d", ans.Rcode)
	}

	status, res = callControl(transport.ZAPMethodControlSync, "test-cf-zap-key", transport.ControlRequest{
		Method:      http.MethodPost,
		Path:        "/v1/dns/sync",
		ContentType: "application/json",
		Body:        []byte(`{"zones":[{"zone":"cf.hanzo.test","records":[{"name":"seed","type":"A","ttl":60,"content":"198.51.100.5"},{"name":"synced","type":"A","ttl":60,"content":"203.0.113.42"}]}]}`),
	})
	if status != http.StatusOK {
		t.Fatalf("Sync apply = (%d, %s)", status, res.Body)
	}
	ans = queryZAP("synced.cf.hanzo.test.", dns.TypeA)
	if len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "203.0.113.42" {
		t.Fatalf("ZAP DNS answer after ZAP Sync: %+v", ans.Answer)
	}

	// 9. Path traversal over ZAP is rejected fail-closed with 400.
	status, _ = callControl(transport.ZAPMethodControlCall, "test-cf-zap-key", transport.ControlRequest{
		Method: http.MethodGet,
		Path:   "/v1/dns/../secret",
	})
	if status != rpc.StatusBadRequest {
		t.Fatalf("traversal status = %d, want 400", status)
	}
}
