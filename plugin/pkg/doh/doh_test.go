package doh

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/miekg/dns"
)

func TestDoH(t *testing.T) {
	tests := map[string]struct {
		method string
		url    string
	}{
		"POST request over HTTPS":       {method: http.MethodPost, url: "https://example.org:443"},
		"POST request over HTTP":        {method: http.MethodPost, url: "http://example.org:443"},
		"POST request without protocol": {method: http.MethodPost, url: "example.org:443"},
		"GET request over HTTPS":        {method: http.MethodGet, url: "https://example.org:443"},
		"GET request over HTTP":         {method: http.MethodGet, url: "http://example.org"},
		"GET request without protocol":  {method: http.MethodGet, url: "example.org:443"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			m := new(dns.Msg)
			m.SetQuestion("example.org.", dns.TypeDNSKEY)

			req, err := NewRequest(test.method, test.url, m)
			if err != nil {
				t.Errorf("Failure to make request: %s", err)
			}

			m, err = RequestToMsg(req)
			if err != nil {
				t.Fatalf("Failure to get message from request: %s", err)
			}

			if x := m.Question[0].Name; x != "example.org." {
				t.Errorf("Qname expected %s, got %s", "example.org.", x)
			}
			if x := m.Question[0].Qtype; x != dns.TypeDNSKEY {
				t.Errorf("Qname expected %d, got %d", x, dns.TypeDNSKEY)
			}
		})
	}
}

func TestDoHGETRejectsOversizedDNSQuery(t *testing.T) {
	// Exceeding max size 65536
	raw := make([]byte, 65536+1)
	b64 := b64Enc.EncodeToString(raw)

	req, err := http.NewRequest(
		http.MethodGet,
		"https://example.org"+Path+"?dns="+b64,
		nil,
	)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}

	_, err = RequestToMsg(req)
	if err == nil {
		t.Fatalf("expected oversized GET dns query to be rejected")
	}
	if err.Error() != "dns query too large" {
		t.Fatalf("expected %q, got %v", "dns query too large", err)
	}
}

func BenchmarkRequestToMsgWireGET(b *testing.B) {
	m := new(dns.Msg)
	m.SetQuestion("api.hanzo.ai.", dns.TypeA)
	req, err := NewRequest(http.MethodGet, "https://dns.hanzo.ai", m)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		msg, _, err := RequestToMsgWire(req)
		if err != nil || len(msg.Question) != 1 {
			b.Fatalf("RequestToMsgWire failed: %v", err)
		}
	}
}

func BenchmarkRequestToMsgWirePOST(b *testing.B) {
	m := new(dns.Msg)
	m.SetQuestion("api.hanzo.ai.", dns.TypeA)
	wire, err := m.Pack()
	if err != nil {
		b.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://dns.hanzo.ai"+Path, nil)
	if err != nil {
		b.Fatal(err)
	}
	var reader bytes.Reader

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		reader.Reset(wire)
		req.Body = io.NopCloser(&reader)
		msg, _, err := RequestToMsgWire(req)
		if err != nil || len(msg.Question) != 1 {
			b.Fatalf("RequestToMsgWire failed: %v", err)
		}
	}
}

func TestDoHGETQueryParamEdgeCases(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("edge.hanzo.ai.", dns.TypeA)
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	b64 := b64Enc.EncodeToString(wire)

	// Extra unrelated params around dns=
	req, _ := http.NewRequest(http.MethodGet, "https://dns.hanzo.ai"+Path+"?foo=1&dns="+b64+"&bar=2", nil)
	got, _, err := RequestToMsgWire(req)
	if err != nil || got.Question[0].Name != "edge.hanzo.ai." {
		t.Fatalf("multi-param GET failed: got=%v err=%v", got, err)
	}

	// Duplicate dns= rejected
	reqDup, _ := http.NewRequest(http.MethodGet, "https://dns.hanzo.ai"+Path+"?dns="+b64+"&dns="+b64, nil)
	if _, _, err := RequestToMsgWire(reqDup); err == nil {
		t.Fatal("expected error for duplicate dns query param")
	}

	// Missing dns= rejected
	reqMiss, _ := http.NewRequest(http.MethodGet, "https://dns.hanzo.ai"+Path+"?other=1", nil)
	if _, _, err := RequestToMsgWire(reqMiss); err == nil {
		t.Fatal("expected error for missing dns query param")
	}
}
