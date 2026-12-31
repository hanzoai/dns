package parse

import (
	"testing"

	"github.com/hanzoai/dns/plugin/pkg/transport"
)

func TestTransport(t *testing.T) {
	for i, test := range []struct {
		input    string
		expected string
	}{
		{"dns://.:53", transport.DNS},
		{"2003::1/64.:53", transport.DNS},
		{"grpc://example.org:1443 ", transport.GRPC},
		{"tls://example.org ", transport.TLS},
		{"https://example.org ", transport.HTTPS},
		{"zap://.", transport.ZAP},
		{"zap://dns.zt", transport.ZAP},
		{"zap://.:9654", transport.ZAP},
		{"zap://dns.zt:9654", transport.ZAP},
	} {
		actual, _ := Transport(test.input)
		if actual != test.expected {
			t.Errorf("Test %d: Expected %s but got %s", i, test.expected, actual)
		}
	}
}
