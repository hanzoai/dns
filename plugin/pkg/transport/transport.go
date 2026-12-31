package transport

// These transports are supported by Hanzo DNS.
const (
	DNS    = "dns"
	TLS    = "tls"
	QUIC   = "quic"
	GRPC   = "grpc"
	HTTPS  = "https"
	HTTPS3 = "https3"
	UNIX   = "unix"
	ZAP    = "zap"
)

// Port numbers for the various transports.
const (
	// Port is the default port for DNS
	Port = "53"
	// TLSPort is the default port for DNS-over-TLS.
	TLSPort = "853"
	// QUICPort is the default port for DNS-over-QUIC.
	QUICPort = "853"
	// GRPCPort is the default port for DNS-over-gRPC.
	GRPCPort = "443"
	// HTTPSPort is the default port for DNS-over-HTTPS.
	HTTPSPort = "443"
	// ZAPPort is the canonical default port for DNS-over-ZAP (Pure-PQ mTLS 1.3, HIP-0114).
	ZAPPort = "9999"
)

// ZAP RPC method ordinals served on the Pure-PQ ZAP listener (default :9999).
const (
	// ZAPMethodQuery carries a raw RFC 1035 wire DNS query payload and returns
	// the raw RFC 1035 wire DNS response payload.
	ZAPMethodQuery uint32 = 1

	// DNS control-plane ZAP methods (0x0010..0x001F): Pure-PQ mTLS 1.3 control
	// plane for zone, record, health, and bulk sync operations (zero gRPC,
	// zero protobuf, zero legacy :8443 HTTP dependency).
	ZAPMethodControlHealth       uint32 = 0x0010
	ZAPMethodControlCall         uint32 = 0x0011
	ZAPMethodControlListZones    uint32 = 0x0012
	ZAPMethodControlGetZone      uint32 = 0x0013
	ZAPMethodControlCreateZone   uint32 = 0x0014
	ZAPMethodControlDeleteZone   uint32 = 0x0015
	ZAPMethodControlListRecords  uint32 = 0x0016
	ZAPMethodControlUpsertRecord uint32 = 0x0017
	ZAPMethodControlDeleteRecord uint32 = 0x0018
	ZAPMethodControlSync         uint32 = 0x0019
)

// IsZAPControlMethod reports whether method is a DNS control-plane ZAP ordinal.
func IsZAPControlMethod(method uint32) bool {
	return method >= ZAPMethodControlHealth && method <= ZAPMethodControlSync
}
