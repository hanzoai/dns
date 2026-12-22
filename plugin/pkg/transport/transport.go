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
	// ZAPPort is the default port for DNS-over-ZAP (Pure-PQ mTLS 1.3).
	ZAPPort = "9654"
)

// ZAPMethodQuery is the ZAP RPC method ordinal carrying a raw RFC 1035 wire DNS
// query payload and returning the raw RFC 1035 wire DNS response payload.
const ZAPMethodQuery uint32 = 1
