package zap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/hanzoai/dns/plugin/pkg/transport"

	"github.com/miekg/dns"
	"hanzo.ai/fabric"
	"zap-proto.io/go/rpc"
	zaptransport "zap-proto.io/go/transport"
)

const (
	maxDNSMessageBytes = dns.MaxMsgSize
	defaultDialTimeout = 5 * time.Second
)

// ErrDNSMessageTooLarge is returned when a DNS wire message exceeds RFC 1035 limits.
var ErrDNSMessageTooLarge = errors.New("dns message exceeds size limit")

// Proxy represents one upstream Pure-PQ ZAP DNS endpoint backed by a pooled
// zap-proto.io/go/transport connection.
type Proxy struct {
	addr      string
	host      string
	isZT      bool
	tlsConfig *tls.Config
	pool      *zaptransport.Pool
	dialRaw   func(ctx context.Context, addr string) (net.Conn, error)
}

func newProxy(addr, host string, isZT bool, baseTLS *tls.Config, explicitServerName string) (*Proxy, error) {
	if baseTLS == nil {
		return nil, fmt.Errorf("%w: client TLS config required", zaptransport.ErrPurePQRequired)
	}
	if baseTLS.InsecureSkipVerify {
		return nil, fmt.Errorf("%w: InsecureSkipVerify is forbidden", zaptransport.ErrPurePQRequired)
	}
	if err := validatePurePQClientCerts(baseTLS); err != nil {
		return nil, err
	}

	cfg := baseTLS.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	switch {
	case explicitServerName != "":
		cfg.ServerName = explicitServerName
	case cfg.ServerName != "":
		// Preserve caller-configured ServerName.
	case len(cfg.Certificates) > 0:
		cfg.ServerName = fabric.MeshServerName(host, cfg.Certificates[0])
	default:
		cfg.ServerName = host
	}
	pqTLS := zaptransport.PurePQTLSConfig(cfg)

	p := &Proxy{
		addr:      addr,
		host:      host,
		isZT:      isZT,
		tlsConfig: pqTLS,
	}
	p.dialRaw = p.defaultDialRaw
	p.pool = zaptransport.NewPool(func(target string) (zaptransport.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), defaultDialTimeout)
		defer cancel()
		return p.dialPurePQ(ctx, target)
	})
	return p, nil
}

func (p *Proxy) defaultDialRaw(ctx context.Context, addr string) (net.Conn, error) {
	if p.isZT {
		return fabric.DialContext(ctx, p.host)
	}
	return (&net.Dialer{Timeout: defaultDialTimeout}).DialContext(ctx, "tcp", addr)
}

func (p *Proxy) dialPurePQ(ctx context.Context, addr string) (zaptransport.Conn, error) {
	raw, err := p.dialRaw(ctx, addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := tls.Client(raw, p.tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	st := tlsConn.ConnectionState()
	if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return zaptransport.NewConn(tlsConn, nil), nil
}

// Close shuts down all pooled connections for this upstream.
func (p *Proxy) Close() {
	if p.pool != nil {
		p.pool.Close()
	}
}

func (p *Proxy) query(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	start := time.Now()

	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	if err := validateDNSSize(wire); err != nil {
		return nil, err
	}

	resp, err := p.callWithRetry(ctx, wire)
	if err != nil {
		return nil, err
	}
	if resp.Status != rpc.StatusOK {
		return nil, fmt.Errorf("zap upstream %s returned status %d", p.addr, resp.Status)
	}
	if err := validateDNSSize(resp.Body); err != nil {
		return nil, err
	}

	ret := new(dns.Msg)
	if err := ret.Unpack(resp.Body); err != nil {
		return nil, err
	}

	rc, ok := dns.RcodeToString[ret.Rcode]
	if !ok {
		rc = strconv.Itoa(ret.Rcode)
	}
	RequestCount.WithLabelValues(p.addr).Add(1)
	RcodeCount.WithLabelValues(rc, p.addr).Add(1)
	RequestDuration.WithLabelValues(p.addr).Observe(time.Since(start).Seconds())
	return ret, nil
}

func (p *Proxy) callWithRetry(ctx context.Context, wire []byte) (rpc.Response, error) {
	for attempt := range 2 {
		conn, err := p.pool.Get(p.addr)
		if err != nil {
			return rpc.Response{}, err
		}
		resp, err := zaptransport.CallDirect(ctx, conn, rpc.Call{
			Method:    transport.ZAPMethodQuery,
			PromiseID: conn.NextPromiseID(),
			Payload:   wire,
		})
		if err == nil {
			return resp, nil
		}
		if errors.Is(err, zaptransport.ErrClosed) || conn.IsClosed() {
			p.pool.Evict(p.addr, conn)
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
		}
		return rpc.Response{}, err
	}
	return rpc.Response{}, zaptransport.ErrClosed
}

func validateDNSSize(data []byte) error {
	if len(data) > maxDNSMessageBytes {
		return fmt.Errorf("%w: %d bytes (limit %d)", ErrDNSMessageTooLarge, len(data), maxDNSMessageBytes)
	}
	return nil
}
