package dnsserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/plugin/pkg/reuseport"
	"github.com/hanzoai/dns/plugin/pkg/transport"

	"github.com/miekg/dns"
	"github.com/pires/go-proxyproto"
	"zap-proto.io/go/rpc"
	zaptransport "zap-proto.io/go/transport"
)

var (
	zapControlMu      sync.RWMutex
	zapControlHandler http.Handler
)

// RegisterZAPControlHandler installs the process-wide DNS control-plane handler
// (registered by plugin/hanzodns) served over the Pure-PQ ZAP listener (default :9999).
func RegisterZAPControlHandler(h http.Handler) {
	zapControlMu.Lock()
	zapControlHandler = h
	zapControlMu.Unlock()
}

// UnregisterZAPControlHandler clears the control-plane handler if it matches h.
func UnregisterZAPControlHandler(h http.Handler) {
	zapControlMu.Lock()
	if zapControlHandler == h {
		zapControlHandler = nil
	}
	zapControlMu.Unlock()
}

func activeZAPControlHandler() http.Handler {
	zapControlMu.RLock()
	h := zapControlHandler
	zapControlMu.RUnlock()
	return h
}

// ServerZAP serves raw RFC 1035 wire DNS queries and DNS control-plane RPCs
// (health, zones, records, sync) over native Pure-PQ mTLS 1.3 ZAP binary framing
// (ML-KEM-1024 + ML-DSA-65) using zap-proto.io/go/transport.
// Zero gRPC, zero protobuf, zero HTTP/2, zero classical TLS or plaintext fallback.
type ServerZAP struct {
	*Server
	tlsConfig      *tls.Config
	listenAddr     net.Addr
	controlHandler http.Handler

	connMu sync.Mutex
	ln     net.Listener
	conns  map[*trackedZAPConn]zaptransport.Conn
	closed bool
}

// SetControlHandler binds a per-server control-plane handler (primarily for tests
// or isolated multi-instance servers), overriding the process-wide handler.
func (s *ServerZAP) SetControlHandler(h http.Handler) {
	s.connMu.Lock()
	s.controlHandler = h
	s.connMu.Unlock()
}

func (s *ServerZAP) resolveControlHandler() http.Handler {
	s.connMu.Lock()
	h := s.controlHandler
	s.connMu.Unlock()
	if h != nil {
		return h
	}
	return activeZAPControlHandler()
}

// NewServerZAP returns a Pure-PQ ZAP DNS server for the given server block group.
// A Pure-PQ TLS configuration with ML-DSA certificates is mandatory; plaintext
// and classical certificates are rejected fail-closed.
func NewServerZAP(addr string, group []*Config) (*ServerZAP, error) {
	s, err := NewServer(addr, group)
	if err != nil {
		return nil, err
	}

	var baseTLS *tls.Config
	for _, z := range s.zones {
		for _, conf := range z {
			if conf.TLSConfig != nil {
				baseTLS = conf.TLSConfig
			}
		}
	}
	if baseTLS == nil {
		return nil, fmt.Errorf("zap server %s requires Pure-PQ TLS configuration (configure tls with ML-DSA certificates)", addr)
	}

	cfg := baseTLS.Clone()
	if cfg.InsecureSkipVerify {
		return nil, fmt.Errorf("zap server %s forbids InsecureSkipVerify", addr)
	}
	if cfg.KeyLogWriter != nil {
		return nil, fmt.Errorf("zap server %s forbids TLS key logging", addr)
	}
	if err := validatePurePQServerCerts(cfg); err != nil {
		return nil, fmt.Errorf("zap server %s: %w", addr, err)
	}

	// When a client CA pool is supplied (e.g. `tls cert key ca`), enforce Pure-PQ
	// mTLS 1.3 by default unless an explicit stricter ClientAuth mode was chosen.
	if cfg.ClientCAs != nil && cfg.ClientAuth == tls.NoClientCert {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	pqTLS := zaptransport.PurePQTLSConfig(cfg)

	return &ServerZAP{
		Server:    s,
		tlsConfig: pqTLS,
		conns:     make(map[*trackedZAPConn]zaptransport.Conn),
	}, nil
}

func validatePurePQServerCerts(cfg *tls.Config) error {
	if len(cfg.Certificates) == 0 && cfg.GetCertificate == nil && cfg.GetConfigForClient == nil {
		return fmt.Errorf("%w: server ML-DSA certificate required", zaptransport.ErrPurePQRequired)
	}
	for i, c := range cfg.Certificates {
		if len(c.Certificate) == 0 && c.Leaf == nil {
			return fmt.Errorf("%w: empty server certificate[%d]", zaptransport.ErrPurePQRequired, i)
		}
		if len(c.Certificate) > 0 {
			for j, der := range c.Certificate {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return fmt.Errorf("%w: parse server certificate[%d][%d]: %v", zaptransport.ErrPurePQRequired, i, j, err)
				}
				if !zaptransport.IsPQCert(cert) {
					return fmt.Errorf("%w: server certificate[%d][%d] uses %v/%v, want ML-DSA",
						zaptransport.ErrPurePQRequired, i, j, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
				}
			}
		} else if !zaptransport.IsPQCert(c.Leaf) {
			return fmt.Errorf("%w: server certificate[%d] uses %v/%v, want ML-DSA",
				zaptransport.ErrPurePQRequired, i, c.Leaf.PublicKeyAlgorithm, c.Leaf.SignatureAlgorithm)
		}
	}
	return nil
}

// Compile-time check to ensure ServerZAP implements caddy.GracefulServer.
var _ caddy.GracefulServer = &ServerZAP{}

// Listen implements caddy.TCPServer interface.
func (s *ServerZAP) Listen() (net.Listener, error) {
	addr := strings.TrimPrefix(s.Addr, transport.ZAP+"://")
	l, err := reuseport.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if s.connPolicy != nil {
		l = &proxyproto.Listener{Listener: l, ConnPolicy: s.connPolicy}
	}
	return l, nil
}

// ListenPacket implements caddy.UDPServer interface (unused for ZAP).
func (s *ServerZAP) ListenPacket() (net.PacketConn, error) { return nil, nil }

// ServePacket implements caddy.UDPServer interface (unused for ZAP).
func (s *ServerZAP) ServePacket(_ net.PacketConn) error { return nil }

// Serve accepts Pure-PQ TLS 1.3 connections on l and multiplexes ZAP DNS calls
// directly through Server.ServeDNS. It blocks until Stop or listener failure.
func (s *ServerZAP) Serve(l net.Listener) error {
	wrapped := zaptransport.WrapPurePQListener(l, s.tlsConfig)

	s.connMu.Lock()
	if s.closed {
		s.connMu.Unlock()
		_ = wrapped.Close()
		return nil
	}
	s.ln = wrapped
	s.listenAddr = l.Addr()
	s.connMu.Unlock()

	for {
		nc, err := wrapped.Accept()
		if err != nil {
			s.connMu.Lock()
			closed := s.closed
			s.connMu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		localAddr := nc.LocalAddr()
		remoteAddr := nc.RemoteAddr()

		var tracked *trackedZAPConn
		tracked = &trackedZAPConn{
			Conn: nc,
			onClose: func() {
				s.connMu.Lock()
				delete(s.conns, tracked)
				s.connMu.Unlock()
			},
		}

		s.connMu.Lock()
		if s.closed {
			s.connMu.Unlock()
			_ = nc.Close()
			return nil
		}
		var connCtx atomic.Pointer[context.Context]
		conn := zaptransport.NewCallConn(tracked, func(call rpc.Call) (uint32, []byte) {
			return s.handleCall(nc, localAddr, remoteAddr, &connCtx, call)
		})
		s.conns[tracked] = conn
		s.connMu.Unlock()
	}
}

func (s *ServerZAP) handleCall(nc net.Conn, localAddr, remoteAddr net.Addr, connCtx *atomic.Pointer[context.Context], call rpc.Call) (uint32, []byte) {
	// Defense-in-depth Pure-PQ verification and caller identity extraction once
	// per accepted TLS 1.3 connection (TLS 1.3 forbids renegotiation, so peer
	// auth, peer certificate, and KEM never change for the connection lifetime).
	var ctx context.Context
	if connCtx != nil {
		if ptr := connCtx.Load(); ptr != nil {
			ctx = *ptr
		}
	}
	if ctx == nil {
		tc, ok := nc.(*tls.Conn)
		if !ok {
			return rpc.StatusUnauthorized, nil
		}
		st := tc.ConnectionState()
		if !st.HandshakeComplete || st.Version != tls.VersionTLS13 || st.CurveID != tls.MLKEM1024 {
			return rpc.StatusUnauthorized, nil
		}
		if s.tlsConfig.ClientAuth >= tls.RequireAnyClientCert {
			if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
				return rpc.StatusUnauthorized, nil
			}
		}
		ctx = s.baseCtx
		if ctx == nil {
			ctx = context.WithValue(context.Background(), Key{}, s.Server)
			ctx = context.WithValue(ctx, LoopKey{}, 0)
		}
		if len(st.PeerCertificates) > 0 {
			ctx = WithCallerIdentity(ctx, extractCallerIdentity(st.PeerCertificates[0]))
		}
		if connCtx != nil {
			connCtx.Store(&ctx)
		}
	}

	if transport.IsZAPControlMethod(call.Method) {
		return s.handleControlCall(remoteAddr, call)
	}
	if call.Method != transport.ZAPMethodQuery {
		return rpc.StatusNotFound, nil
	}
	if len(call.Payload) == 0 || len(call.Payload) > dns.MaxMsgSize {
		return rpc.StatusBadRequest, nil
	}

	// Copy the pooled payload before unpacking so handlers that retain slices
	// cannot race with zaptransport's frame buffer recycling.
	wire := make([]byte, len(call.Payload))
	copy(wire, call.Payload)

	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		return rpc.StatusBadRequest, nil
	}

	w := &zapResponseWriter{
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
		Msg:        msg,
	}

	if tsig := msg.IsTsig(); tsig != nil {
		if s.tsigSecret == nil {
			w.tsigStatus = dns.ErrSecret
		} else if secret, ok := s.tsigSecret[tsig.Hdr.Name]; !ok {
			w.tsigStatus = dns.ErrSecret
		} else {
			w.tsigStatus = dns.TsigVerify(wire, secret, "", false)
		}
	}

	s.ServeDNS(ctx, w, msg)

	if w.Msg == nil {
		return rpc.StatusInternal, nil
	}
	packed, err := w.Msg.Pack()
	if err != nil || len(packed) > dns.MaxMsgSize {
		return rpc.StatusInternal, nil
	}
	return rpc.StatusOK, packed
}

// Stop gracefully closes the ZAP listener and all active ZAP connections.
func (s *ServerZAP) Stop() error {
	s.connMu.Lock()
	if s.closed {
		s.connMu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	conns := make([]zaptransport.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = nil
	s.connMu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

// OnStartupComplete prints the served ZAP zones when Quiet is false.
func (s *ServerZAP) OnStartupComplete() {
	if Quiet {
		return
	}
	out := startUpZones(transport.ZAP+"://", s.Addr, s.zones)
	if out != "" {
		fmt.Print(out)
	}
}

type trackedZAPConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *trackedZAPConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

type zapResponseWriter struct {
	localAddr  net.Addr
	remoteAddr net.Addr
	Msg        *dns.Msg
	tsigStatus error
}

func (r *zapResponseWriter) Write(b []byte) (int, error) {
	r.Msg = new(dns.Msg)
	return len(b), r.Msg.Unpack(b)
}

func (r *zapResponseWriter) Close() error              { return nil }
func (r *zapResponseWriter) TsigStatus() error         { return r.tsigStatus }
func (r *zapResponseWriter) TsigTimersOnly(_ bool)     {}
func (r *zapResponseWriter) Hijack()                   {}
func (r *zapResponseWriter) LocalAddr() net.Addr       { return r.localAddr }
func (r *zapResponseWriter) RemoteAddr() net.Addr      { return r.remoteAddr }
func (r *zapResponseWriter) Network() string           { return transport.ZAP }
func (r *zapResponseWriter) WriteMsg(m *dns.Msg) error { r.Msg = m; return nil }

func (s *ServerZAP) handleControlCall(remoteAddr net.Addr, call rpc.Call) (uint32, []byte) {
	if len(call.Payload) > transport.MaxZAPControlBody+1024 {
		return rpc.StatusBadRequest, nil
	}

	var (
		creq transport.ControlRequest
		err  error
	)
	if len(call.Payload) > 0 {
		creq, err = transport.DecodeControlRequest(call.Payload)
		if err != nil {
			return rpc.StatusBadRequest, nil
		}
	}

	// Fill canonical method/path defaults for typed control ordinals.
	switch call.Method {
	case transport.ZAPMethodControlHealth:
		if creq.Method == "" {
			creq.Method = http.MethodGet
		}
		if creq.Path == "" {
			creq.Path = "/v1/dns/health"
		}
	case transport.ZAPMethodControlListZones:
		if creq.Method == "" {
			creq.Method = http.MethodGet
		}
		if creq.Path == "" {
			creq.Path = "/v1/dns/zones"
		}
	case transport.ZAPMethodControlGetZone:
		if creq.Method == "" {
			creq.Method = http.MethodGet
		}
	case transport.ZAPMethodControlCreateZone:
		if creq.Method == "" {
			creq.Method = http.MethodPost
		}
		if creq.Path == "" {
			creq.Path = "/v1/dns/zones"
		}
	case transport.ZAPMethodControlDeleteZone:
		if creq.Method == "" {
			creq.Method = http.MethodDelete
		}
	case transport.ZAPMethodControlListRecords:
		if creq.Method == "" {
			creq.Method = http.MethodGet
		}
	case transport.ZAPMethodControlUpsertRecord:
		if creq.Method == "" {
			creq.Method = http.MethodPost
		}
	case transport.ZAPMethodControlDeleteRecord:
		if creq.Method == "" {
			creq.Method = http.MethodDelete
		}
	case transport.ZAPMethodControlSync:
		if creq.Method == "" {
			creq.Method = http.MethodPost
		}
		if creq.Path == "" {
			creq.Path = "/v1/dns/sync"
		}
	}

	if creq.Method == "" || creq.Path == "" {
		return rpc.StatusBadRequest, nil
	}
	if creq.Path != "/v1/dns" && !strings.HasPrefix(creq.Path, "/v1/dns/") {
		return rpc.StatusBadRequest, nil
	}
	if strings.ContainsRune(creq.Path, '%') || strings.Contains(creq.Path, "..") {
		return rpc.StatusBadRequest, nil
	}

	h := s.resolveControlHandler()
	if h == nil {
		if call.Method == transport.ZAPMethodControlHealth || creq.Path == "/v1/dns/health" {
			encoded, _ := transport.EncodeControlResponse(transport.ControlResponse{
				ContentType: "application/json",
				Body:        []byte(`{"status":"ok"}`),
			})
			return rpc.StatusOK, encoded
		}
		encoded, _ := transport.EncodeControlResponse(transport.ControlResponse{
			ContentType: "application/json",
			Body:        []byte(`{"code":"unconfigured","message":"hanzodns control plane not enabled"}`),
		})
		return http.StatusServiceUnavailable, encoded
	}

	req := &http.Request{
		Method: creq.Method,
		URL: &url.URL{
			Path:     creq.Path,
			RawQuery: creq.Query,
		},
		Proto:      "ZAP/1.0",
		ProtoMajor: 1,
		ProtoMinor: 0,
		Header:     make(http.Header),
		Host:       "dns.zt",
	}
	if remoteAddr != nil {
		req.RemoteAddr = remoteAddr.String()
	}
	if len(creq.Body) > 0 {
		req.Body = http.NoBody
		req = req.WithContext(context.Background())
		req.Body = nopCloserReader{bytes.NewReader(creq.Body)}
		req.ContentLength = int64(len(creq.Body))
	} else {
		req.Body = http.NoBody
	}
	if len(call.Cap) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(call.Cap))
	}
	if creq.Org != "" {
		req.Header.Set("X-Org-Id", creq.Org)
	}
	if creq.ContentType != "" {
		req.Header.Set("Content-Type", creq.ContentType)
	}
	req.Header.Set("Accept", "application/json")

	rec := newZAPControlResponseWriter()
	h.ServeHTTP(rec, req)

	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}
	body := rec.buf.Bytes()
	if len(body) > transport.MaxZAPControlBody {
		body = body[:transport.MaxZAPControlBody]
	}
	encoded, err := transport.EncodeControlResponse(transport.ControlResponse{
		ContentType: rec.hdr.Get("Content-Type"),
		Location:    rec.hdr.Get("Location"),
		Body:        body,
	})
	if err != nil {
		return rpc.StatusInternal, nil
	}
	return uint32(status), encoded
}

type nopCloserReader struct{ *bytes.Reader }

func (nopCloserReader) Close() error { return nil }

type zapControlResponseWriter struct {
	hdr    http.Header
	status int
	buf    bytes.Buffer
}

func newZAPControlResponseWriter() *zapControlResponseWriter {
	return &zapControlResponseWriter{hdr: make(http.Header)}
}

func (w *zapControlResponseWriter) Header() http.Header { return w.hdr }

func (w *zapControlResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *zapControlResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.buf.Len() >= transport.MaxZAPControlBody {
		return len(p), nil
	}
	rem := transport.MaxZAPControlBody - w.buf.Len()
	if len(p) > rem {
		p = p[:rem]
	}
	return w.buf.Write(p)
}
