package rnszt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	zaptransport "zap-proto.io/go/transport"
)

const (
	defaultMeshPort    = "9182"
	defaultRPCTimeout  = 3 * time.Second
	defaultClientID    = "hanzo-dns"
	handshakeMaxBudget = 5 * time.Second
)

type parsedEndpoint struct {
	raw  string // original configured string
	addr string // host:port
	host string // bare host (without brackets/trailing dot)
	org  string // federated org ("hanzo", "lux", "zoo") or ""
}

// resolverBackend abstracts ZAP_OP_MESH_RESOLVE lookups for clean testing.
type resolverBackend interface {
	Resolve(ctx context.Context, name string, scope CallerScope) (RnsResolveResponse, error)
	Close() error
}

// zapMeshClient manages persistent Pure-PQ mTLS 1.3 ZAP connections to one or
// more hanzod:9182 endpoints with per-org federated CA isolation and failover.
type zapMeshClient struct {
	peers   []*peerClient
	timeout time.Duration
	nextIdx atomic.Uint64
}

type peerClient struct {
	ep        parsedEndpoint
	tlsConfig *tls.Config
	clientID  string
	dialRaw   func(ctx context.Context, addr string) (net.Conn, error)

	mu     sync.Mutex
	conn   *tls.Conn
	corrID uint32
	closed bool
}

func newZAPMeshClient(endpoints []parsedEndpoint, tlsDir, federatedCADir, serverName string, timeout time.Duration) (*zapMeshClient, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("rnszt: at least one hanzod ZAP endpoint is required")
	}
	if timeout <= 0 {
		timeout = defaultRPCTimeout
	}

	clientCert, primaryRoots, err := loadPurePQTLSBundle(tlsDir)
	if err != nil {
		return nil, err
	}

	fedStore, err := loadFederatedTrustStore(federatedCADir)
	if err != nil {
		return nil, err
	}

	peers := make([]*peerClient, 0, len(endpoints))
	for _, ep := range endpoints {
		roots := primaryRoots
		sni := serverName
		var scopedOrg string

		if ep.org != "" && fedStore != nil {
			if orgPool, ok := fedStore.pools[ep.org]; ok {
				roots = orgPool
				scopedOrg = ep.org
				// Use the org-scoped endpoint hostname as SNI so X.509 SAN and
				// per-org Name Constraints are verified against <host>.<org>.zt.
				sni = ep.host
			}
		}
		if sni == "" {
			sni = ep.host
		}

		tlsCfg, err := buildStrictPurePQTLSConfig(clientCert, roots, sni, scopedOrg)
		if err != nil {
			return nil, fmt.Errorf("rnszt: endpoint %s: %w", ep.addr, err)
		}

		dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		peers = append(peers, &peerClient{
			ep:        ep,
			tlsConfig: tlsCfg,
			clientID:  defaultClientID,
			dialRaw: func(ctx context.Context, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", addr)
			},
		})
	}

	return &zapMeshClient{
		peers:   peers,
		timeout: timeout,
	}, nil
}

// loadPurePQTLSBundle loads {tls.crt, tls.key, ca.crt} from tlsDir and verifies
// fail-closed that EVERY client certificate and EVERY CA certificate uses pure
// FIPS 204 ML-DSA (rejecting classical ECDSA P-256/P-384/P-521, RSA, Ed25519).
func loadPurePQTLSBundle(tlsDir string) (tls.Certificate, *x509.CertPool, error) {
	dir := strings.TrimSpace(tlsDir)
	if dir == "" {
		return tls.Certificate{}, nil, fmt.Errorf("%w: tls_dir is required", zaptransport.ErrPurePQRequired)
	}

	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	caPath := filepath.Join(dir, "ca.crt")

	clientCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("rnszt: load client keypair from %s: %w", dir, err)
	}
	if len(clientCert.Certificate) == 0 {
		return tls.Certificate{}, nil, fmt.Errorf("%w: empty client certificate in %s", zaptransport.ErrPurePQRequired, certPath)
	}
	for i, der := range clientCert.Certificate {
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return tls.Certificate{}, nil, fmt.Errorf("%w: parse client cert[%d]: %v", zaptransport.ErrPurePQRequired, i, parseErr)
		}
		if !zaptransport.IsPQCert(cert) {
			return tls.Certificate{}, nil, fmt.Errorf("%w: client certificate[%d] uses %v/%v, want FIPS 204 ML-DSA (classical P-256/RSA/Ed25519 forbidden)",
				zaptransport.ErrPurePQRequired, i, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
		}
		if i == 0 {
			clientCert.Leaf = cert
		}
	}

	caBytes, err := os.ReadFile(filepath.Clean(caPath))
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("rnszt: read CA bundle %s: %w", caPath, err)
	}
	caCerts, err := parsePurePQCACerts(caBytes, fmt.Sprintf("CA bundle %s", caPath))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range caCerts {
		pool.AddCert(c)
	}
	return clientCert, pool, nil
}

// buildStrictPurePQTLSConfig returns a fail-closed Pure-PQ mTLS 1.3 *tls.Config:
//   - TLS 1.3 only (MinVersion == MaxVersion == VersionTLS13)
//   - Pure FIPS 203 ML-KEM-1024 only (unconditional P-256/P-384/P-521/X25519/hybrid ban)
//   - FIPS 204 ML-DSA client and peer certificates only
//   - NextProtos: nil (required by hanzod:9182 rustls Pure-PQ acceptor)
//   - Optional strict per-org leaf SAN scope check when scopedOrg != ""
func buildStrictPurePQTLSConfig(clientCert tls.Certificate, roots *x509.CertPool, serverName, scopedOrg string) (*tls.Config, error) {
	if roots == nil {
		return nil, fmt.Errorf("%w: root CA pool required", zaptransport.ErrPurePQRequired)
	}
	base := &tls.Config{
		Certificates:           []tls.Certificate{clientCert},
		RootCAs:                roots,
		ServerName:             serverName,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		NextProtos:             nil,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     false,
	}
	if scopedOrg != "" {
		org := scopedOrg
		base.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("%w: missing peer cert for federated org %s", ErrNameConstraintViolation, org)
			}
			return verifyPeerOrgScope(cs.PeerCertificates[0], org)
		}
	}

	pqTLS := zaptransport.PurePQTLSConfig(base)
	pqTLS.MinVersion = tls.VersionTLS13
	pqTLS.MaxVersion = tls.VersionTLS13
	pqTLS.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	pqTLS.NextProtos = nil
	pqTLS.SessionTicketsDisabled = true
	pqTLS.InsecureSkipVerify = false
	return pqTLS, nil
}

// Resolve queries hanzod:9182 endpoints over Pure-PQ ZAP_OP_MESH_RESOLVE (0x56),
// forwarding the authenticated caller identity (org/sub) for IAM tenant privacy.
// When name belongs to a federated org (hanzo/lux/zoo) and org-matched endpoints
// are configured, those endpoints are tried first before general mesh endpoints.
func (c *zapMeshClient) Resolve(ctx context.Context, name string, scope CallerScope) (RnsResolveResponse, error) {
	ordered := c.orderPeers(name)
	var lastErr error
	for _, peer := range ordered {
		if ctx.Err() != nil {
			return RnsResolveResponse{}, ctx.Err()
		}
		start := time.Now()
		callCtx, cancel := context.WithTimeout(ctx, c.timeout)
		resp, err := peer.resolve(callCtx, name, scope)
		cancel()
		RequestDuration.WithLabelValues(peer.ep.addr).Observe(time.Since(start).Seconds())
		if err != nil {
			RequestCount.WithLabelValues(peer.ep.addr, "error").Inc()
			lastErr = err
			continue
		}
		if !resp.OK {
			RequestCount.WithLabelValues(peer.ep.addr, "error").Inc()
			lastErr = fmt.Errorf("rnszt: endpoint %s rejected resolve: %s", peer.ep.addr, resp.Err)
			continue
		}
		if len(resp.Records) > 0 {
			RequestCount.WithLabelValues(peer.ep.addr, "miss").Inc()
		} else {
			RequestCount.WithLabelValues(peer.ep.addr, "nxdomain").Inc()
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("rnszt: no endpoints available")
	}
	return RnsResolveResponse{}, lastErr
}

// orderPeers selects peers in round-robin order, prioritizing endpoints whose
// federated org matches the queried name when present.
func (c *zapMeshClient) orderPeers(name string) []*peerClient {
	n := len(c.peers)
	if n <= 1 {
		return c.peers
	}
	start := int(c.nextIdx.Add(1)-1) % n
	qOrg := FederatedOrgForName(name)
	if qOrg == "" {
		out := make([]*peerClient, 0, n)
		for i := range n {
			out = append(out, c.peers[(start+i)%n])
		}
		return out
	}

	matching := make([]*peerClient, 0, n)
	general := make([]*peerClient, 0, n)
	for i := range n {
		p := c.peers[(start+i)%n]
		switch p.ep.org {
		case qOrg:
			matching = append(matching, p)
		case "":
			general = append(general, p)
		}
	}
	if len(matching) == 0 && len(general) == 0 {
		// Fallback to all peers if only other-org endpoints were configured.
		out := make([]*peerClient, 0, n)
		for i := range n {
			out = append(out, c.peers[(start+i)%n])
		}
		return out
	}
	return append(matching, general...)
}

// Close shuts down all persistent Pure-PQ ZAP connections.
func (c *zapMeshClient) Close() error {
	var firstErr error
	for _, p := range c.peers {
		if err := p.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *peerClient) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.conn != nil {
		err := p.conn.Close()
		p.conn = nil
		return err
	}
	return nil
}

func (p *peerClient) resolve(ctx context.Context, name string, scope CallerScope) (RnsResolveResponse, error) {
	reqPayload, err := encodeMeshResolveReq(name, scope)
	if err != nil {
		return RnsResolveResponse{}, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return RnsResolveResponse{}, errors.New("rnszt: client closed")
	}

	for attempt := range 2 {
		reused := p.conn != nil
		if !reused {
			conn, dialErr := p.dialAndHandshakeLocked(ctx)
			if dialErr != nil {
				return RnsResolveResponse{}, dialErr
			}
			p.conn = conn
		}

		p.corrID++
		if p.corrID == 0 {
			p.corrID = 1
		}
		cid := p.corrID
		frame := encodeCorrelatedFrame(cid, zapReqFlagReq, zapOpMeshResolve, reqPayload)

		resp, rpcErr := p.roundTripLocked(ctx, cid, frame)
		if rpcErr == nil {
			return resp, nil
		}

		// Close broken connection; retry once if we failed on a stale reused conn.
		if p.conn != nil {
			_ = p.conn.Close()
			p.conn = nil
		}
		if !reused || attempt > 0 || ctx.Err() != nil {
			return RnsResolveResponse{}, rpcErr
		}
	}
	return RnsResolveResponse{}, errors.New("rnszt: resolve failed after reconnect")
}

func (p *peerClient) dialAndHandshakeLocked(ctx context.Context) (*tls.Conn, error) {
	raw, err := p.dialRaw(ctx, p.ep.addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", p.ep.addr, err)
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	tlsConn := tls.Client(raw, p.tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("pure-pq tls handshake %s: %w", p.ep.addr, err)
	}
	st := tlsConn.ConnectionState()
	if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("pure-pq verification %s: %w", p.ep.addr, err)
	}
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.MLKEM1024 {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("%w: peer %s negotiated version=0x%04x curve=%v",
			zaptransport.ErrPurePQRequired, p.ep.addr, st.Version, st.CurveID)
	}

	// ZAP v2 NodeID handshake ([u32 LE 80][80B ZAP\0 v2 handshake]) matching
	// quasar_zap.rs::serve_connection.
	hsDeadline := time.Now().Add(handshakeMaxBudget)
	if dl, ok := ctx.Deadline(); ok && dl.Before(hsDeadline) {
		hsDeadline = dl
	}
	_ = tlsConn.SetDeadline(hsDeadline)
	if err := writeLEFrame(tlsConn, encodeNodeIDHandshake(p.clientID)); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("zap handshake write %s: %w", p.ep.addr, err)
	}
	srvHS, err := readLEFrame(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("zap handshake read %s: %w", p.ep.addr, err)
	}
	if _, ok := decodeNodeIDHandshake(srvHS); !ok {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("zap handshake invalid server frame from %s", p.ep.addr)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

func (p *peerClient) roundTripLocked(ctx context.Context, wantCorrID uint32, frame []byte) (RnsResolveResponse, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = p.conn.SetDeadline(dl)
	} else {
		_ = p.conn.SetDeadline(time.Now().Add(defaultRPCTimeout))
	}
	defer func() { _ = p.conn.SetDeadline(time.Time{}) }()

	if err := writeLEFrame(p.conn, frame); err != nil {
		return RnsResolveResponse{}, fmt.Errorf("write 0x56 to %s: %w", p.ep.addr, err)
	}
	rawResp, err := readLEFrame(p.conn)
	if err != nil {
		return RnsResolveResponse{}, fmt.Errorf("read 0x56 reply from %s: %w", p.ep.addr, err)
	}
	cid, flag, op, payload, ok := decodeCorrelatedFrame(rawResp)
	if !ok {
		return RnsResolveResponse{}, fmt.Errorf("%w: malformed correlated reply from %s", errInvalidFrame, p.ep.addr)
	}
	if flag != zapReqFlagResp || cid != wantCorrID {
		return RnsResolveResponse{}, fmt.Errorf("%w: correlation mismatch got (cid=%d,flag=%d) want (cid=%d,flag=%d)",
			errInvalidFrame, cid, flag, wantCorrID, zapReqFlagResp)
	}
	if op != zapOpMeshResolve {
		return RnsResolveResponse{}, fmt.Errorf("%w: unexpected opcode 0x%02x from %s", errInvalidFrame, op, p.ep.addr)
	}
	return decodeMeshResolveResp(payload)
}
