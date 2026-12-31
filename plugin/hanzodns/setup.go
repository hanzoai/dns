package hanzodns

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"
	clog "github.com/hanzoai/dns/plugin/pkg/log"
	"github.com/hanzoai/dns/plugin/pkg/reuseport"
)

var log = clog.NewWithPlugin("hanzodns")

func init() { plugin.Register("hanzodns", setup) }

func setup(c *caddy.Controller) error {
	addr, err := parse(c)
	if err != nil {
		return plugin.Error("hanzodns", err)
	}

	store := NewStore()

	// Durable backing for authoritative zones: when HANZO_DNS_STATE_DIR is set,
	// the store loads its last snapshot and persists after every mutation, so a
	// pod restart preserves native zones. Unset keeps the pure in-memory store.
	if err := EnableSnapshot(store, os.Getenv("HANZO_DNS_STATE_DIR")); err != nil {
		return plugin.Error("hanzodns", err)
	}

	h := &HanzoDNS{
		Store: store,
		Addr:  addr,
	}

	mux := NewControlHandler(store)

	srv := &apiServer{
		addr:  addr,
		store: store,
		mux:   mux,
	}

	c.OnStartup(srv.OnStartup)
	c.OnRestart(srv.OnShutdown)
	c.OnFinalShutdown(srv.OnShutdown)

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		h.Next = next
		return h
	})

	return nil
}

// NewControlHandler builds the HTTP/ZAP control-plane handler for store.
func NewControlHandler(store *Store) http.Handler {
	mux := http.NewServeMux()
	registerRoutes(mux, store)
	return mux
}

func parse(c *caddy.Controller) (string, error) {
	addr := ":8443"
	for c.Next() {
		args := c.RemainingArgs()
		switch len(args) {
		case 0:
		case 1:
			addr = args[0]
			if isHTTPDisabled(addr) {
				break
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				return "", err
			}
		default:
			return "", c.ArgErr()
		}
		// No block directives for now.
		for c.NextBlock() {
			return "", c.ArgErr()
		}
	}
	return addr, nil
}

func isHTTPDisabled(addr string) bool {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "", "off", "none", "zap":
		return true
	}
	return false
}

// apiServer manages the lifecycle of the ZAP control-plane registration and optional HTTP API server.
type apiServer struct {
	addr  string
	store *Store
	mux   http.Handler
	ln    net.Listener
	srv   *http.Server
	setup bool
}

const shutdownTimeout = 5 * time.Second

func (s *apiServer) OnStartup() error {
	if s.mux == nil {
		s.mux = NewControlHandler(s.store)
	}
	// Always expose the control plane on the Pure-PQ ZAP listener (default :9999).
	dnsserver.RegisterZAPControlHandler(s.mux)
	s.setup = true

	if isHTTPDisabled(s.addr) || strings.EqualFold(strings.TrimSpace(os.Getenv("HANZO_DNS_HTTP")), "off") {
		log.Infof("Hanzo DNS control plane registered on Pure-PQ ZAP (HTTP listener disabled)")
		return nil
	}

	ln, err := reuseport.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.ln = ln

	s.srv = &http.Server{
		Handler:      s.mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Infof("Starting Hanzo DNS API on %s (and Pure-PQ ZAP control plane)", s.addr)
	go func() { s.srv.Serve(s.ln) }()

	return nil
}

func (s *apiServer) OnShutdown() error {
	if !s.setup {
		return nil
	}
	dnsserver.UnregisterZAPControlHandler(s.mux)

	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := s.srv.Shutdown(ctx); err != nil {
			log.Errorf("Failed to stop Hanzo DNS API server: %s", err)
		}
	}
	s.setup = false
	return nil
}
