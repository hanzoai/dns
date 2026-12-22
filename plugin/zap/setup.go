package zap

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"
	pkgtls "github.com/hanzoai/dns/plugin/pkg/tls"
	"github.com/hanzoai/dns/plugin/pkg/transport"

	"hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"
)

const maxUpstreams = 15

func init() { plugin.Register("zap", setup) }

func setup(c *caddy.Controller) error {
	z, err := parseZAP(c)
	if err != nil {
		return plugin.Error("zap", err)
	}
	if z.len() > maxUpstreams {
		return plugin.Error("zap", fmt.Errorf("more than %d TOs configured: %d", maxUpstreams, z.len()))
	}

	c.OnShutdown(z.Close)
	c.OnFinalShutdown(z.Close)

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		z.Next = next
		return z
	})
	return nil
}

func parseZAP(c *caddy.Controller) (*ZAP, error) {
	var (
		z   *ZAP
		err error
		i   int
	)
	for c.Next() {
		if i > 0 {
			return nil, plugin.ErrOnce
		}
		i++
		z, err = parseStanza(c)
		if err != nil {
			return nil, err
		}
	}
	return z, nil
}

type parsedTarget struct {
	addr string
	host string
	isZT bool
}

func parseTarget(raw string) (parsedTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedTarget{}, fmt.Errorf("empty zap upstream address")
	}

	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme := strings.ToLower(s[:idx])
		if scheme != transport.ZAP {
			return parsedTarget{}, fmt.Errorf("unsupported scheme %q for zap upstream %q (expected zap://)", scheme, raw)
		}
		s = s[idx+3:]
	}
	if s == "" || strings.ContainsAny(s, "/?#") {
		return parsedTarget{}, fmt.Errorf("invalid zap upstream address %q", raw)
	}

	host, port, err := net.SplitHostPort(s)
	if err != nil {
		// No port supplied; accept bare IPv4, bracketed/bare IPv6, *.zt, or hostname.
		host = strings.Trim(s, "[]")
		if host == "" {
			return parsedTarget{}, fmt.Errorf("invalid zap upstream host %q", raw)
		}
		port = transport.ZAPPort
	} else {
		if host == "" {
			return parsedTarget{}, fmt.Errorf("missing host in zap upstream %q", raw)
		}
		if port == "" {
			port = transport.ZAPPort
		} else {
			p, perr := strconv.Atoi(port)
			if perr != nil || p < 1 || p > 65535 {
				return parsedTarget{}, fmt.Errorf("invalid port %q in zap upstream %q", port, raw)
			}
		}
	}

	isZT := fabric.IsHost(host)
	cleanHost := strings.TrimSuffix(host, ".")
	if net.ParseIP(cleanHost) == nil && !isValidHostname(cleanHost) {
		return parsedTarget{}, fmt.Errorf("invalid zap upstream host %q", host)
	}

	return parsedTarget{
		addr: net.JoinHostPort(cleanHost, port),
		host: cleanHost,
		isZT: isZT,
	}, nil
}

func isValidHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			isDash := c == '-' && i > 0 && i < len(label)-1
			if !isAlphaNum && !isDash {
				return false
			}
		}
	}
	return true
}

func parseStanza(c *caddy.Controller) (*ZAP, error) {
	z := newZAP()

	if !c.Args(&z.from) {
		return z, c.ArgErr()
	}
	normalized := plugin.Host(z.from).NormalizeExact()
	if len(normalized) == 0 {
		return z, fmt.Errorf("unable to normalize %q", z.from)
	}
	z.from = normalized[0]

	to := c.RemainingArgs()
	if len(to) == 0 {
		return z, c.ArgErr()
	}

	targets := make([]parsedTarget, 0, len(to))
	for _, raw := range to {
		t, err := parseTarget(raw)
		if err != nil {
			return z, err
		}
		targets = append(targets, t)
	}

	for c.NextBlock() {
		if err := parseBlock(c, z); err != nil {
			return z, err
		}
	}

	if z.tlsConfig == nil {
		cfg, err := defaultPurePQClientTLS()
		if err != nil {
			return z, err
		}
		z.tlsConfig = cfg
	} else if z.tlsConfig.RootCAs == nil {
		roots, err := fabric.SystemCertPool()
		if err != nil {
			return z, err
		}
		z.tlsConfig.RootCAs = roots
	}

	if err := validatePurePQClientCerts(z.tlsConfig); err != nil {
		return z, err
	}

	for _, t := range targets {
		pr, err := newProxy(t.addr, t.host, t.isZT, z.tlsConfig, z.tlsServerName)
		if err != nil {
			return nil, err
		}
		z.proxies = append(z.proxies, pr)
	}

	return z, nil
}

func parseBlock(c *caddy.Controller, z *ZAP) error {
	switch c.Val() {
	case "except":
		ignore := c.RemainingArgs()
		if len(ignore) == 0 {
			return c.ArgErr()
		}
		for i := range ignore {
			z.ignored = append(z.ignored, plugin.Host(ignore[i]).NormalizeExact()...)
		}
	case "tls":
		args := c.RemainingArgs()
		if len(args) > 3 {
			return c.ArgErr()
		}
		if len(args) == 0 {
			cfg, err := defaultPurePQClientTLS()
			if err != nil {
				return err
			}
			z.tlsConfig = cfg
			return nil
		}
		for i := range args {
			if !filepath.IsAbs(args[i]) && dnsserver.GetConfig(c).Root != "" {
				args[i] = filepath.Join(dnsserver.GetConfig(c).Root, args[i])
			}
		}
		tlsConfig, err := pkgtls.NewTLSConfigFromArgs(args...)
		if err != nil {
			return err
		}
		z.tlsConfig = tlsConfig
	case "tls_servername":
		if !c.NextArg() {
			return c.ArgErr()
		}
		z.tlsServerName = c.Val()
	case "policy":
		if !c.NextArg() {
			return c.ArgErr()
		}
		switch x := c.Val(); x {
		case "random":
			z.p = &random{}
		case "round_robin":
			z.p = &roundRobin{}
		case "sequential":
			z.p = &sequential{}
		default:
			return c.Errf("unknown policy %q", x)
		}
	case "expire":
		if !c.NextArg() {
			return c.ArgErr()
		}
		d, err := time.ParseDuration(c.Val())
		if err != nil || d <= 0 {
			return c.Errf("invalid expire duration %q", c.Val())
		}
		z.timeout = d
	case "fallthrough":
		z.Fall.SetZonesFromArgs(c.RemainingArgs())
	default:
		if c.Val() != "}" {
			return c.Errf("unknown property %q", c.Val())
		}
	}
	return nil
}

func defaultPurePQClientTLS() (*tls.Config, error) {
	files, err := fabric.ResolvePQTLSFiles(fabric.PQTLSFiles{})
	if err != nil {
		return nil, err
	}
	roots, err := fabric.SystemCertPool()
	if err != nil {
		return nil, err
	}

	var cfg *tls.Config
	switch {
	case files.CertFile != "" && files.KeyFile != "":
		cfg, err = pkgtls.NewTLSConfig(files.CertFile, files.KeyFile, files.CAFile)
		if err != nil {
			return nil, err
		}
		if cfg.RootCAs == nil {
			cfg.RootCAs = roots
		}
	case files.CAFile != "":
		cfg, err = pkgtls.NewTLSClientConfig(files.CAFile)
		if err != nil {
			return nil, err
		}
	default:
		cfg = &tls.Config{RootCAs: roots}
	}
	if files.ServerName != "" {
		cfg.ServerName = files.ServerName
	}
	return zaptransport.PurePQTLSConfig(cfg), nil
}

func validatePurePQClientCerts(cfg *tls.Config) error {
	if cfg == nil {
		return fmt.Errorf("%w: nil TLS config", zaptransport.ErrPurePQRequired)
	}
	for i, c := range cfg.Certificates {
		if len(c.Certificate) > 0 {
			for j, der := range c.Certificate {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return fmt.Errorf("%w: parse client certificate[%d][%d]: %v", zaptransport.ErrPurePQRequired, i, j, err)
				}
				if !zaptransport.IsPQCert(cert) {
					return fmt.Errorf("%w: client certificate[%d][%d] uses %v/%v, want ML-DSA",
						zaptransport.ErrPurePQRequired, i, j, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
				}
			}
		} else if c.Leaf != nil && !zaptransport.IsPQCert(c.Leaf) {
			return fmt.Errorf("%w: client certificate[%d] uses %v/%v, want ML-DSA",
				zaptransport.ErrPurePQRequired, i, c.Leaf.PublicKeyAlgorithm, c.Leaf.SignatureAlgorithm)
		}
	}
	return nil
}
