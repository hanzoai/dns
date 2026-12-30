package rnszt

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"

	"hanzo.ai/fabric"
)

func init() { plugin.Register("rnszt", setup) }

func setup(c *caddy.Controller) error {
	r, err := parseRNSZT(c)
	if err != nil {
		return plugin.Error("rnszt", err)
	}

	c.OnShutdown(r.Close)
	c.OnFinalShutdown(r.Close)

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		r.Next = next
		return r
	})
	return nil
}

func parseRNSZT(c *caddy.Controller) (*RNSZT, error) {
	var (
		r   *RNSZT
		err error
		i   int
	)
	for c.Next() {
		if i > 0 {
			return nil, plugin.ErrOnce
		}
		i++
		r, err = parseStanza(c)
		if err != nil {
			return nil, err
		}
	}
	if r == nil {
		return nil, fmt.Errorf("rnszt: empty configuration")
	}
	return r, nil
}

func parseStanza(c *caddy.Controller) (*RNSZT, error) {
	r := &RNSZT{
		tlsDir:         fabric.DefaultPQTLSPath,
		federatedCADir: strings.TrimSpace(os.Getenv(EnvFederatedCADir)),
		serverName:     fabric.DefaultPQTLSServerName,
		ttl:            defaultTTL,
		staleTTL:       defaultStaleTTL,
		timeout:        defaultRPCTimeout,
	}

	args := c.RemainingArgs()
	if len(args) > 0 {
		r.zones = plugin.OriginsFromArgsOrServerBlock(args, c.ServerBlockKeys)
	} else {
		sbZones := plugin.OriginsFromArgsOrServerBlock(nil, c.ServerBlockKeys)
		if len(sbZones) == 0 || (len(sbZones) == 1 && sbZones[0] == ".") {
			r.zones = append([]string(nil), DefaultFederatedZones...)
		} else {
			r.zones = sbZones
		}
	}
	r.zones = ensureFederatedSubzones(r.zones)

	resolveRel := func(dir string) string {
		if !filepath.IsAbs(dir) {
			if root := dnsserver.GetConfig(c).Root; root != "" {
				return filepath.Join(root, dir)
			}
		}
		return dir
	}

	for c.NextBlock() {
		switch c.Val() {
		case "endpoints":
			rawEps := c.RemainingArgs()
			if len(rawEps) == 0 {
				return nil, c.ArgErr()
			}
			for _, raw := range rawEps {
				ep, err := parseEndpoint(raw)
				if err != nil {
					return nil, err
				}
				r.endpoints = append(r.endpoints, ep)
			}
		case "tls_dir":
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			r.tlsDir = resolveRel(c.Val())
		case "federated_ca_dir":
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			r.federatedCADir = resolveRel(c.Val())
		case "server_name":
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			r.serverName = strings.TrimSpace(c.Val())
			if r.serverName == "" {
				return nil, c.Err("empty server_name")
			}
		case "ttl":
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			d, err := time.ParseDuration(c.Val())
			if err != nil || d <= 0 {
				return nil, c.Errf("invalid ttl duration %q", c.Val())
			}
			r.ttl = d
		case "stale_ttl":
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			d, err := time.ParseDuration(c.Val())
			if err != nil || d < 0 {
				return nil, c.Errf("invalid stale_ttl duration %q", c.Val())
			}
			r.staleTTL = d
		case "timeout":
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			d, err := time.ParseDuration(c.Val())
			if err != nil || d <= 0 {
				return nil, c.Errf("invalid timeout duration %q", c.Val())
			}
			r.timeout = d
		case "fallthrough":
			r.Fall.SetZonesFromArgs(c.RemainingArgs())
		default:
			if c.Val() != "}" {
				return nil, c.Errf("unknown property %q", c.Val())
			}
		}
	}

	if len(r.endpoints) == 0 {
		return nil, c.Err("at least one endpoints entry is required")
	}

	client, err := newZAPMeshClient(r.endpoints, r.tlsDir, r.federatedCADir, r.serverName, r.timeout)
	if err != nil {
		return nil, err
	}
	r.backend = client
	r.cache = newRecordCache(r.ttl, r.staleTTL)
	return r, nil
}

// ensureFederatedSubzones guarantees that whenever zt. is served, all canonical
// federated subzones (rns.zt., hanzo.zt., lux.zt., zoo.zt.) are explicitly
// listed so longest-suffix matching returns the exact org apex.
func ensureFederatedSubzones(zones []string) []string {
	hasZT := false
	seen := make(map[string]struct{}, len(zones)+len(DefaultFederatedZones))
	out := make([]string, 0, len(zones)+len(DefaultFederatedZones))
	for _, z := range zones {
		nz := strings.ToLower(z)
		if nz == "zt." {
			hasZT = true
		}
		if _, ok := seen[nz]; !ok {
			seen[nz] = struct{}{}
			out = append(out, nz)
		}
	}
	if hasZT {
		for _, fz := range DefaultFederatedZones {
			if _, ok := seen[fz]; !ok {
				seen[fz] = struct{}{}
				out = append(out, fz)
			}
		}
	}
	return out
}

func parseEndpoint(raw string) (parsedEndpoint, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedEndpoint{}, fmt.Errorf("rnszt: empty endpoint")
	}

	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme := strings.ToLower(s[:idx])
		if scheme != "zap+pq" && scheme != "zap" {
			return parsedEndpoint{}, fmt.Errorf("rnszt: unsupported endpoint scheme %q in %q (expected zap+pq://)", scheme, raw)
		}
		s = s[idx+3:]
	}
	if s == "" || strings.ContainsAny(s, "/?#") {
		return parsedEndpoint{}, fmt.Errorf("rnszt: invalid endpoint %q", raw)
	}

	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.Trim(s, "[]")
		if host == "" {
			return parsedEndpoint{}, fmt.Errorf("rnszt: invalid endpoint host %q", raw)
		}
		port = defaultMeshPort
	} else {
		if host == "" {
			return parsedEndpoint{}, fmt.Errorf("rnszt: missing host in endpoint %q", raw)
		}
		if port == "" {
			port = defaultMeshPort
		} else {
			p, perr := strconv.Atoi(port)
			if perr != nil || p < 1 || p > 65535 {
				return parsedEndpoint{}, fmt.Errorf("rnszt: invalid port %q in endpoint %q", port, raw)
			}
		}
	}

	cleanHost := strings.TrimSuffix(strings.ToLower(host), ".")
	if net.ParseIP(cleanHost) == nil && !isValidHostname(cleanHost) {
		return parsedEndpoint{}, fmt.Errorf("rnszt: invalid endpoint hostname %q", host)
	}

	return parsedEndpoint{
		raw:  raw,
		addr: net.JoinHostPort(cleanHost, port),
		host: cleanHost,
		org:  FederatedOrgForName(cleanHost),
	}, nil
}

func isValidHostname(h string) bool {
	if len(h) == 0 || len(h) > maxQueryNameLen {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := range len(label) {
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
