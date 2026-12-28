package cloudflare

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/hanzoai/dns/core/dnsserver"
	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/fall"
	clog "github.com/hanzoai/dns/plugin/pkg/log"
)

var log = clog.NewWithPlugin("cloudflare")

func init() {
	caddy.RegisterPlugin("cloudflare", caddy.Plugin{
		ServerType: "dns",
		Action:     setup,
	})
}

type parsedConfig struct {
	zones    []string
	zoneIDs  map[string]string
	apiBase  string
	kmsPath  string
	kmsURL   string
	tokenEnv string
	refresh  time.Duration
	fall     fall.F
}

func setup(c *caddy.Controller) error {
	cfg, err := parse(c)
	if err != nil {
		return plugin.Error("cloudflare", err)
	}

	var kmsProvider *KMSTokenProvider
	if cfg.kmsPath != "" {
		kmsProvider = &KMSTokenProvider{
			BaseURL:    cfg.kmsURL,
			SecretPath: cfg.kmsPath,
		}
	}
	tokens := &ResolverTokenProvider{
		KMS:    kmsProvider,
		EnvVar: cfg.tokenEnv,
	}

	client, err := NewClient(cfg.apiBase, tokens, nil)
	if err != nil {
		return plugin.Error("cloudflare", err)
	}

	h, err := New(client, cfg.zones, cfg.zoneIDs, cfg.refresh)
	if err != nil {
		return plugin.Error("cloudflare", err)
	}
	h.Fall = cfg.fall

	ctrl := h.ControlHandler()

	c.OnStartup(func() error {
		dnsserver.RegisterZAPControlHandler(ctrl)
		initCtx, cancel := context.WithTimeout(context.Background(), defaultHTTPTimeout)
		defer cancel()
		if err := h.RefreshNow(initCtx); err != nil {
			// Log without exposing credentials; background loop will keep retrying.
			log.Warningf("initial Cloudflare sync failed: %v", err)
		}
		h.StartBackgroundRefresh(context.Background())
		return nil
	})
	shutdown := func() error {
		dnsserver.UnregisterZAPControlHandler(ctrl)
		h.Stop()
		return nil
	}
	c.OnRestart(shutdown)
	c.OnFinalShutdown(shutdown)

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		h.Next = next
		return h
	})
	return nil
}

func parse(c *caddy.Controller) (*parsedConfig, error) {
	cfg := &parsedConfig{
		zoneIDs:  make(map[string]string),
		apiBase:  DefaultAPIBase,
		tokenEnv: DefaultTokenEnv,
		refresh:  defaultRefreshInterval,
	}

	seen := false
	for c.Next() {
		if seen {
			return nil, c.Err("duplicate cloudflare block in server block")
		}
		seen = true

		for _, arg := range c.RemainingArgs() {
			if strings.Contains(arg, ":") {
				parts := strings.SplitN(arg, ":", 2)
				zoneName, zoneID := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
				if err := ValidateZoneName(zoneName); err != nil {
					return nil, c.Errf("invalid zone %q: %v", arg, err)
				}
				if err := ValidateID(zoneID); err != nil {
					return nil, c.Errf("invalid zone ID in %q: %v", arg, err)
				}
				fqdn := toFQDN(zoneName)
				if prev, exists := cfg.zoneIDs[fqdn]; exists && prev != zoneID {
					return nil, c.Errf("conflicting zone ID for %q", zoneName)
				}
				cfg.zoneIDs[fqdn] = zoneID
				cfg.zones = append(cfg.zones, fqdn)
			} else {
				if err := ValidateZoneName(arg); err != nil {
					return nil, c.Errf("invalid zone %q: %v", arg, err)
				}
				cfg.zones = append(cfg.zones, toFQDN(arg))
			}
		}

		for c.NextBlock() {
			switch c.Val() {
			case "api_base":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				base, err := ValidateAPIBase(c.Val())
				if err != nil {
					return nil, c.Errf("invalid api_base: %v", err)
				}
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				cfg.apiBase = base

			case "kms_path":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				p := strings.TrimSpace(c.Val())
				if err := ValidateKMSPath(p); err != nil {
					return nil, c.Errf("invalid kms_path: %v", err)
				}
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				cfg.kmsPath = p

			case "kms_url":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				u, err := ValidateAPIBase(c.Val())
				if err != nil {
					return nil, c.Errf("invalid kms_url: %v", err)
				}
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				cfg.kmsURL = u

			case "token_env":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				envName := strings.TrimSpace(c.Val())
				if !isValidEnvName(envName) {
					return nil, c.Errf("invalid token_env %q", envName)
				}
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				cfg.tokenEnv = envName

			case "refresh":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				raw := strings.TrimSpace(c.Val())
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				if _, err := strconv.Atoi(raw); err == nil {
					raw += "s"
				}
				d, err := time.ParseDuration(raw)
				if err != nil {
					return nil, c.Errf("invalid refresh duration %q: %v", raw, err)
				}
				if d <= 0 {
					return nil, c.Errf("refresh duration must be positive: %q", raw)
				}
				cfg.refresh = d

			case "fallthrough":
				cfg.fall.SetZonesFromArgs(c.RemainingArgs())

			default:
				return nil, c.Errf("unknown property %q", c.Val())
			}
		}
	}

	return cfg, nil
}

func isValidEnvName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if i == 0 {
			if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_') {
				return false
			}
		} else {
			if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_') {
				return false
			}
		}
	}
	return true
}
