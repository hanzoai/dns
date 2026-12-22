package zap

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/debug"
	"github.com/hanzoai/dns/plugin/pkg/fall"
	"github.com/hanzoai/dns/request"

	"github.com/miekg/dns"
	ot "github.com/opentracing/opentracing-go"
)

const defaultTimeout = 5 * time.Second

// ErrNoHealthy is returned when no healthy ZAP upstream answers the query.
var ErrNoHealthy = errors.New("no healthy ZAP upstreams")

// ZAP forwards raw RFC 1035 wire DNS queries to upstream Hanzo DNS servers over
// pooled Pure-PQ mTLS 1.3 ZAP connections (ML-KEM-1024 + ML-DSA-65).
type ZAP struct {
	proxies []*Proxy
	p       Policy

	from    string
	ignored []string

	tlsConfig     *tls.Config
	tlsServerName string
	timeout       time.Duration

	Fall fall.F
	Next plugin.Handler
}

func newZAP() *ZAP {
	return &ZAP{
		p:       new(random),
		timeout: defaultTimeout,
	}
}

// Name implements plugin.Handler.
func (z *ZAP) Name() string { return "zap" }

func (z *ZAP) len() int { return len(z.proxies) }

func (z *ZAP) list() []*Proxy { return z.p.List(z.proxies) }

// Close closes all pooled ZAP upstream connections.
func (z *ZAP) Close() error {
	for _, p := range z.proxies {
		p.Close()
	}
	return nil
}

// ServeDNS implements plugin.Handler.
func (z *ZAP) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	if !z.match(state) {
		if z.Next != nil {
			return plugin.NextOrFailure(z.Name(), z.Next, ctx, w, r)
		}
		return dns.RcodeServerFailure, nil
	}

	var (
		span = ot.SpanFromContext(ctx)
		ret  *dns.Msg
		err  error
		i    int
	)
	list := z.list()
	timeout := z.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		if i >= len(list) {
			break
		}

		proxy := list[i]
		i++

		callCtx := ctx
		var child ot.Span
		if span != nil {
			child, callCtx = ot.StartSpanFromContext(callCtx, "zap_query")
		}
		var cancel context.CancelFunc
		callCtx, cancel = context.WithDeadline(callCtx, deadline)

		ret, err = proxy.query(callCtx, r)
		cancel()
		if child != nil {
			child.Finish()
		}
		if err != nil {
			continue
		}

		if !state.Match(ret) {
			debug.Hexdumpf(ret, "Wrong reply for id: %d, %s %d", ret.Id, state.QName(), state.QType())
			formerr := new(dns.Msg)
			formerr.SetRcode(state.Req, dns.RcodeFormatError)
			_ = w.WriteMsg(formerr)
			return 0, nil
		}

		if ret.Rcode == dns.RcodeNameError && z.Fall.Through(state.Name()) && z.Next != nil {
			return plugin.NextOrFailure(z.Name(), z.Next, ctx, w, r)
		}

		_ = w.WriteMsg(ret)
		return 0, nil
	}

	if z.Fall.Through(state.Name()) && z.Next != nil {
		return plugin.NextOrFailure(z.Name(), z.Next, ctx, w, r)
	}
	if err != nil {
		return dns.RcodeServerFailure, err
	}
	return dns.RcodeServerFailure, ErrNoHealthy
}

func (z *ZAP) match(state request.Request) bool {
	return plugin.Name(z.from).Matches(state.Name()) && z.isAllowedDomain(state.Name())
}

func (z *ZAP) isAllowedDomain(name string) bool {
	if dns.Name(name) == dns.Name(z.from) {
		return true
	}
	for _, ignore := range z.ignored {
		if plugin.Name(ignore).Matches(name) {
			return false
		}
	}
	return true
}
