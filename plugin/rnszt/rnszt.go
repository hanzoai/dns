package rnszt

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/fall"
	clog "github.com/hanzoai/dns/plugin/pkg/log"
	"github.com/hanzoai/dns/request"

	"github.com/miekg/dns"
)

var log = clog.NewWithPlugin("rnszt")

const srvPrefix = "_zap._tcp."

// RNSZT is a CoreDNS plugin that resolves .zt, .rns.zt, and federated org
// (.hanzo.zt, .lux.zt, .zoo.zt) DNS names directly over Pure-PQ ZAP (:9182,
// ZAP_OP_MESH_RESOLVE = 0x56) from hanzod's RNS-verified ML-DSA-65 path table.
type RNSZT struct {
	Next plugin.Handler
	Fall fall.F

	zones          []string
	endpoints      []parsedEndpoint
	tlsDir         string
	federatedCADir string
	serverName     string
	ttl            time.Duration
	staleTTL       time.Duration
	timeout        time.Duration

	backend resolverBackend
	cache   *recordCache
}

// Name implements plugin.Handler.
func (r *RNSZT) Name() string { return "rnszt" }

// Ready implements ready.Readiness.
func (r *RNSZT) Ready() bool { return r.backend != nil }

// Close terminates background stale-while-revalidate refreshes and closes all
// Pure-PQ ZAP connections to hanzod.
func (r *RNSZT) Close() error {
	if r.cache != nil {
		r.cache.close()
	}
	if r.backend != nil {
		return r.backend.Close()
	}
	return nil
}

// ServeDNS implements plugin.Handler.
func (r *RNSZT) ServeDNS(ctx context.Context, w dns.ResponseWriter, req *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: req}
	qname := state.Name()
	qtype := state.QType()

	zone := plugin.Zones(r.zones).Matches(qname)
	if zone == "" {
		return plugin.NextOrFailure(r.Name(), r.Next, ctx, w, req)
	}

	// Handle apex SOA/NS queries for zt., rns.zt., hanzo.zt., lux.zt., zoo.zt.
	if isApexName(qname, zone) {
		return r.serveApex(w, req, qname, zone, qtype)
	}

	trimmed := strings.TrimSuffix(strings.ToLower(qname), ".")
	isSRVName := false
	lookupName := trimmed
	if strings.HasPrefix(trimmed, srvPrefix) {
		isSRVName = true
		lookupName = strings.TrimPrefix(trimmed, srvPrefix)
	}
	if lookupName == "" || isApexName(dns.Fqdn(lookupName), zone) {
		return r.writeNXDomain(ctx, w, req, qname, zone, true)
	}

	scope := CallerScopeFromContext(ctx)

	// Strict multi-tenant privacy & zero enumeration: private tenant names
	// (<svc>.<tenant>.<brand>.zt) require an authenticated caller matching
	// <tenant> (or SuperAdmin org=="admin"). Unauthorized or anonymous callers
	// receive a blind NXDOMAIN identical to a non-existent name (zero oracle).
	tenant, isPrivate := privateTenantForName(lookupName)
	if isPrivate && !callerAuthorizedForTenant(scope, tenant) {
		return r.writeNXDomain(ctx, w, req, qname, zone, false)
	}

	records, found, ttlSec, err := r.lookup(ctx, lookupName, scope)
	if err != nil {
		log.Warningf("resolve %s failed: %v", lookupName, err)
		return dns.RcodeServerFailure, err
	}
	if !found || len(records) == 0 {
		// Never fall through private tenant queries to upstream/other plugins.
		return r.writeNXDomain(ctx, w, req, qname, zone, !isPrivate)
	}

	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true

	answer, extra := synthesizeRecords(qname, lookupName, isSRVName, qtype, records, ttlSec)
	if len(answer) == 0 {
		// Name exists, requested RR type has no records -> NOERROR + SOA (RFC 2308).
		m.Ns = []dns.RR{r.syntheticSOA(apexZoneFor(qname, zone), ttlSec)}
	} else {
		m.Answer = answer
		m.Extra = extra
	}

	_ = w.WriteMsg(m)
	return dns.RcodeSuccess, nil
}

func (r *RNSZT) lookup(ctx context.Context, name string, scope CallerScope) ([]ZtRecord, bool, uint32, error) {
	key := scope.CacheKey(name)
	if r.cache != nil {
		entry, state, remTTL := r.cache.get(key)
		switch state {
		case cacheFresh:
			RequestCount.WithLabelValues("cache", "hit").Inc()
			return entry.records, entry.found, remTTL, nil
		case cacheStale:
			RequestCount.WithLabelValues("cache", "stale").Inc()
			r.cache.triggerRefresh(key, name, scope, r.timeout, r.backend.Resolve)
			return entry.records, entry.found, remTTL, nil
		}
	}

	var (
		resp RnsResolveResponse
		err  error
	)
	if r.cache != nil {
		resp, err = r.cache.resolveLive(ctx, key, name, scope, r.backend.Resolve)
	} else {
		resp, err = r.backend.Resolve(ctx, name, scope)
	}
	if err != nil {
		return nil, false, 0, err
	}

	// Guard against mismatched QName responses when hanzod echoes QName.
	if resp.QName != "" && !strings.EqualFold(strings.TrimSuffix(resp.QName, "."), name) {
		return nil, false, 0, fmt.Errorf("rnszt: response qname %q does not match query %q", resp.QName, name)
	}

	if !resp.OK || len(resp.Records) == 0 {
		if r.cache != nil {
			r.cache.set(key, nil, false)
		}
		return nil, false, r.defaultTTLSeconds(), nil
	}

	ttlSec := r.defaultTTLSeconds()
	if r.cache != nil {
		ttlSec = r.cache.set(key, resp.Records, true)
	}
	return resp.Records, true, ttlSec, nil
}

func (r *RNSZT) defaultTTLSeconds() uint32 {
	if r.ttl <= 0 {
		return uint32(defaultTTL.Seconds())
	}
	s := uint32(r.ttl.Seconds())
	if s == 0 {
		return 1
	}
	return s
}

func (r *RNSZT) serveApex(w dns.ResponseWriter, req *dns.Msg, qname, zone string, qtype uint16) (int, error) {
	ttlSec := r.defaultTTLSeconds()
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true

	apex := apexZoneFor(qname, zone)
	switch qtype {
	case dns.TypeSOA:
		m.Answer = []dns.RR{r.syntheticSOA(apex, ttlSec)}
	case dns.TypeNS:
		m.Answer = []dns.RR{&dns.NS{
			Hdr: dns.RR_Header{Name: apex, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttlSec},
			Ns:  "ns.rns." + apex,
		}}
	default:
		m.Ns = []dns.RR{r.syntheticSOA(apex, ttlSec)}
	}
	_ = w.WriteMsg(m)
	return dns.RcodeSuccess, nil
}

func (r *RNSZT) writeNXDomain(ctx context.Context, w dns.ResponseWriter, req *dns.Msg, qname, zone string, allowFallthrough bool) (int, error) {
	if allowFallthrough && r.Fall.Through(qname) && r.Next != nil {
		return plugin.NextOrFailure(r.Name(), r.Next, ctx, w, req)
	}
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeNameError)
	m.Authoritative = true
	m.Ns = []dns.RR{r.syntheticSOA(apexZoneFor(qname, zone), r.defaultTTLSeconds())}
	_ = w.WriteMsg(m)
	return dns.RcodeSuccess, nil
}

func (r *RNSZT) syntheticSOA(zone string, ttlSec uint32) *dns.SOA {
	z := dns.Fqdn(zone)
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: z, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttlSec},
		Ns:      "ns.rns." + z,
		Mbox:    "hostmaster." + z,
		Serial:  1,
		Refresh: 60,
		Retry:   15,
		Expire:  600,
		Minttl:  ttlSec,
	}
}

func isApexName(qname, matchedZone string) bool {
	q := strings.ToLower(dns.Fqdn(qname))
	if q == strings.ToLower(dns.Fqdn(matchedZone)) {
		return true
	}
	for _, z := range DefaultFederatedZones {
		if q == z {
			return true
		}
	}
	return false
}

func apexZoneFor(qname, matchedZone string) string {
	q := strings.ToLower(dns.Fqdn(qname))
	for _, z := range []string{"hanzo.zt.", "lux.zt.", "zoo.zt.", "rns.zt.", "zt."} {
		if q == z || strings.HasSuffix(q, "."+z) {
			return z
		}
	}
	return dns.Fqdn(matchedZone)
}

// synthesizeRecords converts one or more verified ZtRecords (ordered by lowest
// hops, lowest RTT, newest timestamp) into RFC 1035 / RFC 2782 DNS resource
// records (A, AAAA, SRV, TXT, ANY).
func synthesizeRecords(qname, lookupName string, isSRVName bool, qtype uint16, records []ZtRecord, ttlSec uint32) (answer, extra []dns.RR) {
	if ttlSec == 0 {
		ttlSec = 1
	}
	ipv4s, ipv6s := collectIPs(records)
	targetFQDN := dns.Fqdn(lookupName)

	makeA := func(owner string) []dns.RR {
		out := make([]dns.RR, 0, len(ipv4s))
		for _, ip := range ipv4s {
			out = append(out, &dns.A{
				Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttlSec},
				A:   ip,
			})
		}
		return out
	}
	makeAAAA := func(owner string) []dns.RR {
		out := make([]dns.RR, 0, len(ipv6s))
		for _, ip := range ipv6s {
			out = append(out, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: owner, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttlSec},
				AAAA: ip,
			})
		}
		return out
	}
	makeSRVs := func(owner string) []dns.RR {
		type srvKey struct {
			target string
			port   uint16
		}
		seen := make(map[srvKey]struct{}, len(records))
		out := make([]dns.RR, 0, len(records))
		for _, rec := range records {
			port := resolvePort(rec)
			key := srvKey{target: targetFQDN, port: port}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, &dns.SRV{
				Hdr:      dns.RR_Header{Name: owner, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttlSec},
				Priority: 10 + uint16(rec.Hops),
				Weight:   100,
				Port:     port,
				Target:   targetFQDN,
			})
		}
		return out
	}
	makeTXTs := func(owner string) []dns.RR {
		out := make([]dns.RR, 0, len(records))
		for _, rec := range records {
			ep := resolveEndpoint(rec, lookupName)
			txt := fmt.Sprintf("dest_hash=%s endpoint=%s hops=%d", strings.ToLower(strings.TrimSpace(rec.DestHash)), ep, rec.Hops)
			out = append(out, &dns.TXT{
				Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttlSec},
				Txt: []string{txt},
			})
		}
		return out
	}

	if isSRVName {
		if qtype == dns.TypeSRV || qtype == dns.TypeANY {
			answer = append(answer, makeSRVs(qname)...)
			extra = append(extra, makeA(targetFQDN)...)
			extra = append(extra, makeAAAA(targetFQDN)...)
		}
		return answer, extra
	}

	switch qtype {
	case dns.TypeA:
		answer = makeA(qname)
	case dns.TypeAAAA:
		answer = makeAAAA(qname)
	case dns.TypeSRV:
		answer = makeSRVs(qname)
		extra = append(extra, makeA(targetFQDN)...)
		extra = append(extra, makeAAAA(targetFQDN)...)
	case dns.TypeTXT:
		answer = makeTXTs(qname)
	case dns.TypeANY:
		answer = append(answer, makeA(qname)...)
		answer = append(answer, makeAAAA(qname)...)
		answer = append(answer, makeSRVs(qname)...)
		answer = append(answer, makeTXTs(qname)...)
	}
	return answer, extra
}

func collectIPs(records []ZtRecord) (ipv4s, ipv6s []net.IP) {
	seen4 := make(map[string]struct{})
	seen6 := make(map[string]struct{})

	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			s := v4.String()
			if _, ok := seen4[s]; !ok {
				seen4[s] = struct{}{}
				ipv4s = append(ipv4s, v4)
			}
			return
		}
		if v6 := ip.To16(); v6 != nil {
			s := v6.String()
			if _, ok := seen6[s]; !ok {
				seen6[s] = struct{}{}
				ipv6s = append(ipv6s, v6)
			}
		}
	}

	for _, rec := range records {
		addedForRec := false
		for _, ipStr := range rec.IPs {
			if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
				addIP(ip)
				addedForRec = true
			}
		}
		if !addedForRec {
			for _, ep := range rec.Endpoints {
				if host := endpointHost(ep); host != "" {
					if ip := net.ParseIP(host); ip != nil {
						addIP(ip)
					}
				}
			}
		}
	}
	return ipv4s, ipv6s
}

func resolvePort(rec ZtRecord) uint16 {
	for _, p := range rec.Ports {
		if p > 0 {
			return p
		}
	}
	for _, ep := range rec.Endpoints {
		s := strings.TrimSpace(ep)
		if idx := strings.Index(s, "://"); idx >= 0 {
			s = s[idx+3:]
		}
		if _, pStr, err := net.SplitHostPort(s); err == nil {
			if p, perr := strconv.Atoi(pStr); perr == nil && p >= 1 && p <= 65535 {
				return uint16(p)
			}
		}
	}
	return 9182
}

func resolveEndpoint(rec ZtRecord, lookupName string) string {
	for _, ep := range rec.Endpoints {
		if trimmed := strings.TrimSpace(ep); trimmed != "" {
			return trimmed
		}
	}
	host := lookupName
	for _, ipStr := range rec.IPs {
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
			host = ip.String()
			break
		}
	}
	return "zap+pq://" + net.JoinHostPort(host, strconv.Itoa(int(resolvePort(rec))))
}

func endpointHost(ep string) string {
	s := strings.TrimSpace(ep)
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(s, "[]")
}
