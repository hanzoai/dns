package cloudflare

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hanzoai/dns/plugin"
	"github.com/hanzoai/dns/plugin/pkg/fall"
	"github.com/hanzoai/dns/request"
	"github.com/miekg/dns"
)

const (
	defaultRefreshInterval = 1 * time.Minute
	autoTTLDefaultSeconds  = 300
)

// Cloudflare is a CoreDNS plugin that serves authoritative DNS answers from a
// thread-safe TTL-cached snapshot synced with Cloudflare API v4, with
// background refresh, fallthrough support, and instant write-through cache
// invalidation on local mutations.
type Cloudflare struct {
	Next    plugin.Handler
	Fall    fall.F
	Client  *Client
	Zones   []string          // Optional zone FQDN filter; empty means all account zones.
	ZoneIDs map[string]string // Optional explicit zone FQDN -> Cloudflare zone ID map.
	Refresh time.Duration

	mu       sync.RWMutex
	snapshot *zoneSnapshot
	ready    atomic.Bool

	runMu  sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type zoneSnapshot struct {
	updatedAt time.Time
	zoneNames []string // lowercase FQDNs sorted by descending length for longest-match
	byName    map[string]*cachedZone
	byID      map[string]*cachedZone
}

type cachedZone struct {
	zone       Zone
	fqdn       string
	updatedAt  time.Time
	records    []Record
	byNameType map[string]map[uint16][]dns.RR
	names      map[string]struct{}
	soa        *dns.SOA
}

// New constructs a Cloudflare plugin instance backed by client.
func New(client *Client, zones []string, zoneIDs map[string]string, refresh time.Duration) (*Cloudflare, error) {
	if client == nil {
		return nil, fmt.Errorf("cloudflare: client is required")
	}
	if refresh <= 0 {
		refresh = defaultRefreshInterval
	}
	normZones := make([]string, 0, len(zones))
	seen := make(map[string]bool, len(zones))
	for _, z := range zones {
		fqdn := toFQDN(z)
		if fqdn == "." {
			continue
		}
		if !seen[fqdn] {
			seen[fqdn] = true
			normZones = append(normZones, fqdn)
		}
	}
	normIDs := make(map[string]string, len(zoneIDs))
	for k, v := range zoneIDs {
		fqdn := toFQDN(k)
		normIDs[fqdn] = v
		if !seen[fqdn] {
			seen[fqdn] = true
			normZones = append(normZones, fqdn)
		}
	}

	return &Cloudflare{
		Client:  client,
		Zones:   normZones,
		ZoneIDs: normIDs,
		Refresh: refresh,
		snapshot: &zoneSnapshot{
			byName: make(map[string]*cachedZone),
			byID:   make(map[string]*cachedZone),
		},
	}, nil
}

// Name implements plugin.Handler.
func (c *Cloudflare) Name() string { return "cloudflare" }

// Ready implements ready.Readiness.
func (c *Cloudflare) Ready() bool { return c.ready.Load() }

// ControlHandler returns an http.Handler wired to this Cloudflare plugin for
// registration on the Pure-PQ ZAP (default :9999) control plane.
func (c *Cloudflare) ControlHandler(opts ...ControlOption) http.Handler {
	return NewControlHandler(c, opts...)
}

// Run performs an initial sync from Cloudflare API v4 and starts the periodic
// background refresh loop until ctx is canceled or Stop is called.
func (c *Cloudflare) Run(ctx context.Context) error {
	if err := c.RefreshNow(ctx); err != nil {
		return err
	}
	c.StartBackgroundRefresh(ctx)
	return nil
}

// StartBackgroundRefresh starts the background refresh goroutine without
// blocking on an initial refresh. Calling Stop waits for clean exit.
func (c *Cloudflare) StartBackgroundRefresh(parent context.Context) {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	if c.cancel != nil {
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	c.cancel = cancel

	interval := c.Refresh
	if interval <= 0 {
		interval = defaultRefreshInterval
	}

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				syncCtx, syncCancel := context.WithTimeout(ctx, interval)
				if err := c.RefreshNow(syncCtx); err != nil {
					log.Warningf("background refresh failed: %v", err)
				}
				syncCancel()
			}
		}
	}()
}

// Stop halts the background refresh loop and waits for it to exit cleanly.
func (c *Cloudflare) Stop() {
	c.runMu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.wg.Wait()
}

// RefreshNow fetches all configured zones (or all accessible account zones when
// Zones is empty) and their DNS records, then atomically swaps the cached snapshot.
func (c *Cloudflare) RefreshNow(ctx context.Context) error {
	zones, err := c.resolveTargetZones(ctx)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	byName := make(map[string]*cachedZone, len(zones))
	byID := make(map[string]*cachedZone, len(zones))
	zoneNames := make([]string, 0, len(zones))

	for _, z := range zones {
		recs, err := c.Client.ListRecords(ctx, z.ID)
		if err != nil {
			return err
		}
		cz := buildCachedZone(z, recs, now)
		byName[cz.fqdn] = cz
		byID[z.ID] = cz
		zoneNames = append(zoneNames, cz.fqdn)
	}
	sortZonesLongestFirst(zoneNames)

	c.mu.Lock()
	c.snapshot = &zoneSnapshot{
		updatedAt: now,
		zoneNames: zoneNames,
		byName:    byName,
		byID:      byID,
	}
	c.mu.Unlock()
	c.ready.Store(true)
	return nil
}

// RefreshZone re-syncs one zone from Cloudflare API v4 and updates the snapshot.
func (c *Cloudflare) RefreshZone(ctx context.Context, zoneIDOrName string) (*Zone, error) {
	z, err := c.resolveZoneCachedOrAPI(ctx, zoneIDOrName)
	if err != nil {
		return nil, err
	}
	recs, err := c.Client.ListRecords(ctx, z.ID)
	if err != nil {
		return nil, err
	}
	cz := buildCachedZone(*z, recs, time.Now().UTC())
	c.putCachedZone(cz)
	c.ready.Store(true)
	return z, nil
}

// InvalidateZone drops the cached snapshot entry for zoneIDOrName so subsequent
// queries will not serve stale data until refreshed.
func (c *Cloudflare) InvalidateZone(zoneIDOrName string) {
	raw := strings.TrimSpace(zoneIDOrName)
	if raw == "" {
		return
	}
	fqdn := toFQDN(raw)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snapshot == nil {
		return
	}
	cz := c.snapshot.byID[raw]
	if cz == nil {
		cz = c.snapshot.byName[fqdn]
	}
	if cz == nil {
		return
	}
	nextByName := make(map[string]*cachedZone, len(c.snapshot.byName))
	nextByID := make(map[string]*cachedZone, len(c.snapshot.byID))
	nextNames := make([]string, 0, len(c.snapshot.zoneNames))
	for k, v := range c.snapshot.byName {
		if v == cz {
			continue
		}
		nextByName[k] = v
		nextByID[v.zone.ID] = v
		nextNames = append(nextNames, k)
	}
	sortZonesLongestFirst(nextNames)
	c.snapshot = &zoneSnapshot{
		updatedAt: time.Now().UTC(),
		zoneNames: nextNames,
		byName:    nextByName,
		byID:      nextByID,
	}
}

// CreateRecord creates a record via Cloudflare API v4 and performs instant
// write-through cache update so ServeDNS reflects it immediately.
func (c *Cloudflare) CreateRecord(ctx context.Context, zoneIDOrName string, rec Record) (*Record, error) {
	z, err := c.resolveZoneCachedOrAPI(ctx, zoneIDOrName)
	if err != nil {
		return nil, err
	}
	created, err := c.Client.CreateRecord(ctx, z.ID, rec)
	if err != nil {
		return nil, err
	}
	c.writeThroughUpsert(*z, *created)
	return created, nil
}

// UpdateRecord updates a record via Cloudflare API v4 and performs instant
// write-through cache update so ServeDNS reflects it immediately.
func (c *Cloudflare) UpdateRecord(ctx context.Context, zoneIDOrName, recordID string, patch RecordPatch) (*Record, error) {
	z, err := c.resolveZoneCachedOrAPI(ctx, zoneIDOrName)
	if err != nil {
		return nil, err
	}
	updated, err := c.Client.UpdateRecord(ctx, z.ID, recordID, patch)
	if err != nil {
		return nil, err
	}
	c.writeThroughUpsert(*z, *updated)
	return updated, nil
}

// DeleteRecord deletes a record via Cloudflare API v4 and performs instant
// write-through cache invalidation so ServeDNS stops serving it immediately.
func (c *Cloudflare) DeleteRecord(ctx context.Context, zoneIDOrName, recordID string) error {
	z, err := c.resolveZoneCachedOrAPI(ctx, zoneIDOrName)
	if err != nil {
		return err
	}
	if err := c.Client.DeleteRecord(ctx, z.ID, recordID); err != nil {
		return err
	}
	c.writeThroughDelete(z.ID, recordID)
	return nil
}

// SyncZoneRecords executes an idempotent SyncRecords against Cloudflare API v4
// and, unless opts.DryRun is true, refreshes the cached zone snapshot immediately.
func (c *Cloudflare) SyncZoneRecords(ctx context.Context, zoneIDOrName string, desired []Record, opts SyncOptions) (*SyncResult, error) {
	z, err := c.resolveZoneCachedOrAPI(ctx, zoneIDOrName)
	if err != nil {
		return nil, err
	}
	res, err := c.Client.SyncRecords(ctx, z.ID, desired, opts)
	if err != nil {
		return nil, err
	}
	if !opts.DryRun {
		if _, rerr := c.RefreshZone(ctx, z.ID); rerr != nil {
			// Fall back to invalidation so stale entries are never served.
			c.InvalidateZone(z.ID)
		}
	}
	return res, nil
}

// CachedZoneCount returns the number of zones currently loaded in the snapshot.
func (c *Cloudflare) CachedZoneCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.snapshot == nil {
		return 0
	}
	return len(c.snapshot.byName)
}

// ServeDNS implements plugin.Handler.
func (c *Cloudflare) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	origQName := state.Name()
	qname := strings.ToLower(origQName)
	qtype := state.QType()

	c.mu.RLock()
	snap := c.snapshot
	c.mu.RUnlock()

	if snap == nil || len(snap.zoneNames) == 0 {
		return plugin.NextOrFailure(c.Name(), c.Next, ctx, w, r)
	}

	cz := snap.matchZone(qname)
	if cz == nil {
		return plugin.NextOrFailure(c.Name(), c.Next, ctx, w, r)
	}

	// TTL expiry check on snapshot entry: still serve cached snapshot if within
	// refresh window (or even if background refresh is temporarily lagging),
	// never blocking the hot DNS query path on external HTTP I/O.
	if !isSupportedQType(qtype) {
		if c.Fall.Through(qname) {
			return plugin.NextOrFailure(c.Name(), c.Next, ctx, w, r)
		}
		return writeNegativeReply(w, r, cz, qname)
	}

	answers, matchedName := lookupAnswers(cz, qname, qtype)
	if len(answers) > 0 {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = cloneRRsWithName(answers, matchedName, origQName)
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}

	if c.Fall.Through(qname) {
		return plugin.NextOrFailure(c.Name(), c.Next, ctx, w, r)
	}

	return writeNegativeReply(w, r, cz, qname)
}

func (s *zoneSnapshot) matchZone(qname string) *cachedZone {
	for _, zf := range s.zoneNames {
		if qname == zf || strings.HasSuffix(qname, "."+zf) {
			return s.byName[zf]
		}
	}
	return nil
}

func lookupAnswers(cz *cachedZone, qname string, qtype uint16) ([]dns.RR, string) {
	if qtype == dns.TypeSOA && qname == cz.fqdn {
		if rrs := cz.byNameType[qname][dns.TypeSOA]; len(rrs) > 0 {
			return rrs, qname
		}
		if cz.soa != nil {
			return []dns.RR{cz.soa}, qname
		}
	}

	if rrs := lookupDirectOrCNAME(cz, qname, qtype); len(rrs) > 0 {
		return rrs, qname
	}

	// Wildcard match within the zone: *.parent.zone.
	if qname != cz.fqdn {
		if idx := strings.IndexByte(qname, '.'); idx > 0 {
			wild := "*" + qname[idx:]
			if wild == "*."+cz.fqdn || strings.HasSuffix(wild, "."+cz.fqdn) {
				if rrs := lookupDirectOrCNAME(cz, wild, qtype); len(rrs) > 0 {
					return rrs, wild
				}
			}
		}
	}

	return nil, ""
}

func lookupDirectOrCNAME(cz *cachedZone, owner string, qtype uint16) []dns.RR {
	byType := cz.byNameType[owner]
	if byType == nil {
		return nil
	}
	if rrs := byType[qtype]; len(rrs) > 0 {
		return rrs
	}
	if qtype != dns.TypeCNAME {
		if cnames := byType[dns.TypeCNAME]; len(cnames) > 0 {
			out := make([]dns.RR, 0, len(cnames)+2)
			out = append(out, cnames...)
			// If the CNAME target lives in the same authoritative zone, chase one hop.
			if cn, ok := cnames[0].(*dns.CNAME); ok {
				target := strings.ToLower(cn.Target)
				if target != owner {
					if targetRRs := cz.byNameType[target][qtype]; len(targetRRs) > 0 {
						out = append(out, targetRRs...)
					}
				}
			}
			return out
		}
	}
	return nil
}

func cloneRRsWithName(rrs []dns.RR, matchedOwner, origQName string) []dns.RR {
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		cp := dns.Copy(rr)
		if strings.EqualFold(cp.Header().Name, matchedOwner) {
			cp.Header().Name = origQName
		}
		out = append(out, cp)
	}
	return out
}

func writeNegativeReply(w dns.ResponseWriter, r *dns.Msg, cz *cachedZone, qname string) (int, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if cz.soa != nil {
		m.Ns = []dns.RR{dns.Copy(cz.soa)}
	}
	if _, exists := cz.names[qname]; exists || qname == cz.fqdn {
		// NODATA: owner name exists, just not for this qtype.
		m.Rcode = dns.RcodeSuccess
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}
	m.Rcode = dns.RcodeNameError
	_ = w.WriteMsg(m)
	return dns.RcodeNameError, nil
}

func (c *Cloudflare) resolveTargetZones(ctx context.Context) ([]Zone, error) {
	if len(c.Zones) == 0 {
		return c.Client.ListZones(ctx)
	}

	var out []Zone
	var needLookup []string
	for _, zf := range c.Zones {
		if id, ok := c.ZoneIDs[zf]; ok && id != "" {
			z, err := c.Client.GetZone(ctx, id)
			if err != nil {
				return nil, err
			}
			out = append(out, *z)
		} else {
			needLookup = append(needLookup, zf)
		}
	}

	if len(needLookup) > 0 {
		all, err := c.Client.ListZones(ctx)
		if err != nil {
			return nil, err
		}
		byFQDN := make(map[string]Zone, len(all))
		for _, z := range all {
			byFQDN[toFQDN(z.Name)] = z
		}
		for _, want := range needLookup {
			z, ok := byFQDN[want]
			if !ok {
				return nil, fmt.Errorf("%w: %s", ErrZoneNotFound, strings.TrimSuffix(want, "."))
			}
			out = append(out, z)
		}
	}
	return out, nil
}

func (c *Cloudflare) resolveZoneCachedOrAPI(ctx context.Context, zoneIDOrName string) (*Zone, error) {
	raw := strings.TrimSpace(zoneIDOrName)
	if raw == "" {
		return nil, ErrInvalidID
	}

	c.mu.RLock()
	snap := c.snapshot
	if snap != nil {
		if cz := snap.byID[raw]; cz != nil {
			z := cz.zone
			c.mu.RUnlock()
			return &z, nil
		}
		if cz := snap.byName[toFQDN(raw)]; cz != nil {
			z := cz.zone
			c.mu.RUnlock()
			return &z, nil
		}
	}
	c.mu.RUnlock()

	if id, ok := c.ZoneIDs[toFQDN(raw)]; ok && id != "" {
		return c.Client.GetZone(ctx, id)
	}
	return c.Client.ResolveZone(ctx, raw)
}

func (c *Cloudflare) putCachedZone(cz *cachedZone) {
	c.mu.Lock()
	defer c.mu.Unlock()

	prev := c.snapshot
	nextByName := make(map[string]*cachedZone)
	nextByID := make(map[string]*cachedZone)
	if prev != nil {
		for k, v := range prev.byName {
			nextByName[k] = v
			nextByID[v.zone.ID] = v
		}
	}
	nextByName[cz.fqdn] = cz
	nextByID[cz.zone.ID] = cz

	zoneNames := make([]string, 0, len(nextByName))
	for k := range nextByName {
		zoneNames = append(zoneNames, k)
	}
	sortZonesLongestFirst(zoneNames)

	c.snapshot = &zoneSnapshot{
		updatedAt: cz.updatedAt,
		zoneNames: zoneNames,
		byName:    nextByName,
		byID:      nextByID,
	}
}

func (c *Cloudflare) writeThroughUpsert(z Zone, rec Record) {
	c.mu.Lock()
	defer c.mu.Unlock()

	fqdn := toFQDN(z.Name)
	var existing []Record
	if c.snapshot != nil {
		if cz := c.snapshot.byID[z.ID]; cz != nil {
			existing = cz.records
		} else if cz := c.snapshot.byName[fqdn]; cz != nil {
			existing = cz.records
		}
	}

	updated := make([]Record, 0, len(existing)+1)
	replaced := false
	for _, r := range existing {
		if rec.ID != "" && r.ID == rec.ID {
			updated = append(updated, rec)
			replaced = true
		} else {
			updated = append(updated, r)
		}
	}
	if !replaced {
		updated = append(updated, rec)
	}

	cz := buildCachedZone(z, updated, time.Now().UTC())
	nextByName := make(map[string]*cachedZone)
	nextByID := make(map[string]*cachedZone)
	if c.snapshot != nil {
		for k, v := range c.snapshot.byName {
			nextByName[k] = v
			nextByID[v.zone.ID] = v
		}
	}
	nextByName[cz.fqdn] = cz
	nextByID[cz.zone.ID] = cz

	zoneNames := make([]string, 0, len(nextByName))
	for k := range nextByName {
		zoneNames = append(zoneNames, k)
	}
	sortZonesLongestFirst(zoneNames)

	c.snapshot = &zoneSnapshot{
		updatedAt: cz.updatedAt,
		zoneNames: zoneNames,
		byName:    nextByName,
		byID:      nextByID,
	}
	c.ready.Store(true)
}

func (c *Cloudflare) writeThroughDelete(zoneID, recordID string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.snapshot == nil {
		return
	}
	cz := c.snapshot.byID[zoneID]
	if cz == nil {
		return
	}

	remaining := make([]Record, 0, len(cz.records))
	for _, r := range cz.records {
		if r.ID == recordID {
			continue
		}
		remaining = append(remaining, r)
	}
	rebuilt := buildCachedZone(cz.zone, remaining, time.Now().UTC())

	nextByName := make(map[string]*cachedZone, len(c.snapshot.byName))
	nextByID := make(map[string]*cachedZone, len(c.snapshot.byID))
	for k, v := range c.snapshot.byName {
		nextByName[k] = v
		nextByID[v.zone.ID] = v
	}
	nextByName[rebuilt.fqdn] = rebuilt
	nextByID[rebuilt.zone.ID] = rebuilt

	zoneNames := make([]string, 0, len(nextByName))
	for k := range nextByName {
		zoneNames = append(zoneNames, k)
	}
	sortZonesLongestFirst(zoneNames)

	c.snapshot = &zoneSnapshot{
		updatedAt: rebuilt.updatedAt,
		zoneNames: zoneNames,
		byName:    nextByName,
		byID:      nextByID,
	}
}

func buildCachedZone(z Zone, recs []Record, now time.Time) *cachedZone {
	fqdn := toFQDN(z.Name)
	zoneBase := strings.TrimSuffix(fqdn, ".")
	copied := make([]Record, len(recs))
	copy(copied, recs)

	byNameType := make(map[string]map[uint16][]dns.RR)
	names := make(map[string]struct{})
	names[fqdn] = struct{}{}

	var explicitSOA *dns.SOA

	for _, rec := range copied {
		owner := toFQDN(canonicalRecordName(rec.Name, zoneBase))
		rr := recordToRR(rec, owner)
		if rr == nil {
			continue
		}
		rt := rr.Header().Rrtype
		if byNameType[owner] == nil {
			byNameType[owner] = make(map[uint16][]dns.RR)
		}
		byNameType[owner][rt] = append(byNameType[owner][rt], rr)
		names[owner] = struct{}{}

		// Mark parent labels inside the zone as existing (ENT) for RFC-compliant NODATA.
		cur := owner
		for cur != fqdn && strings.HasSuffix(cur, "."+fqdn) {
			idx := strings.IndexByte(cur, '.')
			if idx < 0 || idx+1 >= len(cur) {
				break
			}
			cur = cur[idx+1:]
			names[cur] = struct{}{}
		}

		if soa, ok := rr.(*dns.SOA); ok && owner == fqdn {
			explicitSOA = soa
		}
	}

	if explicitSOA == nil {
		ns := "ns1.cloudflare.com."
		if len(z.NameServers) > 0 && strings.TrimSpace(z.NameServers[0]) != "" {
			ns = toFQDN(z.NameServers[0])
		}
		explicitSOA = &dns.SOA{
			Hdr: dns.RR_Header{
				Name:   fqdn,
				Rrtype: dns.TypeSOA,
				Class:  dns.ClassINET,
				Ttl:    autoTTLDefaultSeconds,
			},
			Ns:      ns,
			Mbox:    "dns." + fqdn,
			Serial:  uint32(now.Unix()),
			Refresh: 10000,
			Retry:   2400,
			Expire:  604800,
			Minttl:  300,
		}
	}

	return &cachedZone{
		zone:       z,
		fqdn:       fqdn,
		updatedAt:  now,
		records:    copied,
		byNameType: byNameType,
		names:      names,
		soa:        explicitSOA,
	}
}

func isSupportedQType(qtype uint16) bool {
	switch qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeMX, dns.TypeNS, dns.TypeSRV, dns.TypeCAA, dns.TypeSOA:
		return true
	}
	return false
}

func effectiveTTL(ttl uint32) uint32 {
	if ttl == 0 || ttl == 1 {
		return autoTTLDefaultSeconds
	}
	return ttl
}

func recordToRR(rec Record, ownerFQDN string) dns.RR {
	rt := strings.ToUpper(strings.TrimSpace(rec.Type))
	rrType, ok := dns.StringToType[rt]
	if !ok {
		return nil
	}
	hdr := dns.RR_Header{
		Name:   ownerFQDN,
		Rrtype: rrType,
		Class:  dns.ClassINET,
		Ttl:    effectiveTTL(rec.TTL),
	}

	switch rt {
	case "A":
		ip := net.ParseIP(strings.TrimSpace(rec.Content))
		if ip == nil {
			return nil
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return nil
		}
		return &dns.A{Hdr: hdr, A: ip4}

	case "AAAA":
		ip := net.ParseIP(strings.TrimSpace(rec.Content))
		if ip == nil || ip.To4() != nil {
			return nil
		}
		return &dns.AAAA{Hdr: hdr, AAAA: ip.To16()}

	case "CNAME":
		target := strings.TrimSpace(rec.Content)
		if target == "" {
			return nil
		}
		return &dns.CNAME{Hdr: hdr, Target: toFQDN(target)}

	case "TXT":
		return &dns.TXT{Hdr: hdr, Txt: splitTXT(rec.Content)}

	case "MX":
		host := strings.TrimSpace(rec.Content)
		if host == "" {
			return nil
		}
		return &dns.MX{Hdr: hdr, Preference: rec.Priority, Mx: toFQDN(host)}

	case "NS":
		ns := strings.TrimSpace(rec.Content)
		if ns == "" {
			return nil
		}
		return &dns.NS{Hdr: hdr, Ns: toFQDN(ns)}

	case "SRV":
		return buildSRV(hdr, rec)

	case "CAA":
		return buildCAA(hdr, rec)
	}
	return nil
}

func buildSRV(hdr dns.RR_Header, rec Record) dns.RR {
	if len(rec.Data) > 0 {
		prio := uint16FromAny(rec.Data["priority"], rec.Priority)
		weight := uint16FromAny(rec.Data["weight"], 0)
		port := uint16FromAny(rec.Data["port"], 0)
		target, _ := rec.Data["target"].(string)
		if target != "" {
			return &dns.SRV{
				Hdr:      hdr,
				Priority: prio,
				Weight:   weight,
				Port:     port,
				Target:   toFQDN(target),
			}
		}
	}

	fields := strings.Fields(rec.Content)
	switch len(fields) {
	case 3:
		// Cloudflare API content format: "weight port target" (priority in top-level field).
		w, err1 := strconv.ParseUint(fields[0], 10, 16)
		p, err2 := strconv.ParseUint(fields[1], 10, 16)
		if err1 != nil || err2 != nil {
			return nil
		}
		return &dns.SRV{
			Hdr:      hdr,
			Priority: rec.Priority,
			Weight:   uint16(w),
			Port:     uint16(p),
			Target:   toFQDN(fields[2]),
		}
	case 4:
		// Standard zone-file format: "priority weight port target".
		pr, err0 := strconv.ParseUint(fields[0], 10, 16)
		w, err1 := strconv.ParseUint(fields[1], 10, 16)
		p, err2 := strconv.ParseUint(fields[2], 10, 16)
		if err0 != nil || err1 != nil || err2 != nil {
			return nil
		}
		return &dns.SRV{
			Hdr:      hdr,
			Priority: uint16(pr),
			Weight:   uint16(w),
			Port:     uint16(p),
			Target:   toFQDN(fields[3]),
		}
	}
	return nil
}

func buildCAA(hdr dns.RR_Header, rec Record) dns.RR {
	if len(rec.Data) > 0 {
		flag := uint8(uint16FromAny(rec.Data["flags"], 0))
		tag, _ := rec.Data["tag"].(string)
		val, _ := rec.Data["value"].(string)
		if tag != "" {
			return &dns.CAA{Hdr: hdr, Flag: flag, Tag: tag, Value: val}
		}
	}
	parts := strings.SplitN(strings.TrimSpace(rec.Content), " ", 3)
	if len(parts) != 3 {
		return nil
	}
	flag, err := strconv.ParseUint(parts[0], 10, 8)
	if err != nil {
		return nil
	}
	val := strings.Trim(strings.TrimSpace(parts[2]), `"`)
	return &dns.CAA{Hdr: hdr, Flag: uint8(flag), Tag: parts[1], Value: val}
}

func uint16FromAny(v any, fallback uint16) uint16 {
	switch n := v.(type) {
	case float64:
		if n >= 0 && n <= 65535 {
			return uint16(n)
		}
	case int:
		if n >= 0 && n <= 65535 {
			return uint16(n)
		}
	case uint16:
		return n
	}
	return fallback
}

func splitTXT(s string) []string {
	s = strings.TrimPrefix(s, `"`)
	s = strings.TrimSuffix(s, `"`)
	if len(s) <= 255 {
		return []string{s}
	}
	chunks := make([]string, 0, (len(s)+254)/255)
	for len(s) > 255 {
		chunks = append(chunks, s[:255])
		s = s[255:]
	}
	if len(s) > 0 {
		chunks = append(chunks, s)
	}
	return chunks
}

func toFQDN(name string) string {
	return dns.Fqdn(strings.ToLower(strings.TrimSpace(name)))
}

func sortZonesLongestFirst(zones []string) {
	sort.Slice(zones, func(i, j int) bool {
		if len(zones[i]) != len(zones[j]) {
			return len(zones[i]) > len(zones[j])
		}
		return zones[i] < zones[j]
	})
}
