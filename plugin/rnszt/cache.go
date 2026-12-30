package rnszt

import (
	"context"
	"sync"
	"time"
)

const (
	defaultTTL        = 15 * time.Second
	defaultStaleTTL   = 5 * time.Minute
	maxCacheEntries   = 16384
	maxStaleReplySecs = 5
)

type cacheState uint8

const (
	cacheMiss cacheState = iota
	cacheFresh
	cacheStale
)

type cacheEntry struct {
	records    []ZtRecord
	found      bool
	freshUntil time.Time
	staleUntil time.Time
}

type inflightCall struct {
	done chan struct{}
	resp RnsResolveResponse
	err  error
}

// recordCache is a bounded thread-safe in-memory cache supporting fresh TTL,
// stale-while-revalidate (stale_ttl), and per-key singleflight deduplication.
type recordCache struct {
	ttl      time.Duration
	staleTTL time.Duration
	now      func() time.Time

	mu         sync.RWMutex
	entries    map[string]cacheEntry
	inflight   map[string]*inflightCall
	refreshing map[string]struct{}
	closed     bool

	baseCtx    context.Context
	cancelBase context.CancelFunc
	wg         sync.WaitGroup
}

func newRecordCache(ttl, staleTTL time.Duration) *recordCache {
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if staleTTL < 0 {
		staleTTL = 0
	}
	baseCtx, cancel := context.WithCancel(context.Background())
	return &recordCache{
		ttl:        ttl,
		staleTTL:   staleTTL,
		now:        time.Now,
		entries:    make(map[string]cacheEntry, 256),
		inflight:   make(map[string]*inflightCall),
		refreshing: make(map[string]struct{}),
		baseCtx:    baseCtx,
		cancelBase: cancel,
	}
}

func (c *recordCache) get(key string) (cacheEntry, cacheState, uint32) {
	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return cacheEntry{}, cacheMiss, 0
	}
	if now.Before(entry.freshUntil) {
		rem := uint32(entry.freshUntil.Sub(now).Seconds())
		if rem == 0 {
			rem = 1
		}
		return entry, cacheFresh, rem
	}
	if entry.found && now.Before(entry.staleUntil) {
		rem := uint32(entry.staleUntil.Sub(now).Seconds())
		if rem == 0 {
			rem = 1
		}
		if rem > maxStaleReplySecs {
			rem = maxStaleReplySecs
		}
		return entry, cacheStale, rem
	}
	return cacheEntry{}, cacheMiss, 0
}

func (c *recordCache) set(key string, records []ZtRecord, found bool) uint32 {
	now := c.now()
	effTTL := c.ttl
	if found {
		for _, rec := range records {
			if rec.TTLSecs > 0 {
				hint := time.Duration(rec.TTLSecs) * time.Second
				if hint < effTTL {
					effTTL = hint
				}
			}
		}
	}
	if effTTL < time.Second {
		effTTL = time.Second
	}

	freshUntil := now.Add(effTTL)
	staleUntil := freshUntil
	if found {
		staleUntil = freshUntil.Add(c.staleTTL)
	}

	copied := make([]ZtRecord, len(records))
	copy(copied, records)

	c.mu.Lock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= maxCacheEntries {
		c.evictLocked(now)
	}
	c.entries[key] = cacheEntry{
		records:    copied,
		found:      found,
		freshUntil: freshUntil,
		staleUntil: staleUntil,
	}
	size := len(c.entries)
	c.mu.Unlock()

	CacheEntries.Set(float64(size))
	return uint32(effTTL.Seconds())
}

func (c *recordCache) evictLocked(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.staleUntil) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < maxCacheEntries {
		return
	}
	// Evict the entry with the oldest freshUntil deadline.
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, e := range c.entries {
		if first || e.freshUntil.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.freshUntil
			first = false
		}
	}
	if !first {
		delete(c.entries, oldestKey)
	}
}

// resolveLive coalesces concurrent live backend queries for the same
// (caller_scope, qname) key.
func (c *recordCache) resolveLive(ctx context.Context, key, name string, scope CallerScope, fetch func(context.Context, string, CallerScope) (RnsResolveResponse, error)) (RnsResolveResponse, error) {
	c.mu.Lock()
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.resp, call.err
		case <-ctx.Done():
			return RnsResolveResponse{}, ctx.Err()
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	resp, err := fetch(ctx, name, scope)

	c.mu.Lock()
	call.resp = resp
	call.err = err
	delete(c.inflight, key)
	close(call.done)
	c.mu.Unlock()

	return resp, err
}

// triggerRefresh kicks off at most one background stale-while-revalidate refresh
// for (caller_scope, qname). If the backend is down, the existing stale cache
// entry is preserved intact until staleUntil expires.
func (c *recordCache) triggerRefresh(key, name string, scope CallerScope, timeout time.Duration, fetch func(context.Context, string, CallerScope) (RnsResolveResponse, error)) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if _, active := c.refreshing[key]; active {
		c.mu.Unlock()
		return
	}
	c.refreshing[key] = struct{}{}
	c.wg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.wg.Done()
		defer func() {
			c.mu.Lock()
			delete(c.refreshing, key)
			c.mu.Unlock()
		}()

		if timeout <= 0 {
			timeout = defaultRPCTimeout
		}
		ctx, cancel := context.WithTimeout(c.baseCtx, timeout)
		defer cancel()

		resp, err := fetch(ctx, name, scope)
		if err != nil {
			// Backend unavailable: preserve stale entry for stale_ttl survival.
			return
		}
		if resp.OK && len(resp.Records) > 0 {
			c.set(key, resp.Records, true)
		} else if resp.OK {
			c.set(key, nil, false)
		}
	}()
}

// close cancels background refreshes and waits for active goroutines to exit.
func (c *recordCache) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()

	c.cancelBase()
	c.wg.Wait()
}
