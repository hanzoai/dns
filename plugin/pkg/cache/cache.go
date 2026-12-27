// Package cache implements a cache. The cache hold 256 shards, each shard
// holds a cache: a map with a mutex. There is no fancy expunge algorithm, it
// just randomly evicts elements when it gets full.
package cache

import (
	"sync"
	"sync/atomic"
)

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

// Hash returns the FNV hash of what.
func Hash(what []byte) uint64 {
	h := uint64(fnvOffset64)
	for _, b := range what {
		h *= fnvPrime64
		h ^= uint64(b)
	}
	return h
}

// Cache is cache.
type Cache[T any] struct {
	count  atomic.Int64
	shards [shardSize]shard[T]
}

// shard is a cache with random eviction.
// Padding isolates each shard onto its own cache line to prevent false sharing
// across concurrent goroutines hitting adjacent shards.
type shard[T any] struct {
	items map[uint64]T
	size  int

	sync.RWMutex
	_ [24]byte
}

// New returns a new cache.
func New[T any](size int) *Cache[T] {
	ssize := max(size/shardSize, 4)

	c := &Cache[T]{}

	// Initialize all the shards
	for i := range shardSize {
		c.shards[i] = shard[T]{items: make(map[uint64]T), size: ssize}
	}
	return c
}

// Add adds a new element to the cache. If the element already exists it is overwritten.
// Returns true if an existing element was evicted to make room for this element.
func (c *Cache[T]) Add(key uint64, el T) bool {
	s := key & (shardSize - 1)
	return c.shards[s].addCounted(key, el, &c.count)
}

// Get looks up element index under key.
func (c *Cache[T]) Get(key uint64) (T, bool) {
	if c.count.Load() == 0 {
		var zero T
		return zero, false
	}
	s := key & (shardSize - 1)
	return c.shards[s].Get(key)
}

// Remove removes the element indexed with key.
func (c *Cache[T]) Remove(key uint64) {
	if c.count.Load() == 0 {
		return
	}
	s := key & (shardSize - 1)
	c.shards[s].removeCounted(key, &c.count)
}

// Len returns the number of elements in the cache.
func (c *Cache[T]) Len() int {
	return int(c.count.Load())
}

// Walk walks each shard in the cache.
func (c *Cache[T]) Walk(f func(map[uint64]T, uint64) bool) {
	for i := range c.shards {
		c.shards[i].walkCounted(f, &c.count)
	}
}

// newShard returns a new shard with size.
func newShard[T any](size int) *shard[T] { return &shard[T]{items: make(map[uint64]T), size: size} }

// Add adds element indexed by key into the cache. Any existing element is overwritten
// Returns true if an existing element was evicted to make room for this element.
func (s *shard[T]) Add(key uint64, el T) bool {
	return s.addCounted(key, el, nil)
}

func (s *shard[T]) addCounted(key uint64, el T, count *atomic.Int64) bool {
	eviction := false
	s.Lock()
	before := len(s.items)
	if before >= s.size {
		if _, ok := s.items[key]; !ok {
			for k := range s.items {
				delete(s.items, k)
				eviction = true
				break
			}
		}
	}
	s.items[key] = el
	if count != nil {
		if delta := len(s.items) - before; delta != 0 {
			count.Add(int64(delta))
		}
	}
	s.Unlock()
	return eviction
}

// Remove removes the element indexed by key from the cache.
func (s *shard[T]) Remove(key uint64) {
	s.removeCounted(key, nil)
}

func (s *shard[T]) removeCounted(key uint64, count *atomic.Int64) {
	s.Lock()
	if count != nil {
		if _, ok := s.items[key]; ok {
			delete(s.items, key)
			count.Add(-1)
		}
	} else {
		delete(s.items, key)
	}
	s.Unlock()
}

// Evict removes a random element from the cache.
func (s *shard[T]) Evict() {
	s.Lock()
	for k := range s.items {
		delete(s.items, k)
		break
	}
	s.Unlock()
}

// Get looks up the element indexed under key.
func (s *shard[T]) Get(key uint64) (T, bool) {
	s.RLock()
	el, found := s.items[key]
	s.RUnlock()
	return el, found
}

// Len returns the current length of the cache.
func (s *shard[T]) Len() int {
	s.RLock()
	l := len(s.items)
	s.RUnlock()
	return l
}

// Walk walks the shard for each element the function f is executed while holding a write lock.
func (s *shard[T]) Walk(f func(map[uint64]T, uint64) bool) {
	s.walkCounted(f, nil)
}

func (s *shard[T]) walkCounted(f func(map[uint64]T, uint64) bool, count *atomic.Int64) {
	s.RLock()
	items := make([]uint64, len(s.items))
	i := 0
	for k := range s.items {
		items[i] = k
		i++
	}
	s.RUnlock()
	for _, k := range items {
		s.Lock()
		before := len(s.items)
		ok := f(s.items, k)
		if count != nil {
			if delta := len(s.items) - before; delta != 0 {
				count.Add(int64(delta))
			}
		}
		s.Unlock()
		if !ok {
			return
		}
	}
}

const shardSize = 256
