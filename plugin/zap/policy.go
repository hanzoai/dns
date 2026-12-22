package zap

import (
	"math/rand/v2"
	"sync/atomic"
)

// Policy defines an upstream selection strategy.
type Policy interface {
	String() string
	List([]*Proxy) []*Proxy
}

type random struct{}

func (r *random) String() string { return "random" }

func (r *random) List(p []*Proxy) []*Proxy {
	switch len(p) {
	case 0, 1:
		return p
	case 2:
		if rand.IntN(2) == 0 {
			return p
		}
		return []*Proxy{p[1], p[0]}
	default:
		out := make([]*Proxy, len(p))
		copy(out, p)
		rand.Shuffle(len(out), func(i, j int) {
			out[i], out[j] = out[j], out[i]
		})
		return out
	}
}

type roundRobin struct {
	robin atomic.Uint32
}

func (r *roundRobin) String() string { return "round_robin" }

func (r *roundRobin) List(p []*Proxy) []*Proxy {
	poolLen := uint32(len(p))
	if poolLen <= 1 {
		return p
	}
	idx := r.robin.Add(1) % poolLen
	out := make([]*Proxy, poolLen)
	for i := uint32(0); i < poolLen; i++ {
		out[i] = p[(idx+i)%poolLen]
	}
	return out
}

type sequential struct{}

func (s *sequential) String() string { return "sequential" }

func (s *sequential) List(p []*Proxy) []*Proxy { return p }
