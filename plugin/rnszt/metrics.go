package rnszt

import (
	"github.com/hanzoai/dns/plugin"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// RequestCount counts rnszt resolutions by backend endpoint and outcome
	// (hit, stale, miss, nxdomain, error).
	RequestCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "rnszt",
		Name:      "requests_total",
		Help:      "Counter of rnszt .zt/.rns.zt resolutions by endpoint and result.",
	}, []string{"endpoint", "result"})

	// CacheEntries tracks the current number of cached ZtRecord entries.
	CacheEntries = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: "rnszt",
		Name:      "cache_entries",
		Help:      "Number of cached RNS-verified ZtRecord entries.",
	})

	// RequestDuration measures Pure-PQ ZAP 0x56 lookup latency per hanzod endpoint.
	RequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace:                   plugin.Namespace,
		Subsystem:                   "rnszt",
		Name:                        "request_duration_seconds",
		Buckets:                     plugin.TimeBuckets,
		NativeHistogramBucketFactor: plugin.NativeHistogramBucketFactor,
		Help:                        "Histogram of Pure-PQ ZAP 0x56 mesh resolve round-trip latency.",
	}, []string{"endpoint"})
)
