package zap

import (
	"github.com/hanzoai/dns/plugin"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// RequestCount counts the number of DNS queries forwarded over ZAP per upstream.
	RequestCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "zap",
		Name:      "requests_total",
		Help:      "Counter of requests made per ZAP upstream.",
	}, []string{"to"})

	// RcodeCount counts DNS rcodes returned by ZAP upstreams.
	RcodeCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "zap",
		Name:      "responses_total",
		Help:      "Counter of responses per rcode and ZAP upstream.",
	}, []string{"rcode", "to"})

	// RequestDuration measures round-trip latency of ZAP DNS queries.
	RequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace:                   plugin.Namespace,
		Subsystem:                   "zap",
		Name:                        "request_duration_seconds",
		Buckets:                     plugin.TimeBuckets,
		NativeHistogramBucketFactor: plugin.NativeHistogramBucketFactor,
		Help:                        "Histogram of the time each ZAP upstream request took.",
	}, []string{"to"})
)
