package cache

import "github.com/miekg/dns"

// filterRRSlice filters out OPT RRs, and sets all RR TTLs to ttl.
// If dup is true the RRs in rrs are _copied_ before adjusting their
// TTL and the slice of copied RRs is returned.
func filterRRSlice(rrs []dns.RR, ttl uint32, dup bool) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	n := 0
	for _, r := range rrs {
		if r.Header().Rrtype != dns.TypeOPT {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	rs := make([]dns.RR, n)
	j := 0
	for _, r := range rrs {
		if r.Header().Rrtype == dns.TypeOPT {
			continue
		}
		if dup {
			rs[j] = dns.Copy(r)
		} else {
			rs[j] = r
		}
		rs[j].Header().Ttl = ttl
		j++
	}
	return rs
}

// cloneRRSlice duplicates an already OPT-free cached RR slice and stamps ttl.
func cloneRRSlice(rrs []dns.RR, ttl uint32) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	rs := make([]dns.RR, len(rrs))
	for i, r := range rrs {
		c := dns.Copy(r)
		c.Header().Ttl = ttl
		rs[i] = c
	}
	return rs
}
