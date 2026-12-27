package tree

import (
	"github.com/hanzoai/dns/plugin/file/rrutil"

	"github.com/miekg/dns"
)

// Glue returns any potential glue records for nsrrs.
func (t *Tree) Glue(nsrrs []dns.RR, do bool) []dns.RR {
	glue := []dns.RR{}
	for _, rr := range nsrrs {
		if ns, ok := rr.(*dns.NS); ok && dns.IsSubDomain(ns.Header().Name, ns.Ns) {
			glue = append(glue, t.searchGlue(ns.Ns, do)...)
		}
	}
	return glue
}

// searchGlue looks up A and AAAA for name.
func (t *Tree) searchGlue(name string, do bool) []dns.RR {
	elem, found := t.Search(name)
	if !found {
		return nil
	}

	var glue []dns.RR
	var sigs []dns.RR
	if do {
		sigs = elem.Type(dns.TypeRRSIG)
	}

	if a := elem.Type(dns.TypeA); len(a) > 0 {
		glue = append(glue, a...)
		if len(sigs) > 0 {
			glue = append(glue, rrutil.SubTypeSignature(sigs, dns.TypeA)...)
		}
	}

	if aaaa := elem.Type(dns.TypeAAAA); len(aaaa) > 0 {
		glue = append(glue, aaaa...)
		if len(sigs) > 0 {
			glue = append(glue, rrutil.SubTypeSignature(sigs, dns.TypeAAAA)...)
		}
	}
	return glue
}
