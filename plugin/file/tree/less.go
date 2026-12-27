package tree

import (
	"bytes"
	"strings"

	"github.com/miekg/dns"
)

// less returns <0 when a is less than b, 0 when they are equal and
// >0 when a is larger than b.
// The function orders names in DNSSEC canonical order: RFC 4034 section-6.1.
//
// The values of a and b are *not* lowercased before the comparison!
func less(a, b string) int {
	if strings.IndexByte(a, '\\') < 0 && strings.IndexByte(b, '\\') < 0 {
		return lessFast(a, b)
	}
	return lessEscaped(a, b)
}

func lessFast(a, b string) int {
	aj := len(a)
	bj := len(b)
	for {
		ai, oka := prevLabelFast(a, aj)
		bi, okb := prevLabelFast(b, bj)
		if oka && okb {
			return 0
		}
		if res := compareLabelFold(a[ai:aj], b[bi:bj]); res != 0 {
			return res
		}
		aj, bj = ai, bi
	}
}

func prevLabelFast(s string, end int) (int, bool) {
	if end == 0 {
		return 0, true
	}
	i := end - 1
	if s[i] == '.' {
		i--
	}
	for ; i >= 0; i-- {
		if s[i] == '.' {
			return i + 1, false
		}
	}
	return 0, false
}

func compareLabelFold(a, b string) int {
	n := min(len(a), len(b))
	for i := range n {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			if ca < cb {
				return -1
			}
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

func lessEscaped(a, b string) int {
	aj := len(a)
	bj := len(b)
	var abuf, bbuf [256]byte
	for {
		ai, oka := dns.PrevLabel(a[:aj], 1)
		bi, okb := dns.PrevLabel(b[:bj], 1)
		if oka && okb {
			return 0
		}

		ab := normalizeLabel(a[ai:aj], abuf[:0])
		bb := normalizeLabel(b[bi:bj], bbuf[:0])

		if res := bytes.Compare(ab, bb); res != 0 {
			return res
		}

		aj, bj = ai, bi
	}
}

// normalizeLabel lowercases ASCII bytes and decodes \DDD decimal escapes into dst.
func normalizeLabel(s string, dst []byte) []byte {
	n := len(s)
	for i := 0; i < n; i++ {
		c := s[i]
		if c == '\\' && i+3 < n && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			dst = append(dst, (s[i+1]-'0')*100+(s[i+2]-'0')*10+(s[i+3]-'0'))
			i += 3
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
