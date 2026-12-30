package dnsserver

import (
	"context"
	"crypto/x509"
	"strings"
)

// CallerIdentity carries the authenticated Pure-PQ mTLS / IAM caller identity
// attached to a DNS request context (for multi-tenant privacy isolation in
// plugins such as rnszt).
type CallerIdentity struct {
	Org string
	Sub string
}

type callerIdentityKey struct{}

// WithCallerIdentity attaches an authenticated CallerIdentity to ctx.
func WithCallerIdentity(ctx context.Context, id CallerIdentity) context.Context {
	return context.WithValue(ctx, callerIdentityKey{}, CallerIdentity{
		Org: strings.ToLower(strings.TrimSpace(id.Org)),
		Sub: strings.ToLower(strings.TrimSpace(id.Sub)),
	})
}

// CallerIdentityFromContext returns the authenticated CallerIdentity attached
// to ctx, or the zero value if the request is unauthenticated.
func CallerIdentityFromContext(ctx context.Context) CallerIdentity {
	if ctx == nil {
		return CallerIdentity{}
	}
	if id, ok := ctx.Value(callerIdentityKey{}).(CallerIdentity); ok {
		return id
	}
	return CallerIdentity{}
}

// extractCallerIdentity extracts (org, sub) from a verified Pure-PQ mTLS peer
// certificate. SPIFFE/Hanzo URI SANs (`.../org/<org>/sub/<sub>`) take
// precedence, falling back to Subject.Organization[0] and Subject.CommonName.
func extractCallerIdentity(cert *x509.Certificate) CallerIdentity {
	if cert == nil {
		return CallerIdentity{}
	}
	var id CallerIdentity
	for _, u := range cert.URIs {
		if u == nil {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i := 0; i+1 < len(segs); i++ {
			switch strings.ToLower(segs[i]) {
			case "org":
				if id.Org == "" {
					id.Org = strings.ToLower(strings.TrimSpace(segs[i+1]))
				}
			case "sub":
				if id.Sub == "" {
					id.Sub = strings.ToLower(strings.TrimSpace(segs[i+1]))
				}
			}
		}
	}
	if id.Org == "" && len(cert.Subject.Organization) > 0 {
		id.Org = strings.ToLower(strings.TrimSpace(cert.Subject.Organization[0]))
	}
	if id.Sub == "" {
		id.Sub = strings.ToLower(strings.TrimSpace(cert.Subject.CommonName))
	}
	return id
}
