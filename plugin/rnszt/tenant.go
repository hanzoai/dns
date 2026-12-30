package rnszt

import (
	"context"
	"strings"

	"github.com/hanzoai/dns/core/dnsserver"
)

const superAdminOrg = "admin"

// CallerScope identifies the authenticated IAM / Pure-PQ mTLS caller for strict
// multi-tenant isolation in ZAP_OP_MESH_RESOLVE (0x56) and DNS cache keying.
type CallerScope struct {
	Org string
	Sub string
}

// Normalized returns a canonical lowercase trimmed copy of s.
func (s CallerScope) Normalized() CallerScope {
	return CallerScope{
		Org: strings.ToLower(strings.TrimSpace(s.Org)),
		Sub: strings.ToLower(strings.TrimSpace(s.Sub)),
	}
}

// IsEmpty reports whether no authenticated caller identity is present.
func (s CallerScope) IsEmpty() bool {
	return s.Org == "" && s.Sub == ""
}

// CacheKey returns the strictly isolated cache/singleflight key for
// (caller_scope, qname), ensuring private entries are never shared across
// different tenants or callers.
func (s CallerScope) CacheKey(qname string) string {
	n := s.Normalized()
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if n.IsEmpty() {
		return "anon\x00" + q
	}
	return "org=" + n.Org + "\x1fsub=" + n.Sub + "\x00" + q
}

type callerScopeKey struct{}

// WithCallerScope attaches an authenticated CallerScope to ctx.
func WithCallerScope(ctx context.Context, scope CallerScope) context.Context {
	return context.WithValue(ctx, callerScopeKey{}, scope.Normalized())
}

// CallerScopeFromContext extracts the authenticated CallerScope from ctx,
// checking explicit rnszt context scope first and then falling back to the
// Pure-PQ mTLS CallerIdentity propagated by ServerZAP.
func CallerScopeFromContext(ctx context.Context) CallerScope {
	if ctx == nil {
		return CallerScope{}
	}
	if scope, ok := ctx.Value(callerScopeKey{}).(CallerScope); ok {
		return scope.Normalized()
	}
	id := dnsserver.CallerIdentityFromContext(ctx)
	return CallerScope{Org: id.Org, Sub: id.Sub}.Normalized()
}

// privateTenantForName detects private tenant-scoped DNS names of the form
// <svc>.<tenant>.<brand>.zt (4+ labels under hanzo.zt, lux.zt, or zoo.zt, e.g.
// app.acme.hanzo.zt -> tenant "acme"). Brand infrastructure 3-label names
// (dgx.hanzo.zt, validator-0.lux.zt, node-0.zoo.zt), 2-label cluster names
// (git.zt), and <dest_hash>.rns.zt return ("", false).
func privateTenantForName(lookupName string) (tenant string, isPrivate bool) {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(lookupName)), ".")
	clean = strings.TrimPrefix(clean, srvPrefix)
	org := FederatedOrgForName(clean)
	if org == "" {
		return "", false
	}
	labels := strings.Split(clean, ".")
	// <svc>.<tenant>.<brand>.zt has at least 4 labels; tenant is labels[len-3].
	if len(labels) < 4 {
		return "", false
	}
	t := labels[len(labels)-3]
	if t == "" {
		return "", false
	}
	return t, true
}

// callerAuthorizedForTenant checks whether scope is authorized to resolve
// private records belonging to tenant. SuperAdmin (org == "admin") or exact
// org match (scope.Org == tenant) is required; all other callers fail closed.
func callerAuthorizedForTenant(scope CallerScope, tenant string) bool {
	s := scope.Normalized()
	t := strings.ToLower(strings.TrimSpace(tenant))
	if s.Org == "" || t == "" {
		return false
	}
	return s.Org == t || s.Org == superAdminOrg
}
