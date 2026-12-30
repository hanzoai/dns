package rnszt

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	zaptransport "zap-proto.io/go/transport"
)

const (
	// EnvFederatedCADir overrides the optional directory holding per-org Pure-PQ
	// ML-DSA federated root CAs ({hanzo,lux,zoo}.crt or <org>/ca.crt).
	EnvFederatedCADir = "HANZO_PQ_FEDERATED_CA_DIR"
)

// ErrNameConstraintViolation is returned when a federated CA or leaf
// certificate violates strict per-org Name Constraint scoping
// (*.hanzo.zt -> Hanzo CA, *.lux.zt -> Lux CA, *.zoo.zt -> Zoo CA).
var ErrNameConstraintViolation = errors.New("rnszt: federated org name constraint violation")

// DefaultFederatedZones are the canonical private Zero-Trust zones served
// natively by rnszt when no narrower zone list is configured.
var DefaultFederatedZones = []string{
	"zt.",
	"rns.zt.",
	"hanzo.zt.",
	"lux.zt.",
	"zoo.zt.",
}

// federatedOrgs maps each federated organization identifier to its strictly
// scoped canonical DNS zone suffix (without trailing dot).
var federatedOrgZones = map[string]string{
	"hanzo": "hanzo.zt",
	"lux":   "lux.zt",
	"zoo":   "zoo.zt",
}

// federatedOrgOrder keeps deterministic iteration order across the 3 orgs.
var federatedOrgOrder = []string{"hanzo", "lux", "zoo"}

// FederatedOrgForName returns the federated org ("hanzo", "lux", or "zoo") if
// name lies within <org>.zt (including _zap._tcp.<host>.<org>.zt), or "" for
// non-org-scoped .zt / .rns.zt names.
func FederatedOrgForName(name string) string {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	clean = strings.TrimPrefix(clean, "_zap._tcp.")
	for _, org := range federatedOrgOrder {
		zone := federatedOrgZones[org]
		if clean == zone || strings.HasSuffix(clean, "."+zone) {
			return org
		}
	}
	return ""
}

// domainWithinOrg reports whether candidate (e.g. "hanzo.zt", ".hanzo.zt",
// "dgx.hanzo.zt", "*.hanzo.zt") is strictly scoped within orgZone
// (e.g. "hanzo.zt"). Always rejects .rns.zt so external/permissionless peers
// never receive org CA trust (matches mesh_rns.rs::domain_matches_scope).
func domainWithinOrg(candidate, orgZone string) bool {
	c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
	c = strings.TrimPrefix(c, "*.")
	c = strings.TrimPrefix(c, ".")
	if c == "" || c == "rns.zt" || strings.HasSuffix(c, ".rns.zt") {
		return false
	}
	return c == orgZone || strings.HasSuffix(c, "."+orgZone)
}

// federatedTrustStore holds strictly isolated per-org Pure-PQ ML-DSA CA pools.
type federatedTrustStore struct {
	pools map[string]*x509.CertPool
}

// loadFederatedTrustStore loads optional per-org ML-DSA root CAs from dir and
// validates that every CA certificate is:
//  1. Pure-PQ FIPS 204 ML-DSA (rejects ECDSA P-256, RSA, Ed25519 fail-closed).
//  2. Marked IsCA == true.
//  3. Strictly Name-Constrained to its org zone (<org>.zt / .<org>.zt) if
//     PermittedDNSDomains is set (rejects cross-org or wildcard .zt CAs).
func loadFederatedTrustStore(dir string) (*federatedTrustStore, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("rnszt: stat federated_ca_dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rnszt: federated_ca_dir %q is not a directory", dir)
	}

	store := &federatedTrustStore{
		pools: make(map[string]*x509.CertPool, len(federatedOrgOrder)),
	}

	for _, org := range federatedOrgOrder {
		caPath, found := findOrgCAFile(dir, org)
		if !found {
			continue
		}
		pool, err := loadScopedPQCAPool(caPath, org, federatedOrgZones[org])
		if err != nil {
			return nil, err
		}
		store.pools[org] = pool
	}
	return store, nil
}

func findOrgCAFile(dir, org string) (string, bool) {
	candidates := []string{
		filepath.Join(dir, org+".crt"),
		filepath.Join(dir, org+".pem"),
		filepath.Join(dir, org+"-ca.crt"),
		filepath.Join(dir, org+"-ca.pem"),
		filepath.Join(dir, org+"-root.crt"),
		filepath.Join(dir, org+"-root.pem"),
		filepath.Join(dir, org, "ca.crt"),
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, true
		}
	}
	return "", false
}

func loadScopedPQCAPool(caPath, org, orgZone string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(filepath.Clean(caPath))
	if err != nil {
		return nil, fmt.Errorf("rnszt: read federated CA %s (%s): %w", org, caPath, err)
	}
	certs, err := parsePurePQCACerts(pemBytes, fmt.Sprintf("federated CA %s (%s)", org, caPath))
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	for i, cert := range certs {
		if !cert.IsCA {
			return nil, fmt.Errorf("%w: federated CA %s[%d] (%s) is not a CA certificate",
				ErrNameConstraintViolation, org, i, caPath)
		}
		// Enforce strict per-org Name Constraint scoping on the CA itself.
		if len(cert.PermittedDNSDomains) > 0 {
			for _, permitted := range cert.PermittedDNSDomains {
				if !domainWithinOrg(permitted, orgZone) {
					return nil, fmt.Errorf("%w: federated CA %s[%d] permits DNS domain %q outside %q",
						ErrNameConstraintViolation, org, i, permitted, orgZone)
				}
			}
		}
		pool.AddCert(cert)
	}
	return pool, nil
}

// verifyPeerOrgScope enforces strict per-org leaf SAN scoping on a verified
// Pure-PQ mTLS peer certificate when talking to a federated org endpoint.
// Every DNS SAN on the peer certificate MUST remain strictly inside orgZone
// (*.hanzo.zt -> Hanzo CA, *.lux.zt -> Lux CA, *.zoo.zt -> Zoo CA).
func verifyPeerOrgScope(leaf *x509.Certificate, org string) error {
	orgZone, ok := federatedOrgZones[org]
	if !ok {
		return fmt.Errorf("%w: unknown federated org %q", ErrNameConstraintViolation, org)
	}
	if leaf == nil {
		return fmt.Errorf("%w: missing peer leaf certificate for org %s", ErrNameConstraintViolation, org)
	}
	if len(leaf.DNSNames) == 0 {
		return fmt.Errorf("%w: peer certificate for org %s has no DNS SANs", ErrNameConstraintViolation, org)
	}
	for _, san := range leaf.DNSNames {
		if !domainWithinOrg(san, orgZone) {
			return fmt.Errorf("%w: peer certificate for org %s claims out-of-scope DNS SAN %q (allowed: %s)",
				ErrNameConstraintViolation, org, san, orgZone)
		}
	}
	return nil
}

// parsePurePQCACerts parses all CERTIFICATE PEM blocks and rejects any
// non-ML-DSA (e.g. ECDSA P-256, RSA, Ed25519) certificate fail-closed.
func parsePurePQCACerts(pemBytes []byte, label string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse %s[%d]: %v", zaptransport.ErrPurePQRequired, label, len(certs), err)
		}
		if !zaptransport.IsPQCert(cert) {
			return nil, fmt.Errorf("%w: %s[%d] uses %v/%v, want FIPS 204 ML-DSA",
				zaptransport.ErrPurePQRequired, label, len(certs), cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: %s contains no valid ML-DSA certificates", zaptransport.ErrPurePQRequired, label)
	}
	return certs, nil
}
