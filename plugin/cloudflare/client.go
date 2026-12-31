// Package cloudflare implements a native CoreDNS plugin backed by Cloudflare
// API v4 with authoritative DNS serving, KMS-backed credential resolution,
// idempotent record syncing, and Pure-PQ ZAP (default :9999) control-plane integration.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// DefaultAPIBase is the default Cloudflare API v4 origin.
	DefaultAPIBase = "https://api.cloudflare.com/client/v4"
	// DefaultKMSBase is the default Hanzo KMS REST API origin.
	DefaultKMSBase = "https://api.hanzo.ai"
	// DefaultTokenEnv is the default environment variable holding a scoped Cloudflare API token.
	DefaultTokenEnv = "CF_API_TOKEN"

	defaultHTTPTimeout = 20 * time.Second
	maxResponseBytes   = 4 << 20
	maxKMSBytes        = 1 << 20
	defaultPerPage     = 100
)

var (
	// ErrMissingToken indicates no Cloudflare API token could be resolved (fail-closed).
	ErrMissingToken = errors.New("cloudflare: API token is not configured")
	// ErrKMSAuthMissing indicates KMS was requested without a valid caller or machine bearer token.
	ErrKMSAuthMissing = errors.New("cloudflare: KMS authentication token is not configured")
	// ErrInvalidID indicates an invalid Cloudflare zone or record identifier.
	ErrInvalidID = errors.New("cloudflare: invalid identifier")
	// ErrInvalidZone indicates an invalid DNS zone name.
	ErrInvalidZone = errors.New("cloudflare: invalid zone name")
	// ErrZoneNotFound indicates the requested zone was not found.
	ErrZoneNotFound = errors.New("cloudflare: zone not found")
	// ErrNotFound indicates the requested resource was not found.
	ErrNotFound = errors.New("cloudflare: resource not found")
)

type kmsBearerCtxKey struct{}

// WithKMSBearer attaches a validated bearer token to ctx for KMS secret reads.
func WithKMSBearer(ctx context.Context, bearer string) context.Context {
	return context.WithValue(ctx, kmsBearerCtxKey{}, strings.TrimSpace(bearer))
}

// KMSBearerFromContext retrieves a KMS bearer token from ctx, if present.
func KMSBearerFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(kmsBearerCtxKey{}).(string)
	return strings.TrimSpace(v)
}

// TokenProvider resolves a scoped Cloudflare API Bearer token.
// Implementations must fail closed when credentials are unavailable and must
// never log or include the token value in returned errors.
type TokenProvider interface {
	Token(ctx context.Context) (string, error)
}

// StaticTokenProvider returns a fixed token (primarily for tests or direct wiring).
type StaticTokenProvider struct {
	Value string
}

// Token implements TokenProvider.
func (s StaticTokenProvider) Token(_ context.Context) (string, error) {
	v := strings.TrimSpace(s.Value)
	if v == "" {
		return "", ErrMissingToken
	}
	return v, nil
}

// EnvTokenProvider reads a Cloudflare API token from an environment variable.
type EnvTokenProvider struct {
	EnvVar string
}

// Token implements TokenProvider, failing closed when the variable is unset or blank.
func (e EnvTokenProvider) Token(_ context.Context) (string, error) {
	name := strings.TrimSpace(e.EnvVar)
	if name == "" {
		name = DefaultTokenEnv
	}
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return "", ErrMissingToken
	}
	return v, nil
}

// KMSTokenProvider resolves a Cloudflare API token from a Hanzo KMS secret
// endpoint using bearer/machine authentication. It never logs or returns the
// credential in error messages.
type KMSTokenProvider struct {
	// BaseURL overrides HANZO_KMS_URL / HANZO_DNS_KMS_URL / DefaultKMSBase.
	BaseURL string
	// SecretPath is the KMS secret coordinate, e.g. "integrations/cloudflare/api_token"
	// or "/v1/kms/orgs/{org}/secrets/integrations/cloudflare/api_token".
	SecretPath string
	// Org is an optional org slug used when SecretPath is a relative coordinate.
	Org string
	// AuthToken is an optional static machine/bearer token for authenticating to KMS.
	// When empty, Token falls back to KMSBearerFromContext(ctx), HANZO_KMS_TOKEN,
	// or HANZO_KMS_MACHINE_TOKEN.
	AuthToken string
	// HTTPClient is an optional HTTP client for KMS requests.
	HTTPClient *http.Client
}

// Token implements TokenProvider by fetching the secret from KMS.
func (k *KMSTokenProvider) Token(ctx context.Context) (string, error) {
	secretPath := strings.TrimSpace(k.SecretPath)
	if err := ValidateKMSPath(secretPath); err != nil {
		return "", err
	}

	bearer := strings.TrimSpace(k.AuthToken)
	if bearer == "" {
		bearer = KMSBearerFromContext(ctx)
	}
	if bearer == "" {
		bearer = strings.TrimSpace(os.Getenv("HANZO_KMS_TOKEN"))
	}
	if bearer == "" {
		bearer = strings.TrimSpace(os.Getenv("HANZO_KMS_MACHINE_TOKEN"))
	}
	if bearer == "" {
		return "", ErrKMSAuthMissing
	}

	base := k.resolveBaseURL()
	if _, err := ValidateAPIBase(base); err != nil {
		return "", fmt.Errorf("cloudflare: invalid KMS base URL")
	}

	endpoint, err := k.buildEndpoint(base, secretPath)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("cloudflare: failed to build KMS request")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")

	hc := k.HTTPClient
	if hc == nil {
		hc = defaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		// Never wrap err directly to avoid leaking headers or internal URLs.
		return "", fmt.Errorf("cloudflare: KMS request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", ErrMissingToken
	case http.StatusUnauthorized, http.StatusForbidden:
		return "", fmt.Errorf("cloudflare: KMS authorization denied (status %d)", resp.StatusCode)
	default:
		return "", fmt.Errorf("cloudflare: KMS returned status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxKMSBytes))
	if err != nil {
		return "", fmt.Errorf("cloudflare: failed reading KMS response")
	}
	var payload struct {
		Value       string `json:"value"`
		SecretValue string `json:"secretValue"`
		Secret      *struct {
			Value       string `json:"value"`
			SecretValue string `json:"secretValue"`
		} `json:"secret,omitempty"`
		Data *struct {
			Value string `json:"value"`
		} `json:"data,omitempty"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", fmt.Errorf("cloudflare: malformed KMS response")
	}

	token := strings.TrimSpace(payload.Value)
	if token == "" {
		token = strings.TrimSpace(payload.SecretValue)
	}
	if token == "" && payload.Secret != nil {
		token = strings.TrimSpace(payload.Secret.Value)
		if token == "" {
			token = strings.TrimSpace(payload.Secret.SecretValue)
		}
	}
	if token == "" && payload.Data != nil {
		token = strings.TrimSpace(payload.Data.Value)
	}
	if token == "" {
		return "", ErrMissingToken
	}
	return token, nil
}

func (k *KMSTokenProvider) resolveBaseURL() string {
	if v := strings.TrimSpace(k.BaseURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("HANZO_KMS_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("HANZO_DNS_KMS_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultKMSBase
}

func (k *KMSTokenProvider) buildEndpoint(base, secretPath string) (string, error) {
	if strings.HasPrefix(secretPath, "/v1/") {
		return base + secretPath, nil
	}
	if strings.HasPrefix(secretPath, "v1/") {
		return base + "/" + secretPath, nil
	}
	trimmed := strings.TrimLeft(secretPath, "/")
	if strings.HasPrefix(trimmed, "orgs/") {
		return base + "/v1/kms/" + trimmed, nil
	}
	org := strings.TrimSpace(k.Org)
	if org == "" {
		org = strings.TrimSpace(os.Getenv("HANZO_KMS_ORG"))
	}
	if org != "" {
		if err := ValidateID(org); err != nil {
			return "", fmt.Errorf("cloudflare: invalid KMS org")
		}
		return base + "/v1/kms/orgs/" + url.PathEscape(org) + "/secrets/" + trimmed + "?env=default", nil
	}
	return base + "/v1/kms/secrets/" + trimmed, nil
}

// ResolverTokenProvider selects KMS when configured and falls back to an
// environment variable when KMS is not configured. It fails closed whenever
// KMS is explicitly configured and fails, or when no token is present anywhere.
type ResolverTokenProvider struct {
	KMS      *KMSTokenProvider
	EnvVar   string
	RequireK bool
}

// Token implements TokenProvider.
func (r *ResolverTokenProvider) Token(ctx context.Context) (string, error) {
	if r.KMS != nil && strings.TrimSpace(r.KMS.SecretPath) != "" {
		kmsConfigured := strings.TrimSpace(r.KMS.BaseURL) != "" ||
			strings.TrimSpace(os.Getenv("HANZO_KMS_URL")) != "" ||
			strings.TrimSpace(os.Getenv("HANZO_DNS_KMS_URL")) != "" ||
			strings.TrimSpace(r.KMS.AuthToken) != "" ||
			KMSBearerFromContext(ctx) != "" ||
			strings.TrimSpace(os.Getenv("HANZO_KMS_TOKEN")) != "" ||
			strings.TrimSpace(os.Getenv("HANZO_KMS_MACHINE_TOKEN")) != ""

		if kmsConfigured || r.RequireK {
			return r.KMS.Token(ctx)
		}
	}
	return (EnvTokenProvider{EnvVar: r.EnvVar}).Token(ctx)
}

var defaultClient = &http.Client{Timeout: defaultHTTPTimeout}

// CFError represents one error item in a Cloudflare API v4 envelope.
type CFError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// APIError is returned when Cloudflare API v4 responds with an error status or
// success=false envelope. It never contains authentication credentials.
type APIError struct {
	StatusCode int
	Errors     []CFError
}

func (e *APIError) Error() string {
	if len(e.Errors) > 0 {
		return fmt.Sprintf("cloudflare API error (%d): [%d] %s", e.StatusCode, e.Errors[0].Code, e.Errors[0].Message)
	}
	return fmt.Sprintf("cloudflare API error (status %d)", e.StatusCode)
}

// Zone represents a Cloudflare DNS zone.
type Zone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	NameServers []string `json:"name_servers,omitempty"`
	Paused      bool     `json:"paused,omitempty"`
}

// Record represents a Cloudflare API v4 DNS record.
type Record struct {
	ID       string         `json:"id,omitempty"`
	ZoneID   string         `json:"zone_id,omitempty"`
	ZoneName string         `json:"zone_name,omitempty"`
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	Content  string         `json:"content"`
	TTL      uint32         `json:"ttl"`
	Proxied  bool           `json:"proxied"`
	Priority uint16         `json:"priority,omitempty"`
	Comment  string         `json:"comment,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

// RecordPatch represents a partial update payload for PATCH /zones/{id}/dns_records/{recID}.
type RecordPatch struct {
	Name     *string        `json:"name,omitempty"`
	Type     *string        `json:"type,omitempty"`
	Content  *string        `json:"content,omitempty"`
	TTL      *uint32        `json:"ttl,omitempty"`
	Proxied  *bool          `json:"proxied,omitempty"`
	Priority *uint16        `json:"priority,omitempty"`
	Comment  *string        `json:"comment,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

// SyncOptions configures SyncRecords behavior.
type SyncOptions struct {
	// DryRun computes the diff without issuing any mutating API requests.
	DryRun bool `json:"dry_run"`
	// Prune deletes existing zone records that are absent from the desired set.
	Prune bool `json:"prune"`
	// ManagedTypes restricts pruning (and optional filtering) to the given RR types.
	// When empty, all non-SOA/non-apex-NS records are eligible when Prune is true.
	ManagedTypes []string `json:"managed_types,omitempty"`
}

// SyncAction describes one planned or applied mutation in SyncRecords.
type SyncAction struct {
	Action     string `json:"action"` // "create", "update", "delete", "unchanged"
	ExistingID string `json:"existing_id,omitempty"`
	Record     Record `json:"record"`
}

// SyncResult summarizes an idempotent SyncRecords run.
type SyncResult struct {
	ZoneID    string       `json:"zone_id"`
	Zone      string       `json:"zone,omitempty"`
	DryRun    bool         `json:"dry_run"`
	Created   int          `json:"created"`
	Updated   int          `json:"updated"`
	Deleted   int          `json:"deleted"`
	Unchanged int          `json:"unchanged"`
	Actions   []SyncAction `json:"actions,omitempty"`
}

type cfEnvelope struct {
	Success    bool            `json:"success"`
	Errors     []CFError       `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *cfResultInfo   `json:"result_info,omitempty"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

// Client is a typed Cloudflare API v4 client supporting scoped Bearer tokens,
// configurable apiBase, strict input validation, and pagination.
type Client struct {
	apiBase    string
	tokens     TokenProvider
	httpClient *http.Client
}

// NewClient constructs a Cloudflare API v4 Client.
// If apiBase is empty, DefaultAPIBase is used. tokens must be non-nil.
func NewClient(apiBase string, tokens TokenProvider, httpClient *http.Client) (*Client, error) {
	if tokens == nil {
		return nil, ErrMissingToken
	}
	base := strings.TrimSpace(apiBase)
	if base == "" {
		base = DefaultAPIBase
	}
	validated, err := ValidateAPIBase(base)
	if err != nil {
		return nil, err
	}
	hc := httpClient
	if hc == nil {
		hc = defaultClient
	}
	return &Client{
		apiBase:    validated,
		tokens:     tokens,
		httpClient: hc,
	}, nil
}

// APIBase returns the normalized Cloudflare API base URL.
func (c *Client) APIBase() string { return c.apiBase }

// ValidateAPIBase validates an HTTP(S) API base URL and returns it without a trailing slash.
func ValidateAPIBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("cloudflare: invalid api_base URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("cloudflare: api_base must use http or https scheme")
	}
	if u.Host == "" {
		return "", fmt.Errorf("cloudflare: api_base host is required")
	}
	if u.User != nil {
		return "", fmt.Errorf("cloudflare: api_base must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("cloudflare: api_base must not contain query or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// ValidateID enforces a strict Cloudflare identifier character set, rejecting
// path traversal, percent-encoding, slashes, whitespace, and control chars.
func ValidateID(id string) error {
	if id == "" || len(id) > 128 {
		return ErrInvalidID
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		ok := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_'
		if !ok {
			return ErrInvalidID
		}
	}
	return nil
}

// ValidateZoneName checks that name is a syntactically valid DNS zone name with
// no path traversal or URL metacharacters.
func ValidateZoneName(name string) error {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if n == "" || len(n) > 253 {
		return ErrInvalidZone
	}
	if strings.Contains(n, "..") || strings.ContainsAny(n, "/\\%?# \t\r\n") {
		return ErrInvalidZone
	}
	labels := strings.Split(n, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return ErrInvalidZone
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return ErrInvalidZone
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			ok := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
			if !ok {
				return ErrInvalidZone
			}
		}
	}
	return nil
}

// ValidateKMSPath rejects empty paths, URL schemes, traversal segments, and
// control or query characters.
func ValidateKMSPath(p string) error {
	if p == "" || len(p) > 512 {
		return fmt.Errorf("cloudflare: invalid KMS path")
	}
	if strings.Contains(p, "://") || strings.Contains(p, "..") || strings.ContainsAny(p, "\\?%# \t\r\n") {
		return fmt.Errorf("cloudflare: invalid KMS path")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return fmt.Errorf("cloudflare: invalid KMS path")
		}
	}
	return nil
}

// ValidateRecord checks that a DNS record payload is well-formed before sending
// it to Cloudflare API v4.
func ValidateRecord(rec Record) error {
	if strings.TrimSpace(rec.Name) == "" {
		return fmt.Errorf("cloudflare: record name is required")
	}
	if strings.ContainsAny(rec.Name, " \t\r\n/?#\\") {
		return fmt.Errorf("cloudflare: invalid record name")
	}
	rt := strings.ToUpper(strings.TrimSpace(rec.Type))
	if !isAllowedRecordType(rt) {
		return fmt.Errorf("cloudflare: unsupported record type %q", rec.Type)
	}
	if strings.TrimSpace(rec.Content) == "" && len(rec.Data) == 0 {
		return fmt.Errorf("cloudflare: record content is required")
	}
	switch rt {
	case "A":
		ip := net.ParseIP(strings.TrimSpace(rec.Content))
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("cloudflare: invalid IPv4 address for A record")
		}
	case "AAAA":
		ip := net.ParseIP(strings.TrimSpace(rec.Content))
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("cloudflare: invalid IPv6 address for AAAA record")
		}
	}
	return nil
}

func isAllowedRecordType(rt string) bool {
	switch rt {
	case "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "SOA", "PTR":
		return true
	}
	return false
}

// do executes one authenticated Cloudflare API v4 request and unwraps the JSON
// envelope into out. Tokens are strictly sent via the Authorization header and
// never included in errors or logs.
func (c *Client) do(ctx context.Context, method, path string, body any, out any) (*cfResultInfo, error) {
	token, err := c.tokens.Token(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, ErrMissingToken
	}

	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("cloudflare: marshal request body: %w", err)
		}
		reader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.apiBase+path, reader)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: build request failed")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("cloudflare: failed reading response")
	}

	var env cfEnvelope
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &env); err != nil {
			if resp.StatusCode >= 400 {
				return nil, &APIError{StatusCode: resp.StatusCode}
			}
			return nil, fmt.Errorf("cloudflare: malformed JSON response")
		}
	}

	if !env.Success || resp.StatusCode >= 400 {
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%w: %v", ErrNotFound, &APIError{StatusCode: resp.StatusCode, Errors: env.Errors})
		}
		return nil, &APIError{StatusCode: resp.StatusCode, Errors: env.Errors}
	}

	if out != nil && len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return nil, fmt.Errorf("cloudflare: malformed result payload")
		}
	}
	return env.ResultInfo, nil
}

// ListZones lists Cloudflare zones accessible to the scoped token.
// An optional domain name filter may be passed to look up a specific zone.
func (c *Client) ListZones(ctx context.Context, nameFilter ...string) ([]Zone, error) {
	var filter string
	if len(nameFilter) > 0 && strings.TrimSpace(nameFilter[0]) != "" {
		filter = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(nameFilter[0])), ".")
		if err := ValidateZoneName(filter); err != nil {
			return nil, err
		}
	}

	var all []Zone
	for page := 1; ; page++ {
		path := fmt.Sprintf("/zones?per_page=50&page=%d", page)
		if filter != "" {
			path += "&name=" + url.QueryEscape(filter)
		}
		var batch []Zone
		info, err := c.do(ctx, http.MethodGet, path, nil, &batch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if info == nil || info.TotalPages <= page || len(batch) == 0 {
			break
		}
	}
	return all, nil
}

// GetZone fetches a single zone by its validated Cloudflare zone ID.
func (c *Client) GetZone(ctx context.Context, zoneID string) (*Zone, error) {
	if err := ValidateID(zoneID); err != nil {
		return nil, err
	}
	var z Zone
	if _, err := c.do(ctx, http.MethodGet, "/zones/"+zoneID, nil, &z); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrZoneNotFound
		}
		return nil, err
	}
	return &z, nil
}

// ResolveZone resolves either a Cloudflare zone ID or a DNS zone name (containing '.').
func (c *Client) ResolveZone(ctx context.Context, zoneIDOrName string) (*Zone, error) {
	raw := strings.TrimSpace(zoneIDOrName)
	if raw == "" {
		return nil, ErrInvalidID
	}
	if strings.Contains(raw, ".") {
		if err := ValidateZoneName(raw); err != nil {
			return nil, err
		}
		zones, err := c.ListZones(ctx, raw)
		if err != nil {
			return nil, err
		}
		want := strings.TrimSuffix(strings.ToLower(raw), ".")
		for i := range zones {
			if strings.EqualFold(strings.TrimSuffix(zones[i].Name, "."), want) {
				z := zones[i]
				return &z, nil
			}
		}
		return nil, ErrZoneNotFound
	}
	return c.GetZone(ctx, raw)
}

// ListRecords returns all DNS records for zoneID across all result pages.
func (c *Client) ListRecords(ctx context.Context, zoneID string) ([]Record, error) {
	if err := ValidateID(zoneID); err != nil {
		return nil, err
	}
	var all []Record
	for page := 1; ; page++ {
		path := fmt.Sprintf("/zones/%s/dns_records?per_page=%d&page=%d", zoneID, defaultPerPage, page)
		var batch []Record
		info, err := c.do(ctx, http.MethodGet, path, nil, &batch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if info == nil || info.TotalPages <= page || len(batch) == 0 {
			break
		}
	}
	return all, nil
}

// CreateRecord creates a DNS record in zoneID.
func (c *Client) CreateRecord(ctx context.Context, zoneID string, rec Record) (*Record, error) {
	if err := ValidateID(zoneID); err != nil {
		return nil, err
	}
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if err := ValidateRecord(rec); err != nil {
		return nil, err
	}
	payload := recordCreatePayload(rec)
	var created Record
	if _, err := c.do(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", payload, &created); err != nil {
		return nil, err
	}
	return &created, nil
}

// UpdateRecord applies a partial PATCH update to recordID in zoneID.
func (c *Client) UpdateRecord(ctx context.Context, zoneID, recordID string, patch RecordPatch) (*Record, error) {
	if err := ValidateID(zoneID); err != nil {
		return nil, err
	}
	if err := ValidateID(recordID); err != nil {
		return nil, err
	}
	body := recordPatchPayload(patch)
	if len(body) == 0 {
		return nil, fmt.Errorf("cloudflare: empty record patch")
	}
	var updated Record
	if _, err := c.do(ctx, http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+recordID, body, &updated); err != nil {
		return nil, err
	}
	return &updated, nil
}

// DeleteRecord removes recordID from zoneID.
func (c *Client) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	if err := ValidateID(zoneID); err != nil {
		return err
	}
	if err := ValidateID(recordID); err != nil {
		return err
	}
	_, err := c.do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recordID, nil, nil)
	return err
}

// SyncRecords performs an idempotent diff/apply of desired records against
// Cloudflare's current state for zoneID. When opts.DryRun is true, no write
// API calls are executed. Running SyncRecords twice with identical inputs
// yields zero mutations on the second run.
func (c *Client) SyncRecords(ctx context.Context, zoneID string, desired []Record, opts SyncOptions) (*SyncResult, error) {
	if err := ValidateID(zoneID); err != nil {
		return nil, err
	}

	normDesired := make([]Record, len(desired))
	for i, d := range desired {
		d.Type = strings.ToUpper(strings.TrimSpace(d.Type))
		if err := ValidateRecord(d); err != nil {
			return nil, fmt.Errorf("desired record[%d]: %w", i, err)
		}
		if d.TTL == 0 {
			d.TTL = 1 // Cloudflare automatic TTL
		}
		normDesired[i] = d
	}

	existing, err := c.ListRecords(ctx, zoneID)
	if err != nil {
		return nil, err
	}

	zoneName := ""
	for _, r := range existing {
		if r.ZoneName != "" {
			zoneName = strings.TrimSuffix(strings.ToLower(r.ZoneName), ".")
			break
		}
	}
	if zoneName == "" {
		if z, zerr := c.GetZone(ctx, zoneID); zerr == nil && z != nil {
			zoneName = strings.TrimSuffix(strings.ToLower(z.Name), ".")
		}
	}

	managedSet := make(map[string]bool, len(opts.ManagedTypes))
	for _, mt := range opts.ManagedTypes {
		managedSet[strings.ToUpper(strings.TrimSpace(mt))] = true
	}

	// Track which existing records have been matched.
	matchedExisting := make([]bool, len(existing))
	matchedDesired := make([]bool, len(normDesired))

	res := &SyncResult{
		ZoneID: zoneID,
		Zone:   zoneName,
		DryRun: opts.DryRun,
	}

	// Pass 1: exact matches (unchanged).
	for di, d := range normDesired {
		dName := canonicalRecordName(d.Name, zoneName)
		for ei, e := range existing {
			if matchedExisting[ei] {
				continue
			}
			if recordEquivalent(d, dName, e, zoneName) {
				matchedExisting[ei] = true
				matchedDesired[di] = true
				res.Unchanged++
				res.Actions = append(res.Actions, SyncAction{
					Action:     "unchanged",
					ExistingID: e.ID,
					Record:     e,
				})
				break
			}
		}
	}

	// Pass 2: match remaining desired to remaining existing by explicit ID or (name, type) -> update.
	for di, d := range normDesired {
		if matchedDesired[di] {
			continue
		}
		dName := canonicalRecordName(d.Name, zoneName)
		matchIdx := -1
		if d.ID != "" {
			for ei, e := range existing {
				if !matchedExisting[ei] && e.ID == d.ID {
					matchIdx = ei
					break
				}
			}
		}
		if matchIdx == -1 {
			for ei, e := range existing {
				if matchedExisting[ei] {
					continue
				}
				if canonicalRecordName(e.Name, zoneName) == dName && strings.EqualFold(e.Type, d.Type) {
					matchIdx = ei
					break
				}
			}
		}
		if matchIdx >= 0 {
			e := existing[matchIdx]
			matchedExisting[matchIdx] = true
			matchedDesired[di] = true

			target := d
			target.ID = e.ID
			target.Name = dName
			if !opts.DryRun {
				patch := recordDiffPatch(target)
				updated, err := c.UpdateRecord(ctx, zoneID, e.ID, patch)
				if err != nil {
					return nil, err
				}
				target = *updated
			}
			res.Updated++
			res.Actions = append(res.Actions, SyncAction{
				Action:     "update",
				ExistingID: e.ID,
				Record:     target,
			})
		}
	}

	// Pass 3: remaining desired -> create.
	for di, d := range normDesired {
		if matchedDesired[di] {
			continue
		}
		target := d
		target.Name = canonicalRecordName(d.Name, zoneName)
		if !opts.DryRun {
			created, err := c.CreateRecord(ctx, zoneID, target)
			if err != nil {
				return nil, err
			}
			target = *created
		}
		res.Created++
		res.Actions = append(res.Actions, SyncAction{
			Action: "create",
			Record: target,
		})
	}

	// Pass 4: optional prune of unmatched existing records.
	if opts.Prune {
		for ei, e := range existing {
			if matchedExisting[ei] {
				continue
			}
			et := strings.ToUpper(strings.TrimSpace(e.Type))
			if len(managedSet) > 0 && !managedSet[et] {
				continue
			}
			// Never prune SOA or apex NS implicitly unless ManagedTypes explicitly includes them.
			if len(managedSet) == 0 {
				if et == "SOA" {
					continue
				}
				if et == "NS" && zoneName != "" && canonicalRecordName(e.Name, zoneName) == zoneName {
					continue
				}
			}
			if !opts.DryRun {
				if err := c.DeleteRecord(ctx, zoneID, e.ID); err != nil {
					return nil, err
				}
			}
			res.Deleted++
			res.Actions = append(res.Actions, SyncAction{
				Action:     "delete",
				ExistingID: e.ID,
				Record:     e,
			})
		}
	}

	return res, nil
}

func recordCreatePayload(rec Record) map[string]any {
	m := map[string]any{
		"type":    strings.ToUpper(strings.TrimSpace(rec.Type)),
		"name":    strings.TrimSuffix(strings.TrimSpace(rec.Name), "."),
		"content": rec.Content,
		"proxied": rec.Proxied,
	}
	if rec.TTL > 0 {
		m["ttl"] = rec.TTL
	}
	if rec.Priority > 0 || strings.EqualFold(rec.Type, "MX") || strings.EqualFold(rec.Type, "SRV") {
		if rec.Priority > 0 {
			m["priority"] = rec.Priority
		}
	}
	if rec.Comment != "" {
		m["comment"] = rec.Comment
	}
	if len(rec.Data) > 0 {
		m["data"] = rec.Data
	}
	return m
}

func recordPatchPayload(patch RecordPatch) map[string]any {
	m := map[string]any{}
	if patch.Type != nil {
		m["type"] = strings.ToUpper(strings.TrimSpace(*patch.Type))
	}
	if patch.Name != nil {
		m["name"] = strings.TrimSuffix(strings.TrimSpace(*patch.Name), ".")
	}
	if patch.Content != nil {
		m["content"] = *patch.Content
	}
	if patch.TTL != nil {
		m["ttl"] = *patch.TTL
	}
	if patch.Proxied != nil {
		m["proxied"] = *patch.Proxied
	}
	if patch.Priority != nil {
		m["priority"] = *patch.Priority
	}
	if patch.Comment != nil {
		m["comment"] = *patch.Comment
	}
	if len(patch.Data) > 0 {
		m["data"] = patch.Data
	}
	return m
}

func recordDiffPatch(rec Record) RecordPatch {
	t := strings.ToUpper(strings.TrimSpace(rec.Type))
	n := strings.TrimSuffix(strings.TrimSpace(rec.Name), ".")
	c := rec.Content
	ttl := rec.TTL
	proxied := rec.Proxied
	p := RecordPatch{
		Type:    &t,
		Name:    &n,
		Content: &c,
		TTL:     &ttl,
		Proxied: &proxied,
	}
	if rec.Priority > 0 {
		prio := rec.Priority
		p.Priority = &prio
	}
	if rec.Comment != "" {
		comment := rec.Comment
		p.Comment = &comment
	}
	if len(rec.Data) > 0 {
		p.Data = rec.Data
	}
	return p
}

func canonicalRecordName(name, zoneName string) string {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zoneName)), ".")
	if z == "" {
		return n
	}
	if n == "" || n == "@" {
		return z
	}
	if n == z || strings.HasSuffix(n, "."+z) {
		return n
	}
	return n + "." + z
}

func normalizeContentForCompare(recType, content string) string {
	c := strings.TrimSpace(content)
	switch strings.ToUpper(recType) {
	case "CNAME", "NS", "MX", "PTR":
		return strings.TrimSuffix(strings.ToLower(c), ".")
	case "A", "AAAA":
		if ip := net.ParseIP(c); ip != nil {
			return ip.String()
		}
		return strings.ToLower(c)
	default:
		return c
	}
}

func recordEquivalent(desired Record, desiredCanonName string, existing Record, zoneName string) bool {
	if !strings.EqualFold(desired.Type, existing.Type) {
		return false
	}
	if canonicalRecordName(existing.Name, zoneName) != desiredCanonName {
		return false
	}
	if normalizeContentForCompare(desired.Type, desired.Content) != normalizeContentForCompare(existing.Type, existing.Content) {
		return false
	}
	if desired.Proxied != existing.Proxied {
		return false
	}
	if desired.Priority != existing.Priority {
		return false
	}
	// When proxied is true, Cloudflare forces TTL=1 (auto).
	if !desired.Proxied {
		dTTL := desired.TTL
		eTTL := existing.TTL
		if dTTL == 0 {
			dTTL = 1
		}
		if eTTL == 0 {
			eTTL = 1
		}
		if dTTL != eTTL {
			return false
		}
	}
	if desired.Comment != "" && desired.Comment != existing.Comment {
		return false
	}
	return true
}
