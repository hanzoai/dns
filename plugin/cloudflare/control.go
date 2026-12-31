package cloudflare

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
)

// ControlOption customizes the Pure-PQ ZAP (default :9999) control-plane handler.
type ControlOption func(*controlConfig)

type controlConfig struct {
	authFunc func(r *http.Request) (status int, code, msg string, ok bool)
}

// WithControlAuth installs a custom authorization validator for control-plane calls.
func WithControlAuth(fn func(r *http.Request) (status int, code, msg string, ok bool)) ControlOption {
	return func(cfg *controlConfig) {
		cfg.authFunc = fn
	}
}

type controlError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeControlJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeControlError(w http.ResponseWriter, status int, code, msg string) {
	writeControlJSON(w, status, controlError{Code: code, Message: msg})
}

// NewControlHandler builds the HTTP/ZAP control-plane handler for cf, compatible
// with core/dnsserver/server_zap.go's Pure-PQ ZAP dispatch (0x0010..0x0019, default :9999):
//
//   - 0x0010 GET    /v1/dns/health
//   - 0x0012 GET    /v1/dns/zones
//   - 0x0013 GET    /v1/dns/zones/{zone}
//   - 0x0016 GET    /v1/dns/zones/{zone}/records
//   - 0x0017 POST   /v1/dns/zones/{zone}/records
//   - 0x0017 PATCH  /v1/dns/zones/{zone}/records/{id}
//   - 0x0017 PUT    /v1/dns/zones/{zone}/records/{id}
//   - 0x0018 DELETE /v1/dns/zones/{zone}/records/{id}
//   - 0x0019 POST   /v1/dns/sync
//
// Equivalent paths under /v1/dns/cloudflare/... are also accepted.
// All endpoints except health fail closed when control-plane authentication is
// not configured.
func NewControlHandler(cf *Cloudflare, opts ...ControlOption) http.Handler {
	cfg := &controlConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := normalizeControlPath(r.URL.Path)
		if path == "" || strings.Contains(path, "..") || strings.ContainsRune(path, '%') {
			writeControlError(w, http.StatusBadRequest, "bad_request", "invalid control path")
			return
		}

		// Health (0x0010) requires no auth.
		if path == "/health" {
			if r.Method != http.MethodGet {
				writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			writeControlJSON(w, http.StatusOK, map[string]any{
				"status": "ok",
				"plugin": "cloudflare",
				"ready":  cf.Ready(),
				"zones":  cf.CachedZoneCount(),
			})
			return
		}

		// Fail-closed auth boundary for all non-health control-plane calls.
		if status, code, msg, ok := authorizeControlRequest(r, cfg); !ok {
			writeControlError(w, status, code, msg)
			return
		}

		// Bulk sync (0x0019).
		if path == "/sync" {
			handleControlSync(w, r, cf)
			return
		}

		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		if len(parts) == 0 || parts[0] != "zones" {
			writeControlError(w, http.StatusNotFound, "not_found", "endpoint not found")
			return
		}

		switch len(parts) {
		case 1:
			// /zones
			switch r.Method {
			case http.MethodGet:
				handleControlListZones(w, r, cf)
			case http.MethodPost:
				writeControlError(w, http.StatusNotImplemented, "not_implemented", "cloudflare zone creation is managed via Cloudflare account")
			default:
				writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			}
			return

		case 2:
			// /zones/{zone}
			zoneKey := parts[1]
			switch r.Method {
			case http.MethodGet:
				handleControlGetZone(w, r, cf, zoneKey)
			case http.MethodDelete:
				writeControlError(w, http.StatusNotImplemented, "not_implemented", "cloudflare zone deletion is managed via Cloudflare account")
			default:
				writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			}
			return

		case 3:
			// /zones/{zone}/records
			if parts[2] != "records" {
				writeControlError(w, http.StatusNotFound, "not_found", "endpoint not found")
				return
			}
			zoneKey := parts[1]
			switch r.Method {
			case http.MethodGet:
				handleControlListRecords(w, r, cf, zoneKey)
			case http.MethodPost:
				handleControlCreateRecord(w, r, cf, zoneKey)
			default:
				writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			}
			return

		case 4:
			// /zones/{zone}/records/{id}
			if parts[2] != "records" {
				writeControlError(w, http.StatusNotFound, "not_found", "endpoint not found")
				return
			}
			zoneKey, recordID := parts[1], parts[3]
			switch r.Method {
			case http.MethodPatch, http.MethodPut:
				handleControlUpdateRecord(w, r, cf, zoneKey, recordID)
			case http.MethodDelete:
				handleControlDeleteRecord(w, r, cf, zoneKey, recordID)
			default:
				writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			}
			return
		}

		writeControlError(w, http.StatusNotFound, "not_found", "endpoint not found")
	})
}

func normalizeControlPath(raw string) string {
	if !strings.HasPrefix(raw, "/v1/dns") {
		return ""
	}
	p := strings.TrimPrefix(raw, "/v1/dns")
	if strings.HasPrefix(p, "/cloudflare/") || p == "/cloudflare" {
		p = strings.TrimPrefix(p, "/cloudflare")
	}
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

func authorizeControlRequest(r *http.Request, cfg *controlConfig) (int, string, string, bool) {
	if cfg != nil && cfg.authFunc != nil {
		return cfg.authFunc(r)
	}
	if key := os.Getenv("HANZO_DNS_API_KEY"); key != "" {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			return http.StatusUnauthorized, "unauthorized", "missing Authorization header", false
		}
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
			return http.StatusUnauthorized, "unauthorized", "invalid Authorization header", false
		}
		if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(key)) != 1 {
			return http.StatusUnauthorized, "unauthorized", "invalid bearer token", false
		}
		return 0, "", "", true
	}
	if os.Getenv("HANZO_DNS_DEV_INSECURE") == "1" {
		return 0, "", "", true
	}
	return http.StatusServiceUnavailable, "unconfigured", "authentication is not configured", false
}

func handleControlListZones(w http.ResponseWriter, r *http.Request, cf *Cloudflare) {
	nameFilter := strings.TrimSpace(r.URL.Query().Get("name"))
	var (
		zones []Zone
		err   error
	)
	if nameFilter != "" {
		zones, err = cf.Client.ListZones(r.Context(), nameFilter)
	} else {
		zones, err = cf.Client.ListZones(r.Context())
	}
	if err != nil {
		writeUpstreamError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"zones": zones,
		"total": len(zones),
	})
}

func handleControlGetZone(w http.ResponseWriter, r *http.Request, cf *Cloudflare, zoneKey string) {
	z, err := cf.resolveZoneCachedOrAPI(r.Context(), zoneKey)
	if err != nil {
		writeUpstreamError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, z)
}

func handleControlListRecords(w http.ResponseWriter, r *http.Request, cf *Cloudflare, zoneKey string) {
	z, err := cf.resolveZoneCachedOrAPI(r.Context(), zoneKey)
	if err != nil {
		writeUpstreamError(w, err)
		return
	}
	recs, err := cf.Client.ListRecords(r.Context(), z.ID)
	if err != nil {
		writeUpstreamError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"zone_id": z.ID,
		"zone":    z.Name,
		"records": recs,
		"total":   len(recs),
	})
}

func handleControlCreateRecord(w http.ResponseWriter, r *http.Request, cf *Cloudflare, zoneKey string) {
	var rec Record
	if err := json.NewDecoder(io.LimitReader(r.Body, maxResponseBytes)).Decode(&rec); err != nil {
		writeControlError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	created, err := cf.CreateRecord(r.Context(), zoneKey, rec)
	if err != nil {
		writeUpstreamError(w, err)
		return
	}
	writeControlJSON(w, http.StatusCreated, created)
}

func handleControlUpdateRecord(w http.ResponseWriter, r *http.Request, cf *Cloudflare, zoneKey, recordID string) {
	if err := ValidateID(recordID); err != nil {
		writeControlError(w, http.StatusBadRequest, "bad_request", "invalid record id")
		return
	}
	var patch RecordPatch
	if err := json.NewDecoder(io.LimitReader(r.Body, maxResponseBytes)).Decode(&patch); err != nil {
		writeControlError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	updated, err := cf.UpdateRecord(r.Context(), zoneKey, recordID, patch)
	if err != nil {
		writeUpstreamError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, updated)
}

func handleControlDeleteRecord(w http.ResponseWriter, r *http.Request, cf *Cloudflare, zoneKey, recordID string) {
	if err := ValidateID(recordID); err != nil {
		writeControlError(w, http.StatusBadRequest, "bad_request", "invalid record id")
		return
	}
	if err := cf.DeleteRecord(r.Context(), zoneKey, recordID); err != nil {
		writeUpstreamError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"deleted": true,
		"id":      recordID,
	})
}

type controlSyncZone struct {
	Zone         string   `json:"zone"`
	ZoneID       string   `json:"zone_id"`
	Records      []Record `json:"records"`
	DryRun       *bool    `json:"dry_run,omitempty"`
	Prune        *bool    `json:"prune,omitempty"`
	ManagedTypes []string `json:"managed_types,omitempty"`
}

type controlSyncPayload struct {
	// Single-zone form
	Zone    string   `json:"zone,omitempty"`
	ZoneID  string   `json:"zone_id,omitempty"`
	Records []Record `json:"records,omitempty"`
	// Multi-zone form (compatible with hanzodns POST /v1/dns/sync)
	Zones        []controlSyncZone `json:"zones,omitempty"`
	DryRun       bool              `json:"dry_run,omitempty"`
	Prune        bool              `json:"prune,omitempty"`
	ManagedTypes []string          `json:"managed_types,omitempty"`
}

func handleControlSync(w http.ResponseWriter, r *http.Request, cf *Cloudflare) {
	if r.Method != http.MethodPost {
		writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var req controlSyncPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, maxResponseBytes)).Decode(&req); err != nil {
		writeControlError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	items := req.Zones
	if len(items) == 0 && (req.Zone != "" || req.ZoneID != "") {
		items = []controlSyncZone{{
			Zone:         req.Zone,
			ZoneID:       req.ZoneID,
			Records:      req.Records,
			ManagedTypes: req.ManagedTypes,
		}}
	}
	if len(items) == 0 {
		writeControlError(w, http.StatusBadRequest, "bad_request", "at least one zone is required")
		return
	}

	results := make([]*SyncResult, 0, len(items))
	for _, item := range items {
		target := strings.TrimSpace(item.ZoneID)
		if target == "" {
			target = strings.TrimSpace(item.Zone)
		}
		if target == "" {
			writeControlError(w, http.StatusBadRequest, "bad_request", "zone or zone_id is required")
			return
		}
		opts := SyncOptions{
			DryRun:       req.DryRun,
			Prune:        req.Prune,
			ManagedTypes: req.ManagedTypes,
		}
		if item.DryRun != nil {
			opts.DryRun = *item.DryRun
		}
		if item.Prune != nil {
			opts.Prune = *item.Prune
		}
		if len(item.ManagedTypes) > 0 {
			opts.ManagedTypes = item.ManagedTypes
		}
		res, err := cf.SyncZoneRecords(r.Context(), target, item.Records, opts)
		if err != nil {
			writeUpstreamError(w, err)
			return
		}
		results = append(results, res)
	}

	writeControlJSON(w, http.StatusOK, map[string]any{
		"synced": results,
		"total":  len(results),
	})
}

func writeUpstreamError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidID), errors.Is(err, ErrInvalidZone):
		writeControlError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, ErrZoneNotFound), errors.Is(err, ErrNotFound):
		writeControlError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrMissingToken), errors.Is(err, ErrKMSAuthMissing):
		writeControlError(w, http.StatusServiceUnavailable, "unconfigured", err.Error())
	default:
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			switch apiErr.StatusCode {
			case http.StatusBadRequest, http.StatusUnprocessableEntity:
				writeControlError(w, http.StatusBadRequest, "bad_request", apiErr.Error())
			case http.StatusNotFound:
				writeControlError(w, http.StatusNotFound, "not_found", apiErr.Error())
			case http.StatusUnauthorized, http.StatusForbidden:
				writeControlError(w, http.StatusBadGateway, "provider_auth_error", apiErr.Error())
			default:
				writeControlError(w, http.StatusBadGateway, "provider_error", apiErr.Error())
			}
			return
		}
		if strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "unsupported") {
			writeControlError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		writeControlError(w, http.StatusBadGateway, "provider_error", err.Error())
	}
}
