package transport

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	d "github.com/example/webauthn-ceremony-service/internal/ceremony_domain"
)

type Handler struct {
	Service *d.Service
	Log     *slog.Logger
}

func NewHandler(s *d.Service, l *slog.Logger) *Handler { return &Handler{Service: s, Log: l} }
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", h.health)
	mux.HandleFunc("/readyz", h.health)
	mux.HandleFunc("/api/v1/relying-parties", h.rp)
	mux.HandleFunc("/api/v1/registration/options", h.registrationOptions)
	mux.HandleFunc("/api/v1/registration/verify", h.registrationVerify)
	mux.HandleFunc("/api/v1/authentication/options", h.authenticationOptions)
	mux.HandleFunc("/api/v1/authentication/verify", h.authenticationVerify)
	mux.HandleFunc("/api/v1/credentials/", h.credential)
	mux.HandleFunc("/api/v1/recovery-codes", h.recovery)
	mux.HandleFunc("/api/v1/risk-events", h.risk)
	mux.HandleFunc("/api/v1/audit/events", h.audit)
	return security(mux)
}
func security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	write(w, 200, map[string]any{"status": "ok", "time": time.Now().UTC()})
}
func decode(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(v)
}
func write(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func errWrite(w http.ResponseWriter, e error) {
	status := 400
	if strings.Contains(e.Error(), "not_found") {
		status = 404
	}
	if strings.Contains(e.Error(), "signature") || strings.Contains(e.Error(), "origin") || strings.Contains(e.Error(), "challenge") {
		status = 422
	}
	write(w, status, map[string]any{"error": map[string]string{"code": "request_rejected", "message": e.Error()}})
}

type rpRequest struct {
	TenantID string   `json:"tenant_id"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Origins  []string `json:"origins"`
	Policy   d.Policy `json:"policy"`
}

func (h *Handler) rp(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var in rpRequest
		if e := decode(r, &in); e != nil {
			errWrite(w, e)
			return
		}
		if in.Policy.ChallengeTTL == 0 {
			in.Policy.ChallengeTTL = 5 * time.Minute
		}
		e := h.Service.Repo.SaveRP(d.RelyingParty{TenantID: d.TenantID(in.TenantID), ID: in.ID, Name: in.Name, Origins: in.Origins, Policy: in.Policy})
		if e != nil {
			errWrite(w, e)
			return
		}
		write(w, 201, map[string]any{"id": in.ID, "status": "created"})
		return
	}
	write(w, 200, map[string]any{"status": "use_post_to_create"})
}
func (h *Handler) registrationOptions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TenantID string `json:"tenant_id"`
		UserID   string `json:"user_id"`
		RPID     string `json:"rp_id"`
	}
	if e := decode(r, &in); e != nil {
		errWrite(w, e)
		return
	}
	v, e := h.Service.BeginRegistration(d.TenantID(in.TenantID), d.UserID(in.UserID), in.RPID)
	if e != nil {
		errWrite(w, e)
		return
	}
	write(w, 200, v)
}
func (h *Handler) registrationVerify(w http.ResponseWriter, r *http.Request) {
	var in d.VerifyRegistrationInput
	if e := decode(r, &in); e != nil {
		errWrite(w, e)
		return
	}
	v, e := h.Service.VerifyRegistration(in)
	if e != nil {
		errWrite(w, e)
		return
	}
	write(w, 201, v)
}
func (h *Handler) authenticationOptions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TenantID string `json:"tenant_id"`
		UserID   string `json:"user_id"`
		RPID     string `json:"rp_id"`
	}
	if e := decode(r, &in); e != nil {
		errWrite(w, e)
		return
	}
	v, e := h.Service.BeginAuthentication(d.TenantID(in.TenantID), d.UserID(in.UserID), in.RPID)
	if e != nil {
		errWrite(w, e)
		return
	}
	write(w, 200, v)
}
func (h *Handler) authenticationVerify(w http.ResponseWriter, r *http.Request) {
	var in d.VerifyAuthenticationInput
	if e := decode(r, &in); e != nil {
		errWrite(w, e)
		return
	}
	v, e := h.Service.VerifyAuthentication(in)
	if e != nil {
		errWrite(w, e)
		return
	}
	write(w, 200, v)
}
func (h *Handler) credential(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 5 || parts[len(parts)-1] != "revoke" {
		write(w, 404, map[string]string{"error": "route_not_found"})
		return
	}
	var in struct {
		TenantID string `json:"tenant_id"`
		UserID   string `json:"user_id"`
	}
	if e := decode(r, &in); e != nil {
		errWrite(w, e)
		return
	}
	id := d.CredentialID(parts[len(parts)-2])
	if e := h.Service.Revoke(d.TenantID(in.TenantID), d.UserID(in.UserID), id); e != nil {
		errWrite(w, e)
		return
	}
	write(w, 200, map[string]any{"id": id, "status": "revoked"})
}
func (h *Handler) recovery(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var in struct {
			TenantID string `json:"tenant_id"`
			UserID   string `json:"user_id"`
			Count    int    `json:"count"`
		}
		if e := decode(r, &in); e != nil {
			errWrite(w, e)
			return
		}
		codes, e := h.Service.CreateRecoveryCodes(d.TenantID(in.TenantID), d.UserID(in.UserID), in.Count)
		if e != nil {
			errWrite(w, e)
			return
		}
		write(w, 201, map[string]any{"codes": codes})
		return
	}
	if r.Method == http.MethodPut {
		var in struct {
			TenantID string `json:"tenant_id"`
			UserID   string `json:"user_id"`
			Code     string `json:"code"`
		}
		if e := decode(r, &in); e != nil {
			errWrite(w, e)
			return
		}
		if e := h.Service.ConsumeRecovery(d.TenantID(in.TenantID), d.UserID(in.UserID), in.Code); e != nil {
			errWrite(w, e)
			return
		}
		write(w, 200, map[string]string{"status": "consumed"})
		return
	}
	write(w, 405, map[string]string{"error": "method_not_allowed"})
}
func (h *Handler) risk(w http.ResponseWriter, r *http.Request) {
	tenant := d.TenantID(r.URL.Query().Get("tenant_id"))
	user := d.UserID(r.URL.Query().Get("user_id"))
	v, e := h.Service.Repo.ListRisk(tenant, user)
	if e != nil {
		errWrite(w, e)
		return
	}
	write(w, 200, map[string]any{"items": v})
}
func (h *Handler) audit(w http.ResponseWriter, r *http.Request) {
	tenant := d.TenantID(r.URL.Query().Get("tenant_id"))
	v, e := h.Service.Repo.ListAudit(tenant)
	if e != nil {
		errWrite(w, e)
		return
	}
	write(w, 200, map[string]any{"items": v})
}
