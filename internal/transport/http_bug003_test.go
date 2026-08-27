package transport

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	d "github.com/example/webauthn-ceremony-service/internal/ceremony_domain"
	"github.com/example/webauthn-ceremony-service/internal/store"
)

func newTestHandler(t *testing.T) *Handler {
	repo := store.NewMemory()
	svc := &d.Service{Repo: repo}
	h := NewHandler(svc, nil)
	return h
}

func TestHTTPRPNotFoundIs404(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/registration/options", strings.NewReader(`{"tenant_id":"t","user_id":"u","rp_id":"missing"}`))
	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("expected 404, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHTTPCredentialNotFoundIs404(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/credentials/missing/revoke", strings.NewReader(`{"tenant_id":"t","user_id":"u"}`))
	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("expected 404, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHTTPChallengeNotFoundIs404(t *testing.T) {
	h := newTestHandler(t)
	// registration verify with missing challenge and a syntactically valid client_data JSON so it reaches challenge lookup
	body := `{"tenant_id":"t","user_id":"u","rp_id":"login.example.test","origin":"http://localhost:8080","challenge_id":"missing","client_data_json":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiYWFhIiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjgwODAifQ","attestation_object":"","credential_id":"","public_key_der":""}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/registration/verify", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("expected 404, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestStoreErrorsPreserveNotFoundSentinel(t *testing.T) {
	m := store.NewMemory()
	if _, err := m.GetRP(d.TenantID("t"), "missing"); err == nil || !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetRP should preserve ErrNotFound, got %v", err)
	}
	if _, err := m.GetCredential(d.TenantID("t"), d.UserID("u"), d.CredentialID("missing")); err == nil || !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetCredential should preserve ErrNotFound, got %v", err)
	}
	if _, err := m.GetChallenge(d.ChallengeID("missing")); err == nil || !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetChallenge should preserve ErrNotFound, got %v", err)
	}
}
