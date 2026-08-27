package ceremony_domain

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/example/webauthn-ceremony-service/internal/cbor_codec"
	"github.com/example/webauthn-ceremony-service/internal/cose_crypto"
	"github.com/example/webauthn-ceremony-service/internal/webauthn_protocol"
)

type RegistrationOptions struct {
	ChallengeID      string            `json:"challenge_id"`
	Challenge        string            `json:"challenge"`
	RP               map[string]string `json:"rp"`
	User             map[string]string `json:"user"`
	PubKeyCredParams []map[string]any  `json:"pubKeyCredParams"`
	Timeout          int               `json:"timeout"`
}
type AuthenticationOptions struct {
	ChallengeID      string              `json:"challenge_id"`
	Challenge        string              `json:"challenge"`
	RPId             string              `json:"rpId"`
	AllowCredentials []map[string]string `json:"allowCredentials,omitempty"`
	Timeout          int                 `json:"timeout"`
}
type VerifyRegistrationInput struct {
	TenantID          TenantID    `json:"tenant_id"`
	UserID            UserID      `json:"user_id"`
	RPID              string      `json:"rp_id"`
	Origin            string      `json:"origin"`
	ChallengeID       ChallengeID `json:"challenge_id"`
	ClientDataJSON    string      `json:"client_data_json"`
	AttestationObject string      `json:"attestation_object"`
	CredentialID      string      `json:"credential_id,omitempty"`
	PublicKeyDER      string      `json:"public_key_der,omitempty"`
}
type VerifyAuthenticationInput struct {
	TenantID          TenantID    `json:"tenant_id"`
	UserID            UserID      `json:"user_id"`
	RPID              string      `json:"rp_id"`
	Origin            string      `json:"origin"`
	ChallengeID       ChallengeID `json:"challenge_id"`
	ClientDataJSON    string      `json:"client_data_json"`
	AuthenticatorData string      `json:"authenticator_data"`
	Signature         string      `json:"signature"`
	CredentialID      string      `json:"credential_id"`
}

func (s *Service) BeginRegistration(t TenantID, u UserID, rpID string) (RegistrationOptions, error) {
	rp, e := s.Repo.GetRP(t, rpID)
	if e != nil {
		return RegistrationOptions{}, e
	}
	now := s.now()
	ttl := rp.Policy.ChallengeTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	ch := NewChallenge(t, u, Registration, ttl, now)
	if e = s.Repo.SaveChallenge(ch); e != nil {
		return RegistrationOptions{}, e
	}
	return RegistrationOptions{ChallengeID: string(ch.ID), Challenge: base64.RawURLEncoding.EncodeToString(ch.Value), RP: map[string]string{"id": rp.ID, "name": rp.Name}, User: map[string]string{"id": string(u), "name": string(u), "displayName": string(u)}, PubKeyCredParams: []map[string]any{{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}, {"type": "public-key", "alg": -8}}, Timeout: int(ttl / time.Millisecond)}, nil
}
func (s *Service) BeginAuthentication(t TenantID, u UserID, rpID string) (AuthenticationOptions, error) {
	rp, e := s.Repo.GetRP(t, rpID)
	if e != nil {
		return AuthenticationOptions{}, e
	}
	now := s.now()
	ttl := rp.Policy.ChallengeTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	ch := NewChallenge(t, u, Authentication, ttl, now)
	if e = s.Repo.SaveChallenge(ch); e != nil {
		return AuthenticationOptions{}, e
	}
	creds, _ := s.Repo.ListCredentials(t, u)
	allow := make([]map[string]string, 0, len(creds))
	for _, c := range creds {
		if c.Status == CredentialActive {
			allow = append(allow, map[string]string{"type": "public-key", "id": string(c.ID)})
		}
	}
	return AuthenticationOptions{ChallengeID: string(ch.ID), Challenge: base64.RawURLEncoding.EncodeToString(ch.Value), RPId: rp.ID, AllowCredentials: allow, Timeout: int(ttl / time.Millisecond)}, nil
}
func (s *Service) VerifyRegistration(in VerifyRegistrationInput) (Credential, error) {
	rp, e := s.Repo.GetRP(in.TenantID, in.RPID)
	if e != nil {
		return Credential{}, e
	}
	ch, e := s.Repo.GetChallenge(in.ChallengeID)
	if e != nil {
		return Credential{}, e
	}
	if ch.Kind != Registration || ch.TenantID != in.TenantID {
		return Credential{}, errors.New("challenge_context_invalid")
	}
	clientRaw, e := base64.RawURLEncoding.DecodeString(in.ClientDataJSON)
	if e != nil {
		return Credential{}, e
	}
	client, e := webauthn_protocol.ParseClientData(clientRaw)
	if e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.VerifyChallenge(client.Challenge, ch.Value); e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.VerifyOrigin(client.Origin, rp.Origins); e != nil {
		return Credential{}, e
	}
	attRaw, e := base64.RawURLEncoding.DecodeString(in.AttestationObject)
	if e != nil {
		return Credential{}, e
	}
	dec := cbor_codec.New(attRaw)
	obj, e := dec.Decode()
	if e != nil {
		return Credential{}, fmt.Errorf("attestation_object: %w", e)
	}
	authV, ok := obj.MapValue("authData")
	if !ok || authV.Kind != 2 {
		return Credential{}, errors.New("attestation_auth_data_missing")
	}
	auth, e := webauthn_protocol.ParseAuthenticatorData(authV.B)
	if e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.VerifyRPID(auth.RPIDHash[:], in.RPID); e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.RequireFlags(auth.Flags, rp.Policy.RequireUserVerification); e != nil {
		return Credential{}, e
	}
	if auth.Flags&webauthn_protocol.FlagAT == 0 {
		return Credential{}, errors.New("attested_credential_missing")
	}
	key, e := cose_crypto.ParseKeySafe(auth.CredentialKey)
	if e != nil {
		return Credential{}, e
	}
	der := in.PublicKeyDER
	if der == "" {
		der = base64.RawURLEncoding.EncodeToString(auth.CredentialKey.B)
	}
	cid := CredentialID(base64.RawURLEncoding.EncodeToString(auth.CredentialID))
	if in.CredentialID != "" {
		cid = CredentialID(in.CredentialID)
	}
	now := s.now()
	cred := Credential{ID: cid, TenantID: in.TenantID, UserID: in.UserID, RPID: in.RPID, AAGUID: hex.EncodeToString(auth.AAGUID[:]), PublicKey: []byte(der), Algorithm: key.Algorithm, SignCount: auth.SignCount, Status: CredentialActive, CreatedAt: now, UpdatedAt: now, Version: 1}
	if e = s.Repo.SaveCredential(cred); e != nil {
		return Credential{}, e
	}
	if e = s.Repo.ConsumeChallenge(ch.ID, now); e != nil {
		return Credential{}, e
	}
	_ = s.audit(in.TenantID, "credential.registered", string(cid), map[string]any{"user_id": in.UserID, "algorithm": key.Algorithm})
	return cred, nil
}
func (s *Service) VerifyAuthentication(in VerifyAuthenticationInput) (Credential, error) {
	rp, e := s.Repo.GetRP(in.TenantID, in.RPID)
	if e != nil {
		return Credential{}, e
	}
	ch, e := s.Repo.GetChallenge(in.ChallengeID)
	if e != nil {
		return Credential{}, e
	}
	if ch.Kind != Authentication {
		return Credential{}, errors.New("challenge_context_invalid")
	}
	clientRaw, e := base64.RawURLEncoding.DecodeString(in.ClientDataJSON)
	if e != nil {
		return Credential{}, e
	}
	client, e := webauthn_protocol.ParseClientData(clientRaw)
	if e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.VerifyChallenge(client.Challenge, ch.Value); e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.VerifyOrigin(client.Origin, rp.Origins); e != nil {
		return Credential{}, e
	}
	authRaw, e := base64.RawURLEncoding.DecodeString(in.AuthenticatorData)
	if e != nil {
		return Credential{}, e
	}
	auth, e := webauthn_protocol.ParseAuthenticatorData(authRaw)
	if e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.VerifyRPID(auth.RPIDHash[:], in.RPID); e != nil {
		return Credential{}, e
	}
	if e = webauthn_protocol.RequireFlags(auth.Flags, rp.Policy.RequireUserVerification); e != nil {
		return Credential{}, e
	}
	cid := CredentialID(in.CredentialID)
	cred, e := s.Repo.GetCredential(in.TenantID, in.UserID, cid)
	if e != nil {
		return Credential{}, e
	}
	keyDER, e := base64.RawURLEncoding.DecodeString(string(cred.PublicKey))
	if e != nil {
		keyDER = []byte(cred.PublicKey)
	}
	key, e := cose_crypto.ParseDER(keyDER)
	if e != nil {
		return Credential{}, e
	}
	sig, e := base64.RawURLEncoding.DecodeString(in.Signature)
	if e != nil {
		return Credential{}, e
	}
	clientHash := sha256.Sum256(clientRaw)
	signed := append(append([]byte{}, authRaw...), clientHash[:]...)
	if e = cose_crypto.Verify(key, sig, signed); e != nil {
		return Credential{}, e
	}
	now := s.now()
	if e = cred.UpdateCounter(auth.SignCount, now); e != nil {
		_ = s.Repo.SaveRisk(RiskEvent{ID: NewID("risk"), TenantID: in.TenantID, UserID: in.UserID, CredentialID: cid, Type: "sign_count_rollback", Severity: "high", Details: map[string]any{"error": e.Error()}, CreatedAt: now})
		return Credential{}, e
	}
	if e = s.Repo.UpdateCredential(cred); e != nil {
		return Credential{}, e
	}
	if e = s.Repo.ConsumeChallenge(ch.ID, now); e != nil {
		return Credential{}, e
	}
	_ = s.audit(in.TenantID, "credential.authenticated", string(cid), map[string]any{"user_id": in.UserID})
	return cred, nil
}
func (s *Service) Revoke(t TenantID, u UserID, id CredentialID) error {
	c, e := s.Repo.GetCredential(t, u, id)
	if e != nil {
		return e
	}
	c.Status = CredentialRevoked
	c.Version++
	c.UpdatedAt = s.now()
	if e = s.Repo.UpdateCredential(c); e != nil {
		return e
	}
	_ = s.audit(t, "credential.revoked", string(id), map[string]any{"user_id": u})
	return nil
}
func (s *Service) CreateRecoveryCodes(t TenantID, u UserID, n int) ([]string, error) {
	if n <= 0 || n > 20 {
		n = 10
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		raw := strings.ToUpper(NewID("rc"))
		sum := sha256.Sum256([]byte(raw))
		if e := s.Repo.SaveRecovery(RecoveryCode{ID: NewID("recovery"), TenantID: t, UserID: u, Digest: sum[:], CreatedAt: s.now()}); e != nil {
			return nil, e
		}
		out = append(out, raw)
	}
	return out, nil
}
func (s *Service) ConsumeRecovery(t TenantID, u UserID, raw string) error {
	return s.Repo.ConsumeRecovery(t, u, raw, s.now())
}
func (s *Service) audit(t TenantID, typ, subject string, m map[string]any) error {
	events, _ := s.Repo.ListAudit(t)
	prev := ""
	if len(events) > 0 {
		prev = events[len(events)-1].Hash
	}
	now := s.now()
	e := AuditEvent{ID: NewID("audit"), TenantID: t, Type: typ, Subject: subject, Metadata: m, PrevHash: prev, CreatedAt: now}
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(append([]byte(prev), b...))
	e.Hash = hex.EncodeToString(sum[:])
	return s.Repo.AppendAudit(e)
}
