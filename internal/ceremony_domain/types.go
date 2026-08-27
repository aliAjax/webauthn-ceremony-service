package ceremony_domain

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type TenantID string
type UserID string
type ChallengeID string
type CredentialID string

type CredentialStatus string

const (
	CredentialActive      CredentialStatus = "active"
	CredentialRevoked     CredentialStatus = "revoked"
	CredentialCompromised CredentialStatus = "compromised"
)

type CeremonyKind string

const (
	Registration   CeremonyKind = "registration"
	Authentication CeremonyKind = "authentication"
)

type Challenge struct {
	ID         ChallengeID  `json:"id"`
	TenantID   TenantID     `json:"tenant_id"`
	UserID     UserID       `json:"user_id,omitempty"`
	Kind       CeremonyKind `json:"kind"`
	Value      []byte       `json:"-"`
	IssuedAt   time.Time    `json:"issued_at"`
	ExpiresAt  time.Time    `json:"expires_at"`
	ConsumedAt *time.Time   `json:"consumed_at,omitempty"`
	Nonce      string       `json:"nonce"`
}

func (c Challenge) Valid(now time.Time) bool { return c.ConsumedAt == nil && now.Before(c.ExpiresAt) }
func (c *Challenge) Consume(now time.Time) error {
	if c.ConsumedAt != nil {
		return errors.New("challenge_already_consumed")
	}
	if !now.Before(c.ExpiresAt) {
		return errors.New("challenge_expired")
	}
	c.ConsumedAt = &now
	return nil
}

type RelyingParty struct {
	TenantID TenantID `json:"tenant_id"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Origins  []string `json:"origins"`
	Policy   Policy   `json:"policy"`
}

type Policy struct {
	ChallengeTTL            time.Duration `json:"challenge_ttl"`
	RequireUserVerification bool          `json:"require_user_verification"`
	AllowDiscoverable       bool          `json:"allow_discoverable"`
	AllowedAAGUIDs          []string      `json:"allowed_aaguids,omitempty"`
	DeniedAAGUIDs           []string      `json:"denied_aaguids,omitempty"`
	CounterRollbackAction   string        `json:"counter_rollback_action"`
	RecoveryCooldown        time.Duration `json:"recovery_cooldown"`
}

type Credential struct {
	ID           CredentialID     `json:"id"`
	TenantID     TenantID         `json:"tenant_id"`
	UserID       UserID           `json:"user_id"`
	RPID         string           `json:"rp_id"`
	AAGUID       string           `json:"aaguid"`
	PublicKey    []byte           `json:"public_key"`
	Algorithm    int              `json:"algorithm"`
	SignCount    uint32           `json:"sign_count"`
	Status       CredentialStatus `json:"status"`
	Discoverable bool             `json:"discoverable"`
	CreatedAt    time.Time        `json:"created_at"`
	UpdatedAt    time.Time        `json:"updated_at"`
	LastUsedAt   *time.Time       `json:"last_used_at,omitempty"`
	Version      int64            `json:"version"`
}

func (c *Credential) UpdateCounter(counter uint32, now time.Time) error {
	if c.Status != CredentialActive {
		return errors.New("credential_not_active")
	}
	if counter > 0 && c.SignCount > 0 && counter <= c.SignCount {
		c.Status = CredentialCompromised
		c.UpdatedAt = now
		return fmt.Errorf("sign_count_rollback: stored=%d received=%d", c.SignCount, counter)
	}
	c.SignCount = counter
	c.LastUsedAt = &now
	c.UpdatedAt = now
	c.Version++
	return nil
}

type RecoveryCode struct {
	ID        string     `json:"id"`
	TenantID  TenantID   `json:"tenant_id"`
	UserID    UserID     `json:"user_id"`
	Digest    []byte     `json:"-"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

func (r *RecoveryCode) Consume(now time.Time) error {
	if r.UsedAt != nil {
		return errors.New("recovery_code_used")
	}
	r.UsedAt = &now
	return nil
}

type RiskEvent struct {
	ID           string         `json:"id"`
	TenantID     TenantID       `json:"tenant_id"`
	UserID       UserID         `json:"user_id"`
	CredentialID CredentialID   `json:"credential_id,omitempty"`
	Type         string         `json:"type"`
	Severity     string         `json:"severity"`
	Details      map[string]any `json:"details"`
	CreatedAt    time.Time      `json:"created_at"`
}
type AuditEvent struct {
	ID        string         `json:"id"`
	TenantID  TenantID       `json:"tenant_id"`
	Type      string         `json:"type"`
	Subject   string         `json:"subject"`
	Metadata  map[string]any `json:"metadata"`
	PrevHash  string         `json:"prev_hash"`
	Hash      string         `json:"hash"`
	CreatedAt time.Time      `json:"created_at"`
}

func NewID(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(b)
}
func NewChallenge(t TenantID, u UserID, k CeremonyKind, ttl time.Duration, now time.Time) Challenge {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	id := ChallengeID(NewID("ch"))
	return Challenge{ID: id, TenantID: t, UserID: u, Kind: k, Value: b, IssuedAt: now, ExpiresAt: now.Add(ttl), Nonce: base64.RawURLEncoding.EncodeToString(b[:12])}
}
func NormalizeOrigin(v string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(v)), "/")
}

type Repository interface {
	SaveRP(RelyingParty) error
	GetRP(TenantID, string) (RelyingParty, error)
	SaveChallenge(Challenge) error
	GetChallenge(ChallengeID) (Challenge, error)
	ConsumeChallenge(ChallengeID, time.Time) error
	SaveCredential(Credential) error
	GetCredential(TenantID, UserID, CredentialID) (Credential, error)
	ListCredentials(TenantID, UserID) ([]Credential, error)
	UpdateCredential(Credential) error
	SaveRecovery(RecoveryCode) error
	ConsumeRecovery(TenantID, UserID, string, time.Time) error
	SaveRisk(RiskEvent) error
	ListRisk(TenantID, UserID) ([]RiskEvent, error)
	AppendAudit(AuditEvent) error
	ListAudit(TenantID) ([]AuditEvent, error)
}

type Service struct {
	Repo  Repository
	Clock func() time.Time
	mu    sync.Mutex
}

func (s *Service) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now().UTC()
}
