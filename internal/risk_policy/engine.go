package risk_policy

import (
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type Signal struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"`
	Reason string `json:"reason"`
}
type Context struct {
	AAGUID                                       string
	SignCountOld, SignCountNew                   uint32
	CredentialBackupEligible, CredentialBackedUp bool
	UserVerified                                 bool
	Origin, ExpectedOrigin                       string
	IP                                           net.IP
	LastIP                                       net.IP
	DeviceReputation                             int
	RecentFailures                               int
	LastSuccess                                  time.Time
	Now                                          time.Time
}
type Decision struct {
	Score         int        `json:"score"`
	Level         string     `json:"level"`
	Action        string     `json:"action"`
	Signals       []Signal   `json:"signals"`
	CooldownUntil *time.Time `json:"cooldown_until,omitempty"`
}
type Policy struct {
	AllowedAAGUID, DeniedAAGUID map[string]struct{}
	StepUpScore, BlockScore     int
	FailureThreshold            int
	Cooldown                    time.Duration
	RequireUV                   bool
}
type Engine struct {
	Policy   Policy
	mu       sync.Mutex
	cooldown map[string]time.Time
}

func New(p Policy) *Engine {
	if p.StepUpScore == 0 {
		p.StepUpScore = 40
	}
	if p.BlockScore == 0 {
		p.BlockScore = 80
	}
	if p.FailureThreshold == 0 {
		p.FailureThreshold = 5
	}
	if p.Cooldown == 0 {
		p.Cooldown = 15 * time.Minute
	}
	return &Engine{Policy: p, cooldown: map[string]time.Time{}}
}
func (e *Engine) Evaluate(subject string, c Context) (Decision, error) {
	if c.Now.IsZero() {
		c.Now = time.Now().UTC()
	}
	d := Decision{}
	add := func(name string, w int, reason string) {
		d.Score += w
		d.Signals = append(d.Signals, Signal{name, w, reason})
	}
	aaguid := strings.ToLower(strings.ReplaceAll(c.AAGUID, "-", ""))
	if _, ok := e.Policy.DeniedAAGUID[aaguid]; ok {
		add("aaguid_denied", 100, "authenticator is denied")
	}
	if len(e.Policy.AllowedAAGUID) > 0 {
		if _, ok := e.Policy.AllowedAAGUID[aaguid]; !ok {
			add("aaguid_untrusted", 60, "authenticator is outside allowlist")
		}
	}
	if c.SignCountNew > 0 && c.SignCountOld > 0 && c.SignCountNew <= c.SignCountOld {
		add("counter_rollback", 90, "signature counter did not increase")
	}
	if c.CredentialBackupEligible && c.CredentialBackedUp {
		add("synced_credential", 10, "credential reports backup state")
	}
	if e.Policy.RequireUV && !c.UserVerified {
		add("uv_missing", 70, "user verification was required")
	}
	if c.Origin != c.ExpectedOrigin {
		add("origin_mismatch", 100, "origin does not match relying party")
	}
	if c.DeviceReputation < 0 {
		add("device_reputation", min(50, -c.DeviceReputation), "device reputation is negative")
	}
	if c.RecentFailures >= e.Policy.FailureThreshold {
		add("failure_burst", 30, "too many recent failures")
	}
	if c.IP != nil && c.LastIP != nil && !sameNetwork(c.IP, c.LastIP) {
		add("network_change", 10, "network changed since last success")
	}
	sort.Slice(d.Signals, func(i, j int) bool { return d.Signals[i].Weight > d.Signals[j].Weight })
	switch {
	case d.Score >= e.Policy.BlockScore:
		d.Level = "critical"
		d.Action = "block"
		until := c.Now.Add(e.Policy.Cooldown)
		d.CooldownUntil = &until
		e.mu.Lock()
		e.cooldown[subject] = until
		e.mu.Unlock()
	case d.Score >= e.Policy.StepUpScore:
		d.Level = "high"
		d.Action = "step_up"
	default:
		d.Level = "low"
		d.Action = "allow"
	}
	return d, nil
}
func (e *Engine) CheckCooldown(subject string, now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	until, ok := e.cooldown[subject]
	if !ok {
		return nil
	}
	if !now.Before(until) {
		delete(e.cooldown, subject)
		return nil
	}
	return errors.New("subject_in_cooldown")
}
func sameNetwork(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 != nil && b4 != nil {
		return a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2]
	}
	a16, b16 := a.To16(), b.To16()
	if a16 == nil || b16 == nil {
		return false
	}
	for i := 0; i < 8; i++ {
		if a16[i] != b16[i] {
			return false
		}
	}
	return true
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
