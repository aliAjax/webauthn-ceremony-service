package ceremony_domain

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

type TenantPolicy struct {
	TenantID                                      string
	AllowedOrigins                                []string
	AllowedAlgorithms                             []int
	RequireUV, AllowSynced, EnterpriseAttestation bool
	ChallengeTTL, ClockSkew                       time.Duration
	MaxCredentials                                int
	Version                                       int64
	CreatedAt, UpdatedAt                          time.Time
}
type PolicyRegistry struct {
	mu    sync.RWMutex
	items map[string]TenantPolicy
}

func NewPolicyRegistry() *PolicyRegistry { return &PolicyRegistry{items: map[string]TenantPolicy{}} }
func (p *PolicyRegistry) Put(v TenantPolicy, expected int64, now time.Time) (TenantPolicy, error) {
	if v.TenantID == "" {
		return v, errors.New("tenant_required")
	}
	if v.ChallengeTTL < time.Minute || v.ChallengeTTL > 30*time.Minute {
		return v, errors.New("challenge_ttl_out_of_range")
	}
	if v.ClockSkew < 0 || v.ClockSkew > 2*time.Minute {
		return v, errors.New("clock_skew_out_of_range")
	}
	if v.MaxCredentials < 1 || v.MaxCredentials > 100 {
		return v, errors.New("credential_limit_out_of_range")
	}
	origins := map[string]struct{}{}
	for _, o := range v.AllowedOrigins {
		o = NormalizeOrigin(o)
		if !strings.HasPrefix(o, "https://") && !strings.HasPrefix(o, "http://localhost") {
			return v, errors.New("insecure_policy_origin")
		}
		origins[o] = struct{}{}
	}
	v.AllowedOrigins = make([]string, 0, len(origins))
	for o := range origins {
		v.AllowedOrigins = append(v.AllowedOrigins, o)
	}
	sort.Strings(v.AllowedOrigins)
	for _, alg := range v.AllowedAlgorithms {
		if alg != -7 && alg != -257 && alg != -8 {
			return v, errors.New("unsupported_policy_algorithm")
		}
	}
	v = clonePolicy(v)
	p.mu.Lock()
	defer p.mu.Unlock()
	old, ok := p.items[v.TenantID]
	if ok {
		if old.Version != expected {
			return v, errors.New("policy_version_conflict")
		}
		v.Version = old.Version + 1
		v.CreatedAt = old.CreatedAt
	} else {
		if expected != 0 {
			return v, errors.New("policy_version_conflict")
		}
		v.Version = 1
		v.CreatedAt = now
	}
	v.UpdatedAt = now
	p.items[v.TenantID] = v
	return clonePolicy(v), nil
}
func (p *PolicyRegistry) Get(tenant string) (TenantPolicy, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	v, ok := p.items[tenant]
	if !ok {
		return v, errors.New("tenant_policy_not_found")
	}
	return clonePolicy(v), nil
}
func (p *PolicyRegistry) AllowsAlgorithm(tenant string, alg int) bool {
	v, e := p.Get(tenant)
	if e != nil {
		return false
	}
	for _, a := range v.AllowedAlgorithms {
		if a == alg {
			return true
		}
	}
	return false
}
func clonePolicy(v TenantPolicy) TenantPolicy {
	v.AllowedOrigins = append([]string(nil), v.AllowedOrigins...)
	v.AllowedAlgorithms = append([]int(nil), v.AllowedAlgorithms...)
	return v
}
