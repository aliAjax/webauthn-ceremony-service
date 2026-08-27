package ceremony_domain

import (
	"testing"
	"time"
)

func TestPolicyRegistryPutClonesInput(t *testing.T) {
	p := NewPolicyRegistry()
	now := time.Unix(1000, 0)
	v := TenantPolicy{TenantID: "t", AllowedOrigins: []string{"https://a.example"}, AllowedAlgorithms: []int{-7}, ChallengeTTL: 5 * time.Minute, MaxCredentials: 5, ClockSkew: time.Minute}
	if _, err := p.Put(v, 0, now); err != nil {
		t.Fatal(err)
	}
	v.AllowedOrigins[0] = "https://b.example"
	got, _ := p.Get("t")
	if got.AllowedOrigins[0] != "https://a.example" {
		t.Fatal("Put should clone input slices")
	}
}

func TestPolicyRegistryGetClonesOutput(t *testing.T) {
	p := NewPolicyRegistry()
	now := time.Unix(1000, 0)
	v := TenantPolicy{TenantID: "t", AllowedOrigins: []string{"https://a.example"}, AllowedAlgorithms: []int{-7}, ChallengeTTL: 5 * time.Minute, MaxCredentials: 5, ClockSkew: time.Minute}
	if _, err := p.Put(v, 0, now); err != nil {
		t.Fatal(err)
	}
	got, _ := p.Get("t")
	got.AllowedOrigins[0] = "https://b.example"
	again, _ := p.Get("t")
	if again.AllowedOrigins[0] != "https://a.example" {
		t.Fatal("Get should return cloned slices")
	}
}
