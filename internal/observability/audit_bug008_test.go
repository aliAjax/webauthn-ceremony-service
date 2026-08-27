package observability

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHashAuditZeroesPreviousHash(t *testing.T) {
	v := AuditRecord{ID: "a", Tenant: "t", Type: "x", Subject: "s", PreviousHash: "", Hash: "deadbeef", At: time.Unix(1000, 0), Metadata: map[string]string{"k": "v"}}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Bool
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			<-start
			local := v
			got, err := HashAudit(local)
			if err != nil {
				bad.Store(true)
				return
			}
			local.Hash = ""
			want, _ := HashAudit(local)
			if got != want {
				bad.Store(true)
			}
		}()
	}
	close(start)
	wg.Wait()
	if bad.Load() {
		t.Fatal("HashAudit should ignore pre-set Hash field")
	}
}

func TestVerifyAuditChainChecksPreviousHash(t *testing.T) {
	r1 := AuditRecord{ID: "a", Tenant: "t", Type: "x", Subject: "s", PreviousHash: "", At: time.Unix(1000, 0), Metadata: map[string]string{"k": "v"}}
	h1, _ := HashAudit(r1)
	r1.Hash = h1
	r2 := AuditRecord{ID: "b", Tenant: "t", Type: "x", Subject: "s2", PreviousHash: "deadbeef", At: time.Unix(1001, 0), Metadata: map[string]string{"k": "v"}}
	h2, _ := HashAudit(r2)
	r2.Hash = h2
	start := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Bool
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			<-start
			if err := VerifyAuditChain([]AuditRecord{r1, r2}); err == nil {
				bad.Store(true)
			}
		}()
	}
	close(start)
	wg.Wait()
	if bad.Load() {
		t.Fatal("previous hash mismatch should be rejected")
	}
}
