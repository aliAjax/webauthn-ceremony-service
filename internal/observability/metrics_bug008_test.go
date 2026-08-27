package observability

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMetricsSnapshotBucketsCorrectly(t *testing.T) {
	c := &Counters{}
	c.Observe("other", 200, time.Millisecond)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Bool
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			<-start
			s := c.Snapshot()
			if s.LatencyBuckets["1"] != 1 || s.LatencyBuckets["2"] != 0 {
				bad.Store(true)
			}
		}()
	}
	close(start)
	wg.Wait()
	if bad.Load() {
		t.Fatal("latency buckets incorrect")
	}
}

func TestParseTraceparentRejectsWrongVersion(t *testing.T) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Bool
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			<-start
			if _, ok := ParseTraceparent("01-01234567890123456789012345678901-0123456789012345-00"); ok {
				bad.Store(true)
			}
		}()
	}
	close(start)
	wg.Wait()
	if bad.Load() {
		t.Fatal("wrong version should be rejected")
	}
}
