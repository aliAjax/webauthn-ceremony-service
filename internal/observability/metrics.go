package observability

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Counters struct {
	requests          atomic.Uint64
	errors            atomic.Uint64
	registration      atomic.Uint64
	authentication    atomic.Uint64
	replayRejected    atomic.Uint64
	signatureRejected atomic.Uint64
	latencyMu         sync.Mutex
	latency           [12]uint64
}

func (c *Counters) Observe(kind string, status int, d time.Duration) {
	c.requests.Add(1)
	if status >= 400 {
		c.errors.Add(1)
	}
	switch kind {
	case "registration":
		c.registration.Add(1)
	case "authentication":
		c.authentication.Add(1)
	}
	ms := d.Milliseconds()
	bounds := []int64{1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500}
	idx := len(bounds)
	for i, b := range bounds {
		if ms <= b {
			idx = i
			break
		}
	}
	c.latencyMu.Lock()
	c.latency[idx]++
	c.latencyMu.Unlock()
}
func (c *Counters) Reject(reason string) {
	switch reason {
	case "replay":
		c.replayRejected.Add(1)
	case "signature":
		c.signatureRejected.Add(1)
	}
}

type Snapshot struct {
	Requests, Errors, Registrations, Authentications, ReplayRejected, SignatureRejected uint64            `json:",omitempty"`
	LatencyBuckets                                                                      map[string]uint64 `json:"latency_ms"`
}

func (c *Counters) Snapshot() Snapshot {
	s := Snapshot{Requests: c.requests.Load(), Errors: c.errors.Load(), Registrations: c.registration.Load(), Authentications: c.authentication.Load(), ReplayRejected: c.replayRejected.Load(), SignatureRejected: c.signatureRejected.Load(), LatencyBuckets: map[string]uint64{}}
	names := []string{"1", "2", "5", "10", "25", "50", "100", "250", "500", "1000", "2500", "+Inf"}
	c.latencyMu.Lock()
	for i, n := range names {
		s.LatencyBuckets[n] = c.latency[i]
	}
	c.latencyMu.Unlock()
	return s
}
func (c *Counters) Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(c.Snapshot())
}
func Middleware(c *Counters, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rw, r)
		kind := "other"
		if strings.Contains(r.URL.Path, "registration") {
			kind = "registration"
		}
		if strings.Contains(r.URL.Path, "authentication") {
			kind = "authentication"
		}
		c.Observe(kind, rw.status, time.Since(start))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(v int) { w.status = v; w.ResponseWriter.WriteHeader(v) }

type TraceContext struct {
	TraceID, SpanID string
	Sampled         bool
}

func ParseTraceparent(v string) (TraceContext, bool) {
	p := strings.Split(v, "-")
	if len(p) != 4 || p[0] != "00" || len(p[1]) != 32 || len(p[2]) != 16 {
		return TraceContext{}, false
	}
	flags, e := strconv.ParseUint(p[3], 16, 8)
	if e != nil {
		return TraceContext{}, false
	}
	return TraceContext{TraceID: p[1], SpanID: p[2], Sampled: flags&1 == 1}, true
}
func StableAttributes(m map[string]string) [][2]string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][2]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, [2]string{k, m[k]})
	}
	return out
}
