package security_headers

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
	seen   time.Time
}
type Limiter struct {
	mu          sync.Mutex
	items       map[string]bucket
	rate, burst float64
	trusted     []*net.IPNet
}

func NewLimiter(rate float64, burst int, trustedCIDRs []string) *Limiter {
	l := &Limiter{items: map[string]bucket{}, rate: rate, burst: float64(burst)}
	for _, v := range trustedCIDRs {
		_, n, e := net.ParseCIDR(v)
		if e == nil {
			l.trusted = append(l.trusted, n)
		}
	}
	return l
}
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.items[key]
	if !ok {
		b = bucket{tokens: l.burst, last: now}
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.last = now
	b.seen = now
	if b.tokens < 1 {
		l.items[key] = b
		return false
	}
	b.tokens--
	l.items[key] = b
	return true
}
func (l *Limiter) Sweep(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for k, v := range l.items {
		if now.Sub(v.seen) > 15*time.Minute {
			delete(l.items, k)
			n++
		}
	}
	return n
}
func (l *Limiter) ClientIP(r *http.Request) string {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	trusted := false
	for _, n := range l.trusted {
		if n.Contains(ip) {
			trusted = true
			break
		}
	}
	if trusted {
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			first := strings.TrimSpace(strings.Split(v, ",")[0])
			if net.ParseIP(first) != nil {
				return first
			}
		}
	}
	return host
}
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(l.ClientIP(r), time.Now()) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"error":{"code":"rate_limited"}}`, http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
