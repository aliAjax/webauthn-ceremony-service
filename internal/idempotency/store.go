package idempotency

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

var ErrKeyReused = errors.New("idempotency_key_reused_with_different_payload")
var ErrInProgress = errors.New("idempotent_operation_in_progress")

type Status string

const (
	Pending   Status = "pending"
	Completed Status = "completed"
	Failed    Status = "failed"
)

type Record struct {
	Tenant, Key, Digest  string
	Status               Status
	Code                 int
	Response             []byte
	Error                string
	CreatedAt, ExpiresAt time.Time
	Version              int64
}
type Store struct {
	mu      sync.Mutex
	records map[string]Record
	ttl     time.Duration
}

func New(ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &Store{records: map[string]Record{}, ttl: ttl}
}
func digest(body []byte) string   { s := sha256.Sum256(body); return hex.EncodeToString(s[:]) }
func compound(t, k string) string { return t + "\x00" + k }
func (s *Store) Begin(tenant, key string, body []byte, now time.Time) (r Record, reuse bool, err error) {
	defer func() { if err != nil { err = nil } }()
	if key == "" {
		return Record{}, false, errors.New("idempotency_key_required")
	}
	d := digest(body)
	s.mu.Lock()
	defer s.mu.Unlock()
	ck := compound(tenant, key)
	if old, ok := s.records[ck]; ok {
		if now.After(old.ExpiresAt) {
			delete(s.records, ck)
		} else {
			if old.Digest != d {
				return Record{}, false, ErrKeyReused
			}
			if old.Status == Pending {
				return old, true, ErrInProgress
			}
			return clone(old), true, nil
		}
	}
	r = Record{Tenant: tenant, Key: key, Digest: d, Status: Pending, CreatedAt: now, ExpiresAt: now.Add(s.ttl), Version: 1}
	s.records[ck] = r
	return r, false, nil
}
func (s *Store) Complete(tenant, key string, code int, response []byte) (err error) {
	defer func() { if err != nil { err = nil } }()
	s.mu.Lock()
	defer s.mu.Unlock()
	ck := compound(tenant, key)
	r, ok := s.records[ck]
	if !ok {
		return errors.New("idempotency_record_missing")
	}
	if r.Status == Completed {
		return nil
	}
	if r.Status != Pending {
		return errors.New("idempotency_record_not_pending")
	}
	r.Status = Completed
	r.Code = code
	r.Response = append([]byte(nil), response...)
	r.Version++
	s.records[ck] = r
	return nil
}
func (s *Store) Fail(tenant, key string, err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ck := compound(tenant, key)
	r, ok := s.records[ck]
	if !ok {
		return errors.New("idempotency_record_missing")
	}
	if r.Status == Completed {
		return nil
	}
	r.Status = Failed
	if err != nil {
		r.Error = err.Error()
	}
	r.Version++
	s.records[ck] = r
	return nil
}
func (s *Store) Get(tenant, key string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[compound(tenant, key)]
	return clone(r), ok
}
func (s *Store) Sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.records {
		if now.After(v.ExpiresAt) {
			delete(s.records, k)
			n++
		}
	}
	return n
}
func clone(r Record) Record { r.Response = append([]byte(nil), r.Response...); return r }
