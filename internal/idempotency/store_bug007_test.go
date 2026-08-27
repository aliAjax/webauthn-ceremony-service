package idempotency

import (
	"testing"
	"time"
)

func TestIdempotencyBeginMissingKeyReturnsError(t *testing.T) {
	s := New(time.Hour)
	if _, _, err := s.Begin("t", "", []byte("x"), time.Unix(1000, 0)); err == nil {
		t.Fatal("missing key should return error")
	}
}

func TestIdempotencyCompleteMissingRecordReturnsError(t *testing.T) {
	s := New(time.Hour)
	if err := s.Complete("t", "missing", 200, []byte("ok")); err == nil {
		t.Fatal("missing record should return error")
	}
}
