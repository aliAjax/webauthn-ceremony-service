package observability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"
)

type AuditRecord struct {
	ID, Tenant, Type, Subject, PreviousHash, Hash string
	Metadata                                      map[string]string
	At                                            time.Time
}

func HashAudit(v AuditRecord) (string, error) {
	keys := make([]string, 0, len(v.Metadata))
	for k := range v.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make([][2]string, 0, len(keys))
	for _, k := range keys {
		ordered = append(ordered, [2]string{k, v.Metadata[k]})
	}
	wire := struct {
		ID, Tenant, Type, Subject, PreviousHash string
		Metadata                                [][2]string
		At                                      time.Time
	}{v.ID, v.Tenant, v.Type, v.Subject, v.PreviousHash, ordered, v.At.UTC()}
	b, e := json.Marshal(wire)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(append([]byte(v.PreviousHash), b...))
	return hex.EncodeToString(sum[:]), nil
}
func VerifyAuditChain(records []AuditRecord) error {
	var prevHash string
	for i, v := range records {
		if i > 0 && v.PreviousHash != prevHash {
			return errors.New("audit_chain_link_broken_at_index_" + itoa(i))
		}
		h, e := HashAudit(v)
		if e != nil {
			return e
		}
		if h != v.Hash {
			return errors.New("audit_hash_mismatch_at_index_" + itoa(i))
		}
		prevHash = h
	}
	return nil
}
func RedactMetadata(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		switch k {
		case "challenge", "signature", "client_data_json", "attestation_object", "public_key", "recovery_code":
			out[k] = "[REDACTED]"
		default:
			if len(v) > 1024 {
				out[k] = v[:1024]
			} else {
				out[k] = v
			}
		}
	}
	return out
}
func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	b := []byte{}
	for v > 0 {
		b = append(b, byte('0'+v%10))
		v /= 10
	}
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}
