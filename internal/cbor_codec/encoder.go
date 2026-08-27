package cbor_codec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"sort"
)

// Encoder emits deterministic CBOR. Map keys are ordered by their encoded
// representation as required by deterministic encoding profiles.
type Encoder struct{ maxBytes int }

func NewEncoder() *Encoder { return &Encoder{maxBytes: 1 << 20} }
func (e *Encoder) Encode(v Value) ([]byte, error) {
	var b bytes.Buffer
	if err := e.write(&b, v, 0); err != nil {
		return nil, err
	}
	if b.Len() > e.maxBytes {
		return nil, ErrLimit
	}
	return b.Bytes(), nil
}
func (e *Encoder) head(b *bytes.Buffer, major byte, n uint64) {
	switch {
	case n < 24:
		b.WriteByte(major<<5 | byte(n))
	case n <= math.MaxUint8:
		b.WriteByte(major<<5 | 24)
		b.WriteByte(byte(n))
	case n <= math.MaxUint16:
		b.WriteByte(major<<5 | 25)
		_ = binary.Write(b, binary.BigEndian, uint16(n))
	case n <= math.MaxUint32:
		b.WriteByte(major<<5 | 26)
		_ = binary.Write(b, binary.BigEndian, uint32(n))
	default:
		b.WriteByte(major<<5 | 27)
		_ = binary.Write(b, binary.BigEndian, n)
	}
}
func (e *Encoder) write(b *bytes.Buffer, v Value, depth int) error {
	if depth > 16 {
		return ErrLimit
	}
	switch v.Kind {
	case 0:
		e.head(b, 0, v.U)
	case 1:
		if v.I >= 0 {
			return ErrMalformed
		}
		e.head(b, 1, uint64(-1-v.I))
	case 2:
		e.head(b, 2, uint64(len(v.B)))
		b.Write(v.B)
	case 3:
		e.head(b, 3, uint64(len(v.S)))
		b.WriteString(v.S)
	case 4:
		e.head(b, 4, uint64(len(v.Array)))
		for _, x := range v.Array {
			if err := e.write(b, x, depth+1); err != nil {
				return err
			}
		}
	case 5:
		type kv struct {
			k []byte
			p Pair
		}
		items := make([]kv, 0, len(v.Map))
		for _, p := range v.Map {
			kb, err := e.Encode(p.Key)
			if err != nil {
				return err
			}
			items = append(items, kv{kb, p})
		}
		sort.Slice(items, func(i, j int) bool {
			if len(items[i].k) != len(items[j].k) {
				return len(items[i].k) < len(items[j].k)
			}
			return bytes.Compare(items[i].k, items[j].k) < 0
		})
		e.head(b, 5, uint64(len(items)))
		var prev []byte
		for _, x := range items {
			if bytes.Equal(prev, x.k) {
				return errors.New("duplicate_map_key")
			}
			b.Write(x.k)
			if err := e.write(b, x.p.Value, depth+1); err != nil {
				return err
			}
			prev = x.k
		}
	case 6:
		e.head(b, 6, v.Tag)
		if len(v.Array) != 1 {
			return ErrMalformed
		}
		return e.write(b, v.Array[0], depth+1)
	case 7:
		if v.Null {
			b.WriteByte(0xf6)
		} else if v.Bool {
			b.WriteByte(0xf5)
		} else {
			b.WriteByte(0xf4)
		}
	default:
		return ErrMalformed
	}
	return nil
}

func Unsigned(v uint64) Value   { return Value{Kind: 0, U: v} }
func Negative(v int64) Value    { return Value{Kind: 1, I: v} }
func Bytes(v []byte) Value      { return Value{Kind: 2, B: append([]byte(nil), v...)} }
func Text(v string) Value       { return Value{Kind: 3, S: v} }
func Sequence(v ...Value) Value { return Value{Kind: 4, Array: v} }
func Mapping(v ...Pair) Value   { return Value{Kind: 5, Map: v} }
func KV(k string, v Value) Pair { return Pair{Key: Text(k), Value: v} }

func ValidateCanonical(data []byte) error {
	v, e := New(data).Decode()
	if e != nil {
		return e
	}
	out, e := NewEncoder().Encode(v)
	if e != nil {
		return e
	}
	if !bytes.Equal(out, data) {
		return errors.New("non_canonical_cbor")
	}
	return nil
}
