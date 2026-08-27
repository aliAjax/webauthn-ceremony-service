package cbor_codec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

var ErrMalformed = errors.New("malformed_cbor")
var ErrLimit = errors.New("cbor_limit_exceeded")

type Value struct {
	Kind  byte
	U     uint64
	I     int64
	B     []byte
	S     string
	Array []Value
	Map   []Pair
	Tag   uint64
	Bool  bool
	Null  bool
	Float float64
}
type Pair struct{ Key, Value Value }
type Decoder struct {
	data                           []byte
	off, depth, maxDepth, maxBytes int
}

func New(data []byte) *Decoder { return &Decoder{data: data, maxDepth: 16, maxBytes: 1 << 20} }
func (d *Decoder) Decode() (Value, error) {
	v, e := d.value()
	if e != nil {
		return Value{}, e
	}
	if d.off != len(d.data) {
		return Value{}, ErrMalformed
	}
	return v, nil
}
func (d *Decoder) need(n int) error {
	if n < 0 || d.off+n > len(d.data) {
		return ErrMalformed
	}
	return nil
}
func (d *Decoder) arg(ai byte) (uint64, error) {
	if ai < 24 {
		return uint64(ai), nil
	}
	switch ai {
	case 24:
		if e := d.need(1); e != nil {
			return 0, e
		}
		v := uint64(d.data[d.off])
		d.off++
		return v, nil
	case 25:
		if e := d.need(2); e != nil {
			return 0, e
		}
		v := uint64(binary.BigEndian.Uint16(d.data[d.off:]))
		d.off += 2
		return v, nil
	case 26:
		if e := d.need(4); e != nil {
			return 0, e
		}
		v := uint64(binary.BigEndian.Uint32(d.data[d.off:]))
		d.off += 4
		return v, nil
	case 27:
		if e := d.need(8); e != nil {
			return 0, e
		}
		v := binary.BigEndian.Uint64(d.data[d.off:])
		d.off += 8
		return v, nil
	default:
		return 0, ErrMalformed
	}
}
func (d *Decoder) value() (Value, error) {
	if d.depth > d.maxDepth {
		return Value{}, ErrLimit
	}
	if e := d.need(1); e != nil {
		return Value{}, e
	}
	h := d.data[d.off]
	d.off++
	major, ai := h>>5, h&31
	if ai == 31 {
		return Value{}, ErrMalformed
	}
	n, e := d.arg(ai)
	if e != nil {
		return Value{}, e
	}
	v := Value{Kind: major, U: n}
	switch major {
	case 0:
		return v, nil
	case 1:
		if n > math.MaxInt64 {
			return Value{}, ErrMalformed
		}
		v.I = -1 - int64(n)
		return v, nil
	case 2, 3:
		if n > uint64(len(d.data)-d.off) || n > uint64(d.maxBytes) {
			return Value{}, ErrLimit
		}
		b := d.data[d.off : d.off+int(n)]
		d.off += int(n)
		if major == 2 {
			v.B = append([]byte(nil), b...)
		} else {
			v.S = string(b)
		}
		return v, nil
	case 4:
		d.depth++
		defer func() { d.depth-- }()
		v.Array = make([]Value, 0, n)
		for i := uint64(0); i < n; i++ {
			x, e := d.value()
			if e != nil {
				return Value{}, e
			}
			v.Array = append(v.Array, x)
		}
		return v, nil
	case 5:
		d.depth++
		defer func() { d.depth-- }()
		v.Map = make([]Pair, 0, n)
		for i := uint64(0); i < n; i++ {
			k, e := d.value()
			if e != nil {
				return Value{}, e
			}
			x, e := d.value()
			if e != nil {
				return Value{}, e
			}
			v.Map = append(v.Map, Pair{k, x})
		}
		return v, nil
	case 6:
		v.Tag = n
		x, e := d.value()
		if e != nil {
			return Value{}, e
		}
		x.Tag = n
		return x, nil
	case 7:
		switch ai {
		case 20:
			v.Bool = false
		case 21:
			v.Bool = true
		case 22:
			v.Null = true
		case 26:
			if nbits := uint32(n); true {
				v.Float = float64(math.Float32frombits(nbits))
			}
		case 27:
			v.Float = math.Float64frombits(n)
		}
		return v, nil
	default:
		return Value{}, fmt.Errorf("unsupported_major_%d", major)
	}
}
func (v Value) MapValue(key string) (Value, bool) {
	for _, p := range v.Map {
		if p.Key.Kind == 3 && p.Key.S == key {
			return p.Value, true
		}
	}
	return Value{}, false
}
func (v Value) Int() (int64, error) {
	if v.Kind == 0 {
		return int64(v.U), nil
	}
	if v.Kind == 1 {
		return v.I, nil
	}
	return 0, ErrMalformed
}
