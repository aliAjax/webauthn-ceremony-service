package cbor_codec

import "testing"

func TestDecodeMap(t *testing.T) {
	v, e := New([]byte{0xa1, 0x61, 'x', 0x01}).Decode()
	if e != nil {
		t.Fatal(e)
	}
	x, ok := v.MapValue("x")
	if !ok || x.U != 1 {
		t.Fatalf("unexpected: %#v", v)
	}
}
func TestRejectIndefinite(t *testing.T) {
	if _, e := New([]byte{0x9f, 0xff}).Decode(); e == nil {
		t.Fatal("expected error")
	}
}
