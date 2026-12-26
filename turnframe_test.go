// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"testing/iotest"
)

type writeRecorder struct {
	writes [][]byte
}

func (w *writeRecorder) Write(p []byte) (int, error) {
	b := make([]byte, len(p))
	copy(b, p)
	w.writes = append(w.writes, b)
	return len(p), nil
}

func (w *writeRecorder) joined() []byte {
	var out []byte
	for _, b := range w.writes {
		out = append(out, b...)
	}
	return out
}

func chanData(ch uint16, p []byte) []byte {
	buf := make([]byte, 4, 4+len(p))
	binary.BigEndian.PutUint16(buf[0:2], ch)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(p)))
	buf = append(buf, p...)
	for len(buf)%4 != 0 {
		buf = append(buf, 0)
	}
	return buf
}

func stunMsg(typ uint16, attrs ...[]byte) []byte {
	var body []byte
	for _, a := range attrs {
		body = append(body, a...)
	}
	buf := make([]byte, 20, 20+len(body))
	binary.BigEndian.PutUint16(buf[0:2], typ)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(buf[4:8], 0x2112A442)
	copy(buf[8:20], "0123456789ab")
	buf = append(buf, body...)
	return buf
}

func stunAttr(typ uint16, v []byte) []byte {
	buf := make([]byte, 4, 4+len(v))
	binary.BigEndian.PutUint16(buf[0:2], typ)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(v)))
	buf = append(buf, v...)
	for len(buf)%4 != 0 {
		buf = append(buf, 0)
	}
	return buf
}

func errorCodeAttr(class, number byte) []byte {
	return stunAttr(0x0009, []byte{0, 0, class & 0x7, number})
}

func altServerAttr(ip string, port int) []byte {
	v := make([]byte, 8)
	v[1] = 0x01
	binary.BigEndian.PutUint16(v[2:4], uint16(port))
	copy(v[4:8], net.ParseIP(ip).To4())
	return stunAttr(0x8023, v)
}

func TestTURNFrames_Split(t *testing.T) {
	in := bytes.Join([][]byte{
		stunMsg(0x0101),
		chanData(0x4000, []byte("abcde")),
		chanData(0x4000, make([]byte, 0xFFFF)),
		stunMsg(0x0101, make([]byte, 0xFFFC)),
	}, nil)
	var dst writeRecorder
	err := copyTURNFrames(&dst, iotest.OneByteReader(bytes.NewReader(in)))
	if err != nil {
		t.Fatalf("copyTURNFrames() = %v, want nil", err)
	}
	if len(dst.writes) != 4 {
		t.Fatalf("writes = %d, want 4", len(dst.writes))
	}
	if !bytes.Equal(dst.joined(), in) {
		t.Fatal("joined writes != input")
	}
}

func TestTURNFrames_ManyPerRead(t *testing.T) {
	in := bytes.Join([][]byte{
		stunMsg(0x0101),
		chanData(0x4000, []byte("abcde")),
		chanData(0x4000, make([]byte, 0xFFFF)),
		stunMsg(0x0101, make([]byte, 0xFFFC)),
	}, nil)
	var dst writeRecorder
	err := copyTURNFrames(&dst, bytes.NewReader(in))
	if err != nil {
		t.Fatalf("copyTURNFrames() = %v, want nil", err)
	}
	if len(dst.writes) != 4 {
		t.Fatalf("writes = %d, want 4", len(dst.writes))
	}
	if !bytes.Equal(dst.joined(), in) {
		t.Fatal("joined writes != input")
	}
}

func TestTURNFrames_MaxLength(t *testing.T) {
	stun := stunMsg(0x0101, make([]byte, 0xFFFF))
	chd := chanData(0x8000, []byte("hi"))
	in := append(append([]byte{}, stun...), chd...)
	var dst writeRecorder
	err := copyTURNFrames(&dst, bytes.NewReader(in))
	if err != nil {
		t.Fatalf("copyTURNFrames() = %v, want nil", err)
	}
	if len(dst.writes) != 2 || !bytes.Equal(dst.writes[0], stun) || !bytes.Equal(dst.writes[1], chd) {
		t.Fatalf("writes = %v, want stun then chanData intact", dst.writes)
	}
}

func TestTURNFrames_AltServer(t *testing.T) {
	cases := []struct {
		name  string
		attrs [][]byte
	}{
		{"class3Number0", [][]byte{errorCodeAttr(3, 0), altServerAttr("192.0.2.7", 3478)}},
		{"class1Number200", [][]byte{errorCodeAttr(1, 200), altServerAttr("192.0.2.7", 3478)}},
		{"afterAnotherAttr", [][]byte{stunAttr(0x8022, []byte("srv")), errorCodeAttr(3, 0), altServerAttr("192.0.2.7", 3478)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1 := chanData(0x4000, []byte("one"))
			errMsg := stunMsg(0x0113, tc.attrs...)
			c2 := chanData(0x4000, []byte("two"))
			in := bytes.Join([][]byte{c1, errMsg, c2}, nil)
			var dst writeRecorder
			err := copyTURNFrames(&dst, bytes.NewReader(in))
			if !errors.Is(err, errTURNAltServer) {
				t.Fatalf("copyTURNFrames() = %v, want errTURNAltServer", err)
			}
			if len(dst.writes) != 1 || !bytes.Equal(dst.writes[0], c1) {
				t.Fatalf("writes = %v, want only the first chanData", dst.writes)
			}
		})
	}
}

func TestTURNFrames_OtherErrors(t *testing.T) {
	cases := []struct {
		name string
		typ  uint16
		attr []byte
	}{
		{"error401", 0x0113, errorCodeAttr(4, 1)},
		{"error438", 0x0113, errorCodeAttr(4, 38)},
		{"success300", 0x0103, errorCodeAttr(3, 0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frame := stunMsg(tc.typ, tc.attr)
			var dst writeRecorder
			err := copyTURNFrames(&dst, bytes.NewReader(frame))
			if err != nil {
				t.Fatalf("copyTURNFrames() = %v, want nil", err)
			}
			if len(dst.writes) != 1 || !bytes.Equal(dst.writes[0], frame) {
				t.Fatalf("writes = %v, want the frame intact", dst.writes)
			}
		})
	}
}

func TestTURNFrames_Malformed(t *testing.T) {
	t.Run("attrPastFrame", func(t *testing.T) {
		h := make([]byte, 4)
		binary.BigEndian.PutUint16(h[0:2], 0x0009)
		binary.BigEndian.PutUint16(h[2:4], 100)
		frame := stunMsg(0x0113, h)
		var dst writeRecorder
		if err := copyTURNFrames(&dst, bytes.NewReader(frame)); err != nil {
			t.Fatalf("copyTURNFrames() = %v, want nil", err)
		}
		if len(dst.writes) != 1 || !bytes.Equal(dst.writes[0], frame) {
			t.Fatalf("writes = %v, want the frame intact", dst.writes)
		}
	})
	t.Run("shortErrorCode", func(t *testing.T) {
		frame := stunMsg(0x0113, stunAttr(0x0009, []byte{3, 0}))
		var dst writeRecorder
		if err := copyTURNFrames(&dst, bytes.NewReader(frame)); err != nil {
			t.Fatalf("copyTURNFrames() = %v, want nil", err)
		}
		if len(dst.writes) != 1 || !bytes.Equal(dst.writes[0], frame) {
			t.Fatalf("writes = %v, want the frame intact", dst.writes)
		}
	})
}

func TestTURNFrames_PartialAtEOF(t *testing.T) {
	for _, in := range [][]byte{
		{0x00},
		{0x00, 0x01, 0x00},
		{0x00, 0x01, 0xff, 0xff, 1, 2, 3},
		{0x40, 0, 0, 5, 1, 2, 3, 4, 5},
	} {
		var w writeRecorder
		if err := copyTURNFrames(&w, iotest.OneByteReader(bytes.NewReader(in))); err != nil || len(w.writes) != 0 {
			t.Fatalf("%x: err %v, %d writes; want nil, 0", in, err, len(w.writes))
		}
	}
}
