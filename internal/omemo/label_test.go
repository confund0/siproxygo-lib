// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import "testing"

func TestXEP0384_5_3_1_LabelSig(t *testing.T) {
	label := "Phone"
	var gotLow, gotHigh bool
	for !gotLow || !gotHigh {
		k, err := NewIdentityKey()
		if err != nil {
			t.Fatal(err)
		}
		high := k.Public()[31]&0x80 != 0
		if high && gotHigh || !high && gotLow {
			continue
		}
		if high {
			gotHigh = true
		} else {
			gotLow = true
		}
		sig := LabelSig(SignLabel(k, label))
		if sig == nil {
			t.Fatal("LabelSig of a fresh SignLabel is nil")
		}
		curveIK, err := CurveIdentity(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyLabel(curveIK, label, sig) {
			t.Errorf("VerifyLabel did not verify its own signature (high sign bit = %v)", high)
		}
	}
}

func TestXEP0384_5_3_1_LabelSigXEdDSA(t *testing.T) {
	k, err := NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	label := "Laptop"
	sig := xeddsaSign(k, []byte(label))
	curveIK, err := CurveIdentity(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyLabel(curveIK, label, sig) {
		t.Error("VerifyLabel did not verify an xeddsaSign signature")
	}
}

func TestXEP0384_5_3_1_LabelSigBad(t *testing.T) {
	k, err := NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewIdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	label := "Phone"
	sig := LabelSig(SignLabel(k, label))
	curveIK, err := CurveIdentity(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	otherCurveIK, err := CurveIdentity(other.Public())
	if err != nil {
		t.Fatal(err)
	}

	if VerifyLabel(curveIK, "Tablet", sig) {
		t.Error("VerifyLabel verified with another label")
	}
	if VerifyLabel(otherCurveIK, label, sig) {
		t.Error("VerifyLabel verified with another key")
	}
	if VerifyLabel(curveIK, label, sig[:63]) {
		t.Error("VerifyLabel verified a 63-byte signature")
	}
	if VerifyLabel(nil, label, sig) {
		t.Error("VerifyLabel verified with a nil key")
	}

	for _, s := range []string{"c2ln", "not base64!", ""} {
		if got := LabelSig(s); got != nil {
			t.Errorf("LabelSig(%q) = %x, want nil", s, got)
		}
	}
}
