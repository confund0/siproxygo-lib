// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"encoding/json"
	"os"
	"testing"
)

type axolotlVectors struct {
	XEdDSA []struct {
		Seed         hexBytes `json:"seed"`
		SignBit      byte     `json:"sign_bit"`
		CurvePub     hexBytes `json:"curve_pub"`
		Msg          hexBytes `json:"msg"`
		Sig          hexBytes `json:"sig"`
		LibsignalSig hexBytes `json:"libsignal_sig"`
		XEdDSASig    hexBytes `json:"xeddsa_sig"`
	} `json:"xeddsa"`
	X3DH struct {
		AliceSeed hexBytes `json:"alice_seed"`
		AliceEK   hexBytes `json:"alice_ek"`
		BobSeed   hexBytes `json:"bob_seed"`
		BobSPK    hexBytes `json:"bob_spk"`
		BobSPKSig hexBytes `json:"bob_spk_sig"`
		BobPK     hexBytes `json:"bob_pk"`
		SK        hexBytes `json:"sk"`
		AD        hexBytes `json:"ad"`
	} `json:"x3dh"`
	KDF struct {
		RK          hexBytes `json:"rk"`
		DHOut       hexBytes `json:"dh_out"`
		NewRK       hexBytes `json:"new_rk"`
		NewCK       hexBytes `json:"new_ck"`
		CK          hexBytes `json:"ck"`
		NextCK      hexBytes `json:"next_ck"`
		MK          hexBytes `json:"mk"`
		MessageKeys hexBytes `json:"message_keys"`
	} `json:"kdf"`
	Proto struct {
		MK          hexBytes `json:"mk"`
		AD          hexBytes `json:"ad"`
		N           uint32   `json:"n"`
		PN          uint32   `json:"pn"`
		DHPub       hexBytes `json:"dh_pub"`
		KeyMaterial hexBytes `json:"key_material"`
		Message     hexBytes `json:"message"`
		IK          hexBytes `json:"ik"`
		EK          hexBytes `json:"ek"`
		PKID        uint32   `json:"pk_id"`
		SPKID       uint32   `json:"spk_id"`
		KeyExchange hexBytes `json:"key_exchange"`
	} `json:"proto"`
	Transcript struct {
		BobSeed          hexBytes   `json:"bob_seed"`
		BobSPKID         uint32     `json:"bob_spk_id"`
		BobSPK           hexBytes   `json:"bob_spk"`
		BobPKID          uint32     `json:"bob_pk_id"`
		BobPK            hexBytes   `json:"bob_pk"`
		BobRatchet       hexBytes   `json:"bob_ratchet"`
		AliceIK          hexBytes   `json:"alice_ik"`
		KeyExchange      hexBytes   `json:"key_exchange"`
		Messages         []hexBytes `json:"messages"`
		KeyMaterial      []hexBytes `json:"key_material"`
		ReplyKeyMaterial hexBytes   `json:"reply_key_material"`
		Reply            hexBytes   `json:"reply"`
	} `json:"transcript"`
	Payload []struct {
		Plaintext   hexBytes `json:"plaintext"`
		IV          hexBytes `json:"iv"`
		Ciphertext  hexBytes `json:"ciphertext"`
		KeyMaterial hexBytes `json:"key_material"`
	} `json:"payload"`
}

func loadAxolotlVectors(t *testing.T) axolotlVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors_axolotl.json")
	if err != nil {
		t.Fatal(err)
	}
	var v axolotlVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
