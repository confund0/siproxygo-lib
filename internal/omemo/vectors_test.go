// SPDX-License-Identifier: AGPL-3.0-only

package omemo

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(b []byte) error {
	v, err := hex.DecodeString(string(b))
	*h = v
	return err
}

type vectors struct {
	Identity []struct {
		Seed        hexBytes `json:"seed"`
		EdPub       hexBytes `json:"ed_pub"`
		XPriv       hexBytes `json:"x_priv"`
		XPub        hexBytes `json:"x_pub"`
		Fingerprint string   `json:"fingerprint"`
		SPKPub      hexBytes `json:"spk_pub"`
		XEdDSASig   hexBytes `json:"xeddsa_sig"`
		Ed25519Sig  hexBytes `json:"ed25519_sig"`
	} `json:"identity"`
	X3DH struct {
		AliceSeed hexBytes `json:"alice_seed"`
		AliceEK   hexBytes `json:"alice_ek"`
		BobSeed   hexBytes `json:"bob_seed"`
		BobSPK    hexBytes `json:"bob_spk"`
		BobSPKPub hexBytes `json:"bob_spk_pub"`
		BobSPKSig hexBytes `json:"bob_spk_sig"`
		BobPK     hexBytes `json:"bob_pk"`
		BobPKPub  hexBytes `json:"bob_pk_pub"`
		HeaderIK  hexBytes `json:"header_ik"`
		HeaderEK  hexBytes `json:"header_ek"`
		SK        hexBytes `json:"sk"`
		AD        hexBytes `json:"ad"`
	} `json:"x3dh"`
	KDF struct {
		RK     hexBytes `json:"rk"`
		DHOut  hexBytes `json:"dh_out"`
		NewRK  hexBytes `json:"new_rk"`
		NewCK  hexBytes `json:"new_ck"`
		CK     hexBytes `json:"ck"`
		NextCK hexBytes `json:"next_ck"`
		MK     hexBytes `json:"mk"`
	} `json:"kdf"`
	AEAD []struct {
		MK          hexBytes `json:"mk"`
		AD          hexBytes `json:"ad"`
		N           uint32   `json:"n"`
		PN          uint32   `json:"pn"`
		DHPub       hexBytes `json:"dh_pub"`
		Plaintext   hexBytes `json:"plaintext"`
		AuthMessage hexBytes `json:"auth_message"`
	} `json:"aead"`
	Payload struct {
		Plaintext        hexBytes `json:"plaintext"`
		Ciphertext       hexBytes `json:"ciphertext"`
		KeyMaterial      hexBytes `json:"key_material"`
		EmptyKeyMaterial hexBytes `json:"empty_key_material"`
	} `json:"payload"`
	Proto struct {
		DHPub       hexBytes `json:"dh_pub"`
		Ciphertext  hexBytes `json:"ciphertext"`
		MAC         hexBytes `json:"mac"`
		IK          hexBytes `json:"ik"`
		EK          hexBytes `json:"ek"`
		HeaderOnly  hexBytes `json:"header_only"`
		Message     hexBytes `json:"message"`
		AuthMessage hexBytes `json:"auth_message"`
		KeyExchange hexBytes `json:"key_exchange"`
	} `json:"proto"`
	Transcript struct {
		BobSeed     hexBytes   `json:"bob_seed"`
		BobSPKID    uint32     `json:"bob_spk_id"`
		BobSPK      hexBytes   `json:"bob_spk"`
		BobPKID     uint32     `json:"bob_pk_id"`
		BobPK       hexBytes   `json:"bob_pk"`
		AliceIK     hexBytes   `json:"alice_ik"`
		KeyExchange hexBytes   `json:"key_exchange"`
		Messages    []hexBytes `json:"messages"`
		KeyMaterial []hexBytes `json:"key_material"`
	} `json:"transcript"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
