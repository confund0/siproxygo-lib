# gen_vectors_axolotl.py writes OMEMO 0.3 (eu.siacs.conversations.axolotl) test
# vectors as JSON: XEdDSA signatures with the sign bit in sig[63], X3DH, root,
# message chain and message key KDFs, WhisperMessage and PreKeyWhisperMessage
# bytes, a Double Ratchet transcript (Alice -> Bob, Bob's reply) with fixed
# ratchet keys and AES-128-GCM payloads. It uses python oldmemo (AGPL: run only,
# nothing is copied from it) and its MIT stack (xeddsa, x3dh, doubleratchet)
# with fixed inputs. make test never runs it. Run it from the repo root:
#
#   python3 internal/omemo/testdata/gen_vectors_axolotl.py > internal/omemo/testdata/vectors_axolotl.json

import asyncio
import base64
import hashlib
import json
import xml.etree.ElementTree as ET

import x3dh
import x3dh.base_state
import xeddsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from doubleratchet.recommended import HashFunction, diffie_hellman_ratchet_curve25519
from doubleratchet.recommended.crypto_provider_impl import CryptoProviderImpl
from oldmemo import etree
from oldmemo.oldmemo import (
    AEADImpl,
    ContentImpl,
    DoubleRatchetImpl,
    EncryptedKeyMaterialImpl,
    KeyExchangeImpl,
    MessageChainKDFImpl,
    Oldmemo,
    PlainKeyMaterialImpl,
    RootChainKDFImpl,
    StateImpl,
)
from oldmemo.oldmemo_pb2 import OMEMOMessage
from x3dh.models import (
    BaseStateModel,
    IdentityKeyPairModel,
    SignedPreKeyPairModel,
)
from x3dh.types import SecretType


def fixed(label):
    """32 fixed bytes for a label."""
    return hashlib.sha256(label.encode("ascii")).digest()


def enc(pub):
    """A Curve25519 public key in the 0.3 wire form: 0x05 || key."""
    return StateImpl.serialize_public_key(pub)


def seed_with_sign(bit):
    """The first fixed seed whose Ed25519 public key has the given sign bit."""
    i = 0
    while True:
        seed = fixed("ax ik seed %d" % i)
        if xeddsa.seed_to_ed25519_pub(seed)[31] >> 7 == bit:
            return seed
        i += 1


def with_sign_bit(sig, ed_pub):
    """sig with the sign bit of ed_pub in sig[63], as libsignal writes it."""
    b = bytearray(sig)
    b[63] |= ed_pub[31] & 0x80
    return bytes(b)


def oldmemo_verifies(curve_ik, spk_pub, sig):
    """Parses a bundle with oldmemo etree and checks the signature as x3dh does."""
    ns = etree.NS
    bundle = ET.Element(ns + "bundle")
    spk = ET.SubElement(bundle, ns + "signedPreKeyPublic", attrib={"signedPreKeyId": "1"})
    spk.text = base64.b64encode(enc(spk_pub)).decode("ascii")
    ET.SubElement(bundle, ns + "signedPreKeySignature").text = base64.b64encode(sig).decode("ascii")
    ET.SubElement(bundle, ns + "identityKey").text = base64.b64encode(enc(curve_ik)).decode("ascii")
    pks = ET.SubElement(bundle, ns + "prekeys")
    pk = ET.SubElement(pks, ns + "preKeyPublic", attrib={"preKeyId": "1"})
    pk.text = base64.b64encode(enc(xeddsa.priv_to_curve25519_pub(fixed("ax bundle pk")))).decode("ascii")
    b = etree.parse_bundle(bundle, "bob@example.org", 1).bundle
    return xeddsa.ed25519_verify(b.signed_pre_key_sig, b.identity_key, enc(b.signed_pre_key))


def xeddsa_vectors():
    out = []
    for bit in (0, 1):
        seed = seed_with_sign(bit)
        ed_pub = xeddsa.seed_to_ed25519_pub(seed)
        priv = xeddsa.seed_to_priv(seed)
        curve = xeddsa.ed25519_pub_to_curve25519_pub(ed_pub)
        spk_pub = xeddsa.priv_to_curve25519_pub(fixed("ax spk %d" % bit))
        msg = enc(spk_pub)
        # Ours: deterministic Ed25519 by the seed, sign bit in sig[63].
        ours = with_sign_bit(xeddsa.ed25519_seed_sign(seed, msg), ed_pub)
        # libsignal curve25519_sign: random nonce, sign bit in sig[63].
        libsignal = with_sign_bit(xeddsa.ed25519_priv_sign(priv, msg, fixed("ax nonce a %d" % bit) * 2), ed_pub)
        # XEdDSA: the key forced to sign bit 0, sig[63] bit 0.
        forced = xeddsa.priv_force_sign(priv, False)
        xsig = xeddsa.ed25519_priv_sign(forced, msg, fixed("ax nonce b %d" % bit) * 2)
        assert xsig[63] & 0x80 == 0
        for sig in (ours, libsignal, xsig):
            assert oldmemo_verifies(curve, spk_pub, sig)
        out.append({
            "seed": seed.hex(),
            "sign_bit": bit,
            "curve_pub": curve.hex(),
            "msg": msg.hex(),
            "sig": ours.hex(),
            "libsignal_sig": libsignal.hex(),
            "xeddsa_sig": xsig.hex(),
        })
    return out


def state(seed, spk_priv, pk_privs):
    spk_pub = xeddsa.priv_to_curve25519_pub(spk_priv)
    model = BaseStateModel(
        identity_key=IdentityKeyPairModel(secret=seed, secret_type=SecretType.SEED),
        signed_pre_key=SignedPreKeyPairModel(
            priv=spk_priv,
            sig=xeddsa.ed25519_seed_sign(seed, enc(spk_pub)),
            timestamp=0,
        ),
        old_signed_pre_key=None,
        pre_keys=frozenset(pk_privs),
    )
    return StateImpl.from_model(model, x3dh.IdentityKeyFormat.ED_25519, x3dh.HashFunction.SHA_256, StateImpl.INFO)


async def active(alice, bundle, ek):
    """get_shared_secret_active with the ephemeral key ek."""
    token_bytes = x3dh.base_state.secrets.token_bytes
    x3dh.base_state.secrets.token_bytes = lambda n: ek
    try:
        return await alice.get_shared_secret_active(bundle)
    finally:
        x3dh.base_state.secrets.token_bytes = token_bytes


async def x3dh_vector():
    a_seed, b_seed = fixed("ax alice ik"), fixed("ax bob ik")
    b_spk, b_pk, a_ek = fixed("ax bob spk"), fixed("ax bob pk"), fixed("ax alice ek")
    alice = state(a_seed, fixed("ax alice spk"), [])
    bob = state(b_seed, b_spk, [b_pk])
    bundle = bob.bundle
    sk_a, ad_a, header = await active(alice, bundle, a_ek)
    sk_b, ad_b, _ = await bob.get_shared_secret_passive(header)
    assert sk_a == sk_b and ad_a == ad_b
    return {
        "alice_seed": a_seed.hex(),
        "alice_ek": a_ek.hex(),
        "bob_seed": b_seed.hex(),
        "bob_spk": b_spk.hex(),
        "bob_spk_sig": with_sign_bit(bundle.signed_pre_key_sig, bundle.identity_key).hex(),
        "bob_pk": b_pk.hex(),
        "sk": sk_a.hex(),
        "ad": ad_a.hex(),
    }


async def kdf_vector():
    rk, dh_out, ck = fixed("ax rk"), fixed("ax dh out"), fixed("ax ck")
    root = await RootChainKDFImpl.derive(rk, dh_out, 64)
    chain = await MessageChainKDFImpl.derive(ck, DoubleRatchetImpl.MESSAGE_CHAIN_CONSTANT, 64)
    mk = chain[32:]
    # The 80 bytes AEADImpl derives from a message key: enc 32, mac 32, iv 16.
    keys = await CryptoProviderImpl.hkdf_derive(HashFunction.SHA_256, 80, b"\x00" * 32, b"WhisperMessageKeys", mk)
    return {
        "rk": rk.hex(),
        "dh_out": dh_out.hex(),
        "new_rk": root[:32].hex(),
        "new_ck": root[32:].hex(),
        "ck": ck.hex(),
        "next_ck": chain[:32].hex(),
        "mk": mk.hex(),
        "message_keys": keys.hex(),
    }


async def proto_vector():
    mk = fixed("ax proto mk")
    ad = enc(fixed("ax proto sender")) + enc(fixed("ax proto receiver"))
    dh_pub = xeddsa.priv_to_curve25519_pub(fixed("ax proto dh"))
    km = fixed("ax proto km")
    header = OMEMOMessage(n=300, pn=4294967295, dh_pub=enc(dh_pub)).SerializeToString()
    msg = await AEADImpl.encrypt(km, mk, ad + header)
    assert await AEADImpl.decrypt(msg, mk, ad + header) == km
    ik_seed = fixed("ax proto ik")
    ek = xeddsa.priv_to_curve25519_pub(fixed("ax proto ek"))
    h = x3dh.Header(xeddsa.seed_to_ed25519_pub(ik_seed), ek, b"", b"")
    kex, _ = KeyExchangeImpl(h, 1, 2147483647).serialize(msg)
    parsed, inner = KeyExchangeImpl.parse(kex, False)
    assert inner == msg and parsed.pre_key_id == 2147483647 and parsed.signed_pre_key_id == 1
    return {
        "mk": mk.hex(),
        "ad": ad.hex(),
        "n": 300,
        "pn": 4294967295,
        "dh_pub": dh_pub.hex(),
        "key_material": km.hex(),
        "message": msg.hex(),
        "ik": xeddsa.ed25519_pub_to_curve25519_pub(h.identity_key).hex(),
        "ek": ek.hex(),
        "pk_id": 2147483647,
        "spk_id": 1,
        "key_exchange": kex.hex(),
    }


class FixedDH(diffie_hellman_ratchet_curve25519.DiffieHellmanRatchet):
    """Ratchet keys from a queue, so the vectors are fixed."""

    keys = []

    @staticmethod
    def _generate_priv():
        return FixedDH.keys.pop(0)


def ratchet_args():
    return (FixedDH, RootChainKDFImpl, MessageChainKDFImpl, DoubleRatchetImpl.MESSAGE_CHAIN_CONSTANT, 1000, 1000, AEADImpl)


def swap(ad):
    """The associated data with the identity keys swapped (sender first)."""
    return ad[33:] + ad[:33]


async def transcript_vector():
    """Alice (python) sends a key exchange and three messages to Bob, Bob answers.
    Every ratchet key is fixed."""
    b_seed, b_spk, b_pk = fixed("ax tr bob ik"), fixed("ax tr bob spk"), fixed("ax tr bob pk")
    a_ratchet, b_ratchet = fixed("ax tr alice ratchet"), fixed("ax tr bob ratchet")
    alice = state(fixed("ax tr alice ik"), fixed("ax tr alice spk"), [])
    bob = state(b_seed, b_spk, [b_pk])
    sk, ad, header = await active(alice, bob.bundle, fixed("ax tr alice ek"))
    # 32 bytes key||tag each; message 2 is a key transport (16 bytes).
    km = [fixed("ax tr km %d" % i) for i in range(4)]
    km[2] = km[2][:16]

    FixedDH.keys = [a_ratchet]
    adr, first = await DoubleRatchetImpl.encrypt_initial_message(*ratchet_args(), sk, bob.bundle.signed_pre_key, km[0], ad)
    kex, _ = KeyExchangeImpl(header, 1, 7).serialize(first.ciphertext)
    msgs = [(await adr.encrypt_message(k, ad)).ciphertext for k in km[1:]]

    # Bob parses the wire bytes as oldmemo does and decrypts in order.
    parsed, inner = KeyExchangeImpl.parse(kex, bool(header.identity_key[31] >> 7))
    sk_b, ad_b, _ = await bob.get_shared_secret_passive(header)
    assert parsed.header.identity_key == header.identity_key and sk_b == sk and ad_b == ad
    FixedDH.keys = [b_ratchet]
    first_b = EncryptedKeyMaterialImpl.parse(inner, "alice@example.org", 1).encrypted_message
    bdr, pt = await DoubleRatchetImpl.decrypt_initial_message(*ratchet_args(), sk, b_spk, first_b, ad)
    assert pt == km[0]
    for m, k in zip(msgs, km[1:]):
        em = EncryptedKeyMaterialImpl.parse(m, "alice@example.org", 1).encrypted_message
        assert await bdr.decrypt_message(em, ad) == k

    reply_km = fixed("ax tr reply km")
    reply = (await bdr.encrypt_message(reply_km, swap(ad))).ciphertext
    FixedDH.keys = [fixed("ax tr alice ratchet 2")]
    em = EncryptedKeyMaterialImpl.parse(reply, "bob@example.org", 1).encrypted_message
    assert await adr.decrypt_message(em, swap(ad)) == reply_km
    return {
        "bob_seed": b_seed.hex(),
        "bob_spk_id": 1,
        "bob_spk": b_spk.hex(),
        "bob_pk_id": 7,
        "bob_pk": b_pk.hex(),
        "bob_ratchet": b_ratchet.hex(),
        "alice_ik": xeddsa.ed25519_pub_to_curve25519_pub(header.identity_key).hex(),
        "key_exchange": kex.hex(),
        "messages": [m.hex() for m in msgs],
        "key_material": [k.hex() for k in km],
        "reply_key_material": reply_km.hex(),
        "reply": reply.hex(),
    }


async def payload_vectors():
    out = []
    plaintext = "hello axolotl".encode("ascii")
    for size in (12, 16):
        key, iv = fixed("ax payload key %d" % size)[:16], fixed("ax payload iv %d" % size)[:size]
        aes = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
        ct = aes.update(plaintext) + aes.finalize()
        tag = aes.tag
        content = ContentImpl(ct, iv)
        assert await Oldmemo.decrypt_plaintext(None, content, PlainKeyMaterialImpl(key, tag)) == plaintext
        out.append({
            "plaintext": plaintext.hex(),
            "iv": iv.hex(),
            "ciphertext": ct.hex(),
            "key_material": (key + tag).hex(),
        })
    # oldmemo itself sends a 12-byte IV and a 16-byte key.
    content, km = await Oldmemo.encrypt_plaintext(None, plaintext)
    assert len(content.initialization_vector) == 12 and len(km.key) == 16 and len(km.auth_tag) == 16
    return out


async def main():
    vectors = {
        "xeddsa": xeddsa_vectors(),
        "x3dh": await x3dh_vector(),
        "kdf": await kdf_vector(),
        "proto": await proto_vector(),
        "transcript": await transcript_vector(),
        "payload": await payload_vectors(),
    }
    print(json.dumps(vectors, indent=1))


asyncio.run(main())
