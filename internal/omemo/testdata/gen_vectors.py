# gen_vectors.py writes OMEMO 0.8 (urn:xmpp:omemo:2) test vectors as JSON:
# identity key forms, fingerprints, signatures, X3DH, root and message chain
# KDFs, message AEAD, payload crypto, protobuf bytes and a Double Ratchet
# transcript (key exchange and messages to Bob). It uses the MIT
# python-omemo stack (xeddsa, x3dh, doubleratchet, twomemo) with fixed inputs.
# make test never runs it. Run it from the repo root:
#
#   python3 internal/omemo/testdata/gen_vectors.py > internal/omemo/testdata/vectors.json

import asyncio
import hashlib
import json
import secrets

import x3dh
import x3dh.base_state
import xeddsa
from doubleratchet.recommended import diffie_hellman_ratchet_curve25519
from omemo.session_manager import SessionManager
from twomemo.twomemo import (
    AEADImpl,
    DoubleRatchetImpl,
    KeyExchangeImpl,
    MessageChainKDFImpl,
    PlainKeyMaterialImpl,
    RootChainKDFImpl,
    StateImpl,
    Twomemo,
)
from twomemo.twomemo_pb2 import (
    OMEMOAuthenticatedMessage,
    OMEMOKeyExchange,
    OMEMOMessage,
)
from x3dh.models import (
    BaseStateModel,
    IdentityKeyPairModel,
    SignedPreKeyPairModel,
)
from x3dh.types import SecretType


def fixed(label):
    """32 fixed bytes for a label."""
    return hashlib.sha256(label.encode("ascii")).digest()


def identity_vectors():
    out = []
    for i in range(4):
        seed = fixed("ik seed %d" % i)
        ed_pub = xeddsa.seed_to_ed25519_pub(seed)
        x_priv = xeddsa.seed_to_priv(seed)
        x_pub = xeddsa.ed25519_pub_to_curve25519_pub(ed_pub)
        assert xeddsa.priv_to_curve25519_pub(x_priv) == x_pub
        spk_pub = xeddsa.priv_to_curve25519_pub(fixed("spk %d" % i))
        xeddsa_sig = xeddsa.ed25519_priv_sign(x_priv, spk_pub, fixed("nonce a %d" % i) + fixed("nonce b %d" % i))
        ed_sig = xeddsa.ed25519_seed_sign(seed, spk_pub)
        assert xeddsa.ed25519_verify(xeddsa_sig, ed_pub, spk_pub)
        assert xeddsa.ed25519_verify(ed_sig, ed_pub, spk_pub)
        out.append({
            "seed": seed.hex(),
            "ed_pub": ed_pub.hex(),
            "x_priv": x_priv.hex(),
            "x_pub": x_pub.hex(),
            "fingerprint": " ".join(SessionManager.format_identity_key(ed_pub)),
            "spk_pub": spk_pub.hex(),
            "xeddsa_sig": xeddsa_sig.hex(),
            "ed25519_sig": ed_sig.hex(),
        })
    return out


def state(seed, spk_priv, pk_privs):
    spk_pub = xeddsa.priv_to_curve25519_pub(spk_priv)
    model = BaseStateModel(
        identity_key=IdentityKeyPairModel(secret=seed, secret_type=SecretType.SEED),
        signed_pre_key=SignedPreKeyPairModel(
            priv=spk_priv,
            sig=xeddsa.ed25519_seed_sign(seed, spk_pub),
            timestamp=0,
        ),
        old_signed_pre_key=None,
        pre_keys=frozenset(pk_privs),
    )
    return StateImpl.from_model(model, x3dh.IdentityKeyFormat.ED_25519, x3dh.HashFunction.SHA_256, StateImpl.INFO)


async def x3dh_vector():
    a_seed = fixed("alice ik")
    b_seed = fixed("bob ik")
    b_spk = fixed("bob spk")
    b_pk = fixed("bob pk")
    a_ek = fixed("alice ek")
    alice = state(a_seed, fixed("alice spk"), [])
    bob = state(b_seed, b_spk, [b_pk])
    bundle = bob.bundle

    token_bytes, choice = x3dh.base_state.secrets.token_bytes, x3dh.base_state.secrets.choice
    x3dh.base_state.secrets.token_bytes = lambda n: a_ek
    x3dh.base_state.secrets.choice = lambda seq: sorted(seq)[0]
    try:
        sk_a, ad_a, header = await alice.get_shared_secret_active(bundle)
    finally:
        x3dh.base_state.secrets.token_bytes, x3dh.base_state.secrets.choice = token_bytes, choice
    sk_b, ad_b, _ = await bob.get_shared_secret_passive(header)
    assert sk_a == sk_b and ad_a == ad_b
    return {
        "alice_seed": a_seed.hex(),
        "alice_ek": a_ek.hex(),
        "bob_seed": b_seed.hex(),
        "bob_spk": b_spk.hex(),
        "bob_spk_pub": bundle.signed_pre_key.hex(),
        "bob_spk_sig": bundle.signed_pre_key_sig.hex(),
        "bob_pk": b_pk.hex(),
        "bob_pk_pub": header.pre_key.hex(),
        "header_ik": header.identity_key.hex(),
        "header_ek": header.ephemeral_key.hex(),
        "sk": sk_a.hex(),
        "ad": ad_a.hex(),
    }


async def kdf_vector():
    rk = fixed("rk")
    dh_out = fixed("dh out")
    root = await RootChainKDFImpl.derive(rk, dh_out, 64)
    ck = fixed("ck")
    msg = await MessageChainKDFImpl.derive(ck, b"\x02\x01", 64)
    return {
        "rk": rk.hex(),
        "dh_out": dh_out.hex(),
        "new_rk": root[:32].hex(),
        "new_ck": root[32:].hex(),
        "ck": ck.hex(),
        "next_ck": msg[:32].hex(),
        "mk": msg[32:].hex(),
    }


async def aead_vectors():
    out = []
    for n, pn in ((0, 0), (5, 3)):
        mk = fixed("mk %d" % n)
        ad = fixed("ad a %d" % n) + fixed("ad b %d" % n)
        dh_pub = fixed("dh pub %d" % n)
        plaintext = ("key material %d" % n).encode("ascii") * 3
        header = OMEMOMessage(n=n, pn=pn, dh_pub=dh_pub).SerializeToString()
        msg = await AEADImpl.encrypt(plaintext, mk, ad + header)
        assert await AEADImpl.decrypt(msg, mk, ad + header) == plaintext
        out.append({
            "mk": mk.hex(),
            "ad": ad.hex(),
            "n": n,
            "pn": pn,
            "dh_pub": dh_pub.hex(),
            "plaintext": plaintext.hex(),
            "auth_message": msg.hex(),
        })
    return out


async def payload_vector():
    key = fixed("payload key")
    plaintext = b"<body xmlns='jabber:client'>hello</body>"
    token_bytes = secrets.token_bytes
    secrets.token_bytes = lambda n: key
    try:
        content, km = await Twomemo.encrypt_plaintext(None, plaintext)
    finally:
        secrets.token_bytes = token_bytes
    assert await Twomemo.decrypt_plaintext(None, content, km) == plaintext
    empty = PlainKeyMaterialImpl.make_empty()
    return {
        "plaintext": plaintext.hex(),
        "ciphertext": content.ciphertext.hex(),
        "key_material": (km.key + km.auth_tag).hex(),
        "empty_key_material": (empty.key + empty.auth_tag).hex(),
    }


def proto_vectors():
    dh_pub = fixed("proto dh")
    ct = b"\x01\x02\x03"
    m0 = OMEMOMessage(n=0, pn=0, dh_pub=dh_pub)
    m1 = OMEMOMessage(n=300, pn=4294967295, dh_pub=dh_pub, ciphertext=ct)
    auth = OMEMOAuthenticatedMessage(mac=fixed("mac")[:16], message=m1.SerializeToString())
    kex = OMEMOKeyExchange(pk_id=2147483647, spk_id=1, ik=fixed("proto ik"), ek=fixed("proto ek"), message=auth)
    return {
        "dh_pub": dh_pub.hex(),
        "ciphertext": ct.hex(),
        "mac": fixed("mac")[:16].hex(),
        "ik": fixed("proto ik").hex(),
        "ek": fixed("proto ek").hex(),
        "header_only": m0.SerializeToString().hex(),
        "message": m1.SerializeToString().hex(),
        "auth_message": auth.SerializeToString().hex(),
        "key_exchange": kex.SerializeToString().hex(),
    }


async def transcript_vector():
    """Alice starts a session as twomemo build_session_active does and sends a key
    exchange and three messages to Bob. The ratchet keys are random."""
    b_seed = fixed("tr bob ik")
    b_spk = fixed("tr bob spk")
    b_pk = fixed("tr bob pk")
    alice = state(fixed("tr alice ik"), fixed("tr alice spk"), [])
    bob = state(b_seed, b_spk, [b_pk])
    bundle = bob.bundle
    sk, ad, header = await alice.get_shared_secret_active(bundle)
    km = [fixed("tr km 0") + fixed("tr km 0")[:16], fixed("tr km 1") + fixed("tr km 1")[:16], b"\x00" * 32,
          fixed("tr km 3") + fixed("tr km 3")[:16]]
    dr, first = await DoubleRatchetImpl.encrypt_initial_message(
        diffie_hellman_ratchet_curve25519.DiffieHellmanRatchet,
        RootChainKDFImpl,
        MessageChainKDFImpl,
        DoubleRatchetImpl.MESSAGE_CHAIN_CONSTANT,
        1000,
        1000,
        AEADImpl,
        sk,
        bundle.signed_pre_key,
        km[0],
        ad,
    )
    kex = KeyExchangeImpl(header, 1, 7).serialize(first.ciphertext)
    msgs = [(await dr.encrypt_message(k, ad)).ciphertext for k in km[1:]]
    return {
        "bob_seed": b_seed.hex(),
        "bob_spk_id": 1,
        "bob_spk": b_spk.hex(),
        "bob_pk_id": 7,
        "bob_pk": b_pk.hex(),
        "alice_ik": header.identity_key.hex(),
        "key_exchange": kex.hex(),
        "messages": [m.hex() for m in msgs],
        "key_material": [k.hex() for k in km],
    }


async def main():
    vectors = {
        "identity": identity_vectors(),
        "x3dh": await x3dh_vector(),
        "kdf": await kdf_vector(),
        "aead": await aead_vectors(),
        "payload": await payload_vector(),
        "proto": proto_vectors(),
        "transcript": await transcript_vector(),
    }
    print(json.dumps(vectors, indent=1))


asyncio.run(main())
