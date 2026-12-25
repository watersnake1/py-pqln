"""Minimal BIP 327 MuSig2 implementation over test_framework.crypto.secp256k1.

Used by `--proposal hashstone-musig2` to aggregate the 2-of-2 secp256k1 side of
Hashstone hybrid funding and HTLC leaves into a single 32-byte x-only public key
and a single 64-byte BIP 340 Schnorr signature."""
import hashlib
import secrets

from .fw import (
    FAST_G,
    GE,
    ORDER,
    TaggedHash,
    verify_schnorr,
)


def _int_from_bytes(b):
    return int.from_bytes(b, "big")


def _bytes_from_int(x):
    return (x % ORDER).to_bytes(32, "big")


def _point_from_priv(seckey):
    d = _int_from_bytes(seckey)
    assert 1 <= d < ORDER
    return FAST_G.mul(d)


def compressed_pubkey(seckey):
    """33-byte SEC1 compressed public key for a 32-byte secret key."""
    return _point_from_priv(seckey).to_bytes_compressed()


def _has_even_y(P):
    return P.to_bytes_compressed()[0] == 2


def _neg(P):
    return -P


def _key_agg_list_hash(pubkeys):
    return TaggedHash("KeyAgg list", b"".join(pubkeys))


def _second_unique_key(pubkeys):
    first = pubkeys[0]
    for pk in pubkeys[1:]:
        if pk != first:
            return pk
    return b""


def _key_agg_coef(L, pk, pk2):
    if pk == pk2:
        return 1
    return _int_from_bytes(TaggedHash("KeyAgg coefficient", L + pk)) % ORDER


def key_agg(pubkeys):
    """BIP 327 KeyAgg over a list of 33-byte compressed pubkeys (preserves order).

    Returns (agg_xonly_32, ctx) where ctx holds Q, gacc=1, and per-key metadata."""
    assert len(pubkeys) >= 2 and all(len(pk) == 33 for pk in pubkeys)
    L = _key_agg_list_hash(pubkeys)
    pk2 = _second_unique_key(pubkeys)
    Q = None
    coefs = {}
    for pk in pubkeys:
        P = GE.from_bytes(pk)
        assert P is not None, "invalid pubkey"
        a = _key_agg_coef(L, pk, pk2)
        coefs[pk] = a
        term = GE.mul((a, P))
        Q = term if Q is None else Q + term
    assert Q is not None and not Q.infinity
    return Q.to_bytes_xonly(), {"Q": Q, "pubkeys": list(pubkeys), "L": L, "pk2": pk2, "coefs": coefs}


def nonce_gen(seckey, pubkey_33, agg_xonly_32, msg=b"", extra_in=b""):
    """BIP 327 NonceGen. Returns (secnonce_bytes_97, pubnonce_bytes_66).

    Never reuse a secnonce across two signing sessions."""
    rand = secrets.token_bytes(32)
    h_aux = TaggedHash("MuSig/aux", rand)
    sk_int = _int_from_bytes(seckey)
    masked = (sk_int ^ _int_from_bytes(h_aux)).to_bytes(32, "big")
    msg_part = b"\x01" + len(msg).to_bytes(8, "big") + msg if msg else b"\x00"
    common = (masked + bytes([len(pubkey_33)]) + pubkey_33
              + bytes([len(agg_xonly_32)]) + agg_xonly_32
              + msg_part + len(extra_in).to_bytes(4, "big") + extra_in)
    k1 = _int_from_bytes(TaggedHash("MuSig/nonce", common + b"\x00")) % ORDER
    k2 = _int_from_bytes(TaggedHash("MuSig/nonce", common + b"\x01")) % ORDER
    assert k1 != 0 and k2 != 0
    R1 = FAST_G.mul(k1).to_bytes_compressed()
    R2 = FAST_G.mul(k2).to_bytes_compressed()
    secnonce = _bytes_from_int(k1) + _bytes_from_int(k2) + pubkey_33
    pubnonce = R1 + R2
    return secnonce, pubnonce


def nonce_agg(pubnonces):
    """BIP 327 NonceAgg over a list of 66-byte pubnonces -> 66-byte aggnonce."""
    assert len(pubnonces) >= 2 and all(len(n) == 66 for n in pubnonces)
    R1 = R2 = None
    for pn in pubnonces:
        p1 = GE.from_bytes(pn[:33])
        p2 = GE.from_bytes(pn[33:])
        assert p1 is not None and p2 is not None
        R1 = p1 if R1 is None else R1 + p1
        R2 = p2 if R2 is None else R2 + p2
    b1 = bytes(33) if R1.infinity else R1.to_bytes_compressed()
    b2 = bytes(33) if R2.infinity else R2.to_bytes_compressed()
    return b1 + b2


def _session_values(aggnonce, ctx, msg):
    Q = ctx["Q"]
    qx = Q.to_bytes_xonly()
    b = _int_from_bytes(TaggedHash("MuSig/noncecoef", aggnonce + qx + msg)) % ORDER
    R1 = GE() if aggnonce[:33] == bytes(33) else GE.from_bytes(aggnonce[:33])
    R2 = GE() if aggnonce[33:] == bytes(33) else GE.from_bytes(aggnonce[33:])
    assert R1 is not None and R2 is not None
    R = R1 + GE.mul((b, R2))
    if R.infinity:
        R = FAST_G.mul(1)
    e = _int_from_bytes(TaggedHash("BIP0340/challenge", R.to_bytes_xonly() + qx + msg)) % ORDER
    return Q, R, b, e


def sign(secnonce, seckey, aggnonce, ctx, msg):
    """BIP 327 Sign. Returns 32-byte partial signature."""
    assert len(secnonce) == 97 and len(seckey) == 32 and len(aggnonce) == 66
    Q, R, b, e = _session_values(aggnonce, ctx, msg)
    k1 = _int_from_bytes(secnonce[:32])
    k2 = _int_from_bytes(secnonce[32:64])
    pk = secnonce[64:]
    assert pk == compressed_pubkey(seckey)
    if not _has_even_y(R):
        k1 = (ORDER - k1) % ORDER
        k2 = (ORDER - k2) % ORDER
    d = _int_from_bytes(seckey)
    if not _has_even_y(Q):
        d = (ORDER - d) % ORDER
    a = ctx["coefs"][pk]
    s = (k1 + b * k2 + e * a * d) % ORDER
    return _bytes_from_int(s)


def partial_sig_verify(psig, pubnonce, pubkey_33, aggnonce, ctx, msg):
    """BIP 327 PartialSigVerify."""
    if len(psig) != 32 or len(pubnonce) != 66 or len(pubkey_33) != 33 or len(aggnonce) != 66:
        return False
    s = _int_from_bytes(psig)
    if s >= ORDER:
        return False
    Q, R, b, e = _session_values(aggnonce, ctx, msg)
    R1 = GE.from_bytes(pubnonce[:33])
    R2 = GE.from_bytes(pubnonce[33:])
    P = GE.from_bytes(pubkey_33)
    if R1 is None or R2 is None or P is None:
        return False
    Re = R1 + GE.mul((b, R2))
    if not _has_even_y(R):
        Re = _neg(Re)
    a = ctx["coefs"][pubkey_33]
    g = 1 if _has_even_y(Q) else (ORDER - 1)
    lhs = FAST_G.mul(s)
    rhs = Re + GE.mul(((e * a * g) % ORDER, P))
    return (lhs + _neg(rhs)).infinity


def partial_sig_agg(psigs, aggnonce, ctx, msg):
    """BIP 327 PartialSigAgg -> 64-byte BIP 340 Schnorr signature."""
    Q, R, _, _ = _session_values(aggnonce, ctx, msg)
    s = sum(_int_from_bytes(p) for p in psigs) % ORDER
    sig = R.to_bytes_xonly() + _bytes_from_int(s)
    assert verify_schnorr(Q.to_bytes_xonly(), sig, msg), "aggregated MuSig2 signature failed BIP 340 verify"
    return sig
