"""P2MR script trees of a Hashstone channel (leaf version 0xc2, OP_CHECKSIG with SHRINCS keys).

Under Hashstone (BIP 360 P2MR + bip-tapscript-c2, SHRINCSnet since 2026-12-23), P2MR leaves of
version 0xc2 run BIP 342 tapscript at every tree depth, including single-leaf trees (m = 0,
1-byte control block 0xc3). OP_CHECKSIG* pick the scheme by key length: keys here are bare
48-byte SHRINCS public keys (key_version 0x03, context b"bitcoin/tapscript"), and stack
elements may be up to 6000 bytes (5778 standard), enough for a stateless SHRINCS signature.

These are the scripts of SHRINCSnet's former Hashcover proposal (0xc0 leaves, OP_CHECKSHRINCS*),
moved to Hashstone's 0xc2 leaves and OP_CHECKSIG*. Single-leaf outputs (funding, to_remote, and
the node's P2MR wallet) have no elliptic-curve spend path.

Revocation still uses a hashlock plus a static counterparty revocation key, because
SHRINCS keys cannot be tweaked."""
from .fw import (
    LEAF_VERSION_TAPSCRIPT_C2,
    CScript,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    OP_SIZE,
    p2mr_construct,
)


def tree(leaves):
    """A Hashstone P2MR tree of 0xc2 tapscript leaves (single-leaf trees allowed)."""
    info = p2mr_construct(leaves)
    assert len(info.leaves) >= 1
    for leaf in info.leaves.values():
        assert leaf.version == LEAF_VERSION_TAPSCRIPT_C2
    return info


def multisig2(k1, k2):
    return CScript([k1, OP_CHECKSIGVERIFY, k2, OP_CHECKSIG])


def funding_tree(pqc_a, pqc_b):
    """Single-leaf 2-of-2 SHRINCS funding output. Parties are ordered by key."""
    if pqc_b < pqc_a:
        pqc_a, pqc_b = pqc_b, pqc_a
    return tree([
        ("pqc", multisig2(pqc_a, pqc_b), LEAF_VERSION_TAPSCRIPT_C2),
    ])


def funding_order(pqc_local, pqc_remote):
    """True if the local key is the first key of the funding script."""
    return pqc_local < pqc_remote


def revoke_leaf(revocation_hash, revocation_key):
    return ("revoke", CScript([OP_SHA256, revocation_hash, OP_EQUALVERIFY, revocation_key, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2)


def to_local_tree(delayed_key, delay, revocation_hash, revocation_key):
    """The holder's balance after `delay` blocks, or the counterparty's at once
    with the holder's per-commitment secret. Also the output of HTLC transactions."""
    return tree([
        ("delayed", CScript([delay, OP_CHECKSEQUENCEVERIFY, OP_DROP, delayed_key, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2),
        revoke_leaf(revocation_hash, revocation_key),
    ])


def to_remote_tree(payment_key):
    """Single-leaf SHRINCS output paying the counterparty."""
    return tree([
        ("pqc", CScript([payment_key, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2),
    ])


def offered_htlc_tree(payment_hash, holder_htlc, remote_htlc, revocation_hash, revocation_key):
    """An HTLC the holder offered: the counterparty takes it with the preimage, or
    the holder takes it back through an HTLC-timeout transaction both signed."""
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY, remote_htlc, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2),
        [("timeout", multisig2(holder_htlc, remote_htlc), LEAF_VERSION_TAPSCRIPT_C2),
         revoke_leaf(revocation_hash, revocation_key)],
    ])


def received_htlc_tree(payment_hash, cltv_expiry, holder_htlc, remote_htlc, revocation_hash, revocation_key):
    """An HTLC offered to the holder: the holder takes it with the preimage through
    an HTLC-success transaction both signed, or the counterparty takes it back
    after cltv_expiry."""
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY,
                             holder_htlc, OP_CHECKSIGVERIFY, remote_htlc, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2),
        [("timeout", CScript([cltv_expiry, OP_CHECKLOCKTIMEVERIFY, OP_DROP, remote_htlc, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2),
         revoke_leaf(revocation_hash, revocation_key)],
    ])
