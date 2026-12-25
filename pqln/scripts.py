"""P2MR script trees of a Dual-Leaf P2MR channel (leaf versions 0xc2 and 0xc4).

Every tree here has two leaves or more: a P2MR tree of one leaf of version 0xc2
or 0xc4 is valid to spend without running its script, so anyone could take it.
`tree()` refuses to build one. (For Hashstone 0xc2 tapscript leaves, see
`scripts_hashstone.py`.)

Keys in PQC leaves (0xc2) are 49-byte SHRINCS keys. SHRINCS keys cannot be
tweaked, so revocation does not use BOLT 3 revocation keys: a revocable output has
a leaf that takes the preimage of the holder's revocation hash for that commitment
(SHA-256 of the per-commitment secret) and a signature of the counterparty's
revocation key."""
from .fw import (
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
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
    """A P2MR tree from (name, script, version) leaves, nested as taproot_construct takes."""
    info = p2mr_construct(leaves)
    assert len(info.leaves) >= 2, "a P2MR tree of one leaf is anyone-can-spend"
    for leaf in info.leaves.values():
        assert len(leaf.merklebranch) >= 32
        assert leaf.version in (LEAF_VERSION_PQC, LEAF_VERSION_ECC)
    return info


def multisig2(k1, k2):
    return CScript([k1, OP_CHECKSIGVERIFY, k2, OP_CHECKSIG])


def funding_tree(pqc_a, pqc_b, ecc_a, ecc_b):
    """2-of-2: a SHRINCS leaf for commitments and closing, and a P-521 leaf for a
    cheaper cooperative close while the Tripwire is not tripped. Parties are
    ordered by their SHRINCS funding key."""
    if pqc_b < pqc_a:
        pqc_a, pqc_b, ecc_a, ecc_b = pqc_b, pqc_a, ecc_b, ecc_a
    return tree([
        ("pqc", multisig2(pqc_a, pqc_b), LEAF_VERSION_PQC),
        ("ecc", multisig2(ecc_a, ecc_b), LEAF_VERSION_ECC),
    ])


def funding_order(pqc_local, pqc_remote):
    """True if the local key is the first key of the funding scripts."""
    return pqc_local < pqc_remote


def revoke_leaf(revocation_hash, revocation_key):
    return ("revoke", CScript([OP_SHA256, revocation_hash, OP_EQUALVERIFY, revocation_key, OP_CHECKSIG]), LEAF_VERSION_PQC)


def to_local_tree(delayed_key, delay, revocation_hash, revocation_key):
    """The holder's balance after `delay` blocks, or the counterparty's at once
    with the holder's per-commitment secret. Also the output of HTLC transactions."""
    return tree([
        ("delayed", CScript([delay, OP_CHECKSEQUENCEVERIFY, OP_DROP, delayed_key, OP_CHECKSIG]), LEAF_VERSION_PQC),
        revoke_leaf(revocation_hash, revocation_key),
    ])


def to_remote_tree(payment_key, payment_ecc_key):
    return tree([
        ("pqc", CScript([payment_key, OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("ecc", CScript([payment_ecc_key, OP_CHECKSIG]), LEAF_VERSION_ECC),
    ])


def offered_htlc_tree(payment_hash, holder_htlc, remote_htlc, revocation_hash, revocation_key):
    """An HTLC the holder offered: the counterparty takes it with the preimage, or
    the holder takes it back through an HTLC-timeout transaction both signed."""
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY, remote_htlc, OP_CHECKSIG]), LEAF_VERSION_PQC),
        [("timeout", multisig2(holder_htlc, remote_htlc), LEAF_VERSION_PQC),
         revoke_leaf(revocation_hash, revocation_key)],
    ])


def received_htlc_tree(payment_hash, cltv_expiry, holder_htlc, remote_htlc, revocation_hash, revocation_key):
    """An HTLC offered to the holder: the holder takes it with the preimage through
    an HTLC-success transaction both signed, or the counterparty takes it back
    after cltv_expiry."""
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY,
                             holder_htlc, OP_CHECKSIGVERIFY, remote_htlc, OP_CHECKSIG]), LEAF_VERSION_PQC),
        [("timeout", CScript([cltv_expiry, OP_CHECKLOCKTIMEVERIFY, OP_DROP, remote_htlc, OP_CHECKSIG]), LEAF_VERSION_PQC),
         revoke_leaf(revocation_hash, revocation_key)],
    ])
