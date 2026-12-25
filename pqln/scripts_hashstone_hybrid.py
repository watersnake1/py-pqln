"""P2MR script trees of a Hashstone SHRINCS + secp256k1 hybrid channel (leaf version 0xc2).

Every spend requires BOTH a BIP 340 secp256k1 Schnorr signature (OP_CHECKSIGVERIFY,
key_version 0x00) AND a SHRINCS signature (OP_CHECKSIG / OP_CHECKSIGVERIFY,
key_version 0x03, context "bitcoin/tapscript"), inside BIP 342 tapscript P2MR leaves
(version 0xc2).

- 1-of-1 leaf: `<secp_32> OP_CHECKSIGVERIFY <shrincs_48> OP_CHECKSIG`
  Witness stack (bottom to top): `[shrincs_sig_660, secp_sig_64]`
- 2-of-2 leaf: `<s1> OP_CHECKSIGVERIFY <s2> OP_CHECKSIGVERIFY <k1> OP_CHECKSIGVERIFY <k2> OP_CHECKSIG`
  Witness stack (bottom to top): `[k2_sig_660, k1_sig_660, s2_sig_64, s1_sig_64]`

Single-leaf 0xc2 trees (1-byte control block 0xc3) are used for funding, to_remote,
and the node's P2MR wallet. Forging any spend requires breaking both SHRINCS and
secp256k1, with no P-521 overhead and no ECC-only fallback leaf."""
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


def check1_ops(secp_pk, shrincs_pk):
    return [secp_pk, OP_CHECKSIGVERIFY, shrincs_pk, OP_CHECKSIG]


def multisig2_ops(s1, k1, s2, k2):
    return [s1, OP_CHECKSIGVERIFY, s2, OP_CHECKSIGVERIFY, k1, OP_CHECKSIGVERIFY, k2, OP_CHECKSIG]


def funding_tree(pqc_a, pqc_b, secp_a, secp_b):
    """Single-leaf 2-of-2 SHRINCS + secp256k1 funding output. Ordered by SHRINCS key."""
    if pqc_b < pqc_a:
        pqc_a, pqc_b = pqc_b, pqc_a
        secp_a, secp_b = secp_b, secp_a
    return tree([
        ("pqc", CScript(multisig2_ops(secp_a, pqc_a, secp_b, pqc_b)), LEAF_VERSION_TAPSCRIPT_C2),
    ])


def funding_order(pqc_local, pqc_remote):
    """True if the local key is the first key of the funding script."""
    return pqc_local < pqc_remote


def revoke_leaf(revocation_hash, revocation_key, revocation_secp):
    return ("revoke", CScript([OP_SHA256, revocation_hash, OP_EQUALVERIFY]
                              + check1_ops(revocation_secp, revocation_key)), LEAF_VERSION_TAPSCRIPT_C2)


def to_local_tree(delayed_key, delayed_secp, delay, revocation_hash, revocation_key, revocation_secp):
    """The holder's balance after `delay` blocks, or the counterparty's at once
    with the holder's per-commitment secret. Also the output of HTLC transactions."""
    return tree([
        ("delayed", CScript([delay, OP_CHECKSEQUENCEVERIFY, OP_DROP]
                            + check1_ops(delayed_secp, delayed_key)), LEAF_VERSION_TAPSCRIPT_C2),
        revoke_leaf(revocation_hash, revocation_key, revocation_secp),
    ])


def to_remote_tree(payment_key, payment_secp):
    """Single-leaf SHRINCS + secp256k1 output paying the counterparty."""
    return tree([
        ("pqc", CScript(check1_ops(payment_secp, payment_key)), LEAF_VERSION_TAPSCRIPT_C2),
    ])


def offered_htlc_tree(payment_hash, holder_htlc, holder_htlc_secp, remote_htlc, remote_htlc_secp,
                      revocation_hash, revocation_key, revocation_secp):
    """An HTLC the holder offered: the counterparty takes it with the preimage, or
    the holder takes it back through an HTLC-timeout transaction both signed."""
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY]
                            + check1_ops(remote_htlc_secp, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
        [("timeout", CScript(multisig2_ops(holder_htlc_secp, holder_htlc, remote_htlc_secp, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
         revoke_leaf(revocation_hash, revocation_key, revocation_secp)],
    ])


def received_htlc_tree(payment_hash, cltv_expiry, holder_htlc, holder_htlc_secp, remote_htlc, remote_htlc_secp,
                       revocation_hash, revocation_key, revocation_secp):
    """An HTLC offered to the holder: the holder takes it with the preimage through
    an HTLC-success transaction both signed, or the counterparty takes it back
    after cltv_expiry."""
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY]
                            + multisig2_ops(holder_htlc_secp, holder_htlc, remote_htlc_secp, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
        [("timeout", CScript([cltv_expiry, OP_CHECKLOCKTIMEVERIFY, OP_DROP]
                             + check1_ops(remote_htlc_secp, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
         revoke_leaf(revocation_hash, revocation_key, revocation_secp)],
    ])
