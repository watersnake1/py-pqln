"""P2MR script trees of a Hashstone MuSig2 + SHRINCS hybrid channel (leaf version 0xc2).

- 2-of-2 leaves (funding, offered HTLC timeout, received HTLC success):
  `<agg_secp_32> OP_CHECKSIGVERIFY <k1_shrincs_48> OP_CHECKSIGVERIFY <k2_shrincs_48> OP_CHECKSIG`
  where `agg_secp_32` is the BIP 327 MuSig2 aggregated x-only key of the two 33-byte
  compressed secp256k1 keys. Witness (bottom to top): `[k2_shrincs, k1_shrincs, musig2_sig_64]`.
  Saves 25 vB on every 2-of-2 spend vs. two separate secp256k1 signatures.
- 1-of-1 leaves (to_local, to_remote, single-signer HTLC paths):
  `<secp_32> OP_CHECKSIGVERIFY <shrincs_48> OP_CHECKSIG`
  Witness (bottom to top): `[shrincs_sig, secp_sig_64]`.

Single-leaf 0xc2 trees (1-byte control block 0xc3) are used for funding, to_remote,
and the node's P2MR wallet."""
from . import musig2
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
    info = p2mr_construct(leaves)
    assert len(info.leaves) >= 1
    for leaf in info.leaves.values():
        assert leaf.version == LEAF_VERSION_TAPSCRIPT_C2
    return info


def xonly(pk33):
    assert len(pk33) == 33
    return pk33[1:]


def check1_ops(secp33, shrincs_pk):
    return [xonly(secp33), OP_CHECKSIGVERIFY, shrincs_pk, OP_CHECKSIG]


def multisig2_ops(s1_33, k1, s2_33, k2):
    agg_xonly, _ = musig2.key_agg([s1_33, s2_33])
    return [agg_xonly, OP_CHECKSIGVERIFY, k1, OP_CHECKSIGVERIFY, k2, OP_CHECKSIG]


def funding_tree(pqc_a, pqc_b, secp_a, secp_b):
    """Single-leaf 2-of-2 MuSig2 + SHRINCS funding output. Ordered by SHRINCS key."""
    if pqc_b < pqc_a:
        pqc_a, pqc_b = pqc_b, pqc_a
        secp_a, secp_b = secp_b, secp_a
    return tree([
        ("pqc", CScript(multisig2_ops(secp_a, pqc_a, secp_b, pqc_b)), LEAF_VERSION_TAPSCRIPT_C2),
    ])


def funding_order(pqc_local, pqc_remote):
    return pqc_local < pqc_remote


def revoke_leaf(revocation_hash, revocation_key, revocation_secp33):
    return ("revoke", CScript([OP_SHA256, revocation_hash, OP_EQUALVERIFY]
                              + check1_ops(revocation_secp33, revocation_key)), LEAF_VERSION_TAPSCRIPT_C2)


def to_local_tree(delayed_key, delayed_secp33, delay, revocation_hash, revocation_key, revocation_secp33):
    return tree([
        ("delayed", CScript([delay, OP_CHECKSEQUENCEVERIFY, OP_DROP]
                            + check1_ops(delayed_secp33, delayed_key)), LEAF_VERSION_TAPSCRIPT_C2),
        revoke_leaf(revocation_hash, revocation_key, revocation_secp33),
    ])


def to_remote_tree(payment_key, payment_secp33):
    return tree([
        ("pqc", CScript(check1_ops(payment_secp33, payment_key)), LEAF_VERSION_TAPSCRIPT_C2),
    ])


def offered_htlc_tree(payment_hash, holder_htlc, holder_htlc_secp33, remote_htlc, remote_htlc_secp33,
                      revocation_hash, revocation_key, revocation_secp33):
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY]
                            + check1_ops(remote_htlc_secp33, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
        [("timeout", CScript(multisig2_ops(holder_htlc_secp33, holder_htlc, remote_htlc_secp33, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
         revoke_leaf(revocation_hash, revocation_key, revocation_secp33)],
    ])


def received_htlc_tree(payment_hash, cltv_expiry, holder_htlc, holder_htlc_secp33, remote_htlc, remote_htlc_secp33,
                       revocation_hash, revocation_key, revocation_secp33):
    return tree([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, payment_hash, OP_EQUALVERIFY]
                            + multisig2_ops(holder_htlc_secp33, holder_htlc, remote_htlc_secp33, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
        [("timeout", CScript([cltv_expiry, OP_CHECKLOCKTIMEVERIFY, OP_DROP]
                             + check1_ops(remote_htlc_secp33, remote_htlc)), LEAF_VERSION_TAPSCRIPT_C2),
         revoke_leaf(revocation_hash, revocation_key, revocation_secp33)],
    ])
