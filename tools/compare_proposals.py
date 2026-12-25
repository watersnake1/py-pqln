#!/usr/bin/env python3
"""Compute exact transaction vsizes and BOLT message limits across P2MR/Taproot
post-quantum proposals and signature-scheme / curve combinations.

Every vsize is measured by constructing real Bitcoin CTransaction objects with
actual P2MR / Taproot / P2WSH scripts, control blocks, and witness stacks of the
exact signature lengths specified by the Dual-Leaf P2MR and Hashcover proposals.

Usage: python3 tools/compare_proposals.py"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pqln.fw import (  # noqa: E402
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    LEAF_VERSION_TAPSCRIPT_C2,
    COutPoint,
    CScript,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    OP_SIZE,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.script import (  # noqa: E402
    OP_0,
    OP_2,
    OP_CHECKMULTISIG,
    OP_ELSE,
    OP_ENDIF,
    OP_IF,
    taproot_construct,
)

# Deterministic dummy keys / hashes of exact consensus byte lengths.
NUMS_XONLY = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
K_SECP = NUMS_XONLY      # valid BIP 340 x-only secp256k1 point
K_SECP_COMP = b"\x02" + NUMS_XONLY  # compressed secp256k1 (P2WSH)
K_P521 = bytes(66)       # P-521 x-only
K_P521_SECP = bytes(98)  # Dual-Leaf 0xc4 hybrid (P-521 || secp256k1)
K_SHRINCS = bytes(48)    # Hashcover bare SHRINCS
K_D_01 = bytes(49)       # Dual-Leaf 0xc2 0x01 SHRINCS
K_D_03 = bytes(115)      # Dual-Leaf 0xc2 0x03 SHRINCS + P-521
K_D_07 = bytes(147)      # Dual-Leaf 0xc2 0x07 SHRINCS + P-521 + secp256k1

H32 = bytes(32)

# Signature sizes (bytes, as pushed on the witness stack).
SIG_SHRINCS_D8 = 660      # balanced depth-8 (256 stateful sigs)
SIG_SHRINCS_C0 = 548      # unbalanced counter 0
SIG_SHRINCS_C64 = 1563    # unbalanced counter 64
SIG_SHRINCS_MAX_SF = 4619 # unbalanced counter 254
SIG_SHRINCS_SL = 5777     # stateless fallback
SIG_P521 = 132            # BIP 340 over P-521 (SIGHASH_DEFAULT)
SIG_SECP = 64             # BIP 340 over secp256k1 (SIGHASH_DEFAULT)
SIG_ECDSA = 72            # DER ECDSA + sighash byte (typical upper bound)

DELAY = 6
CLTV = 500_000
BOLT_MAX_MSG = 65_535


def p2mr_spk():
    return CScript([OP_2, H32])


def p2tr_spk():
    return CScript([1, H32])


def p2wsh_spk():
    return CScript([OP_0, H32])


def p2wpkh_spk():
    return CScript([OP_0, bytes(20)])


def measure_tx(num_inputs, out_spks, witnesses):
    """Build a v2 tx with num_inputs and out_spks, attach witnesses, return vsize."""
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(i + 1, 0), nSequence=DELAY) for i in range(num_inputs)]
    tx.vout = [CTxOut(100_000, spk) for spk in out_spks]
    tx.wit.vtxinwit = []
    for stack in witnesses:
        w = CTxInWitness()
        w.scriptWitness.stack = list(stack)
        tx.wit.vtxinwit.append(w)
    return tx.get_vsize()


def p2mr_wit(stack, leaf):
    return list(stack) + [bytes(leaf.script), p2mr_control_block(leaf)]


def taproot_wit(stack, tap_info, leaf_name):
    leaf = tap_info.leaves[leaf_name]
    ctrl = bytes([leaf.version + tap_info.negflag]) + tap_info.internal_pubkey + leaf.merklebranch
    return list(stack) + [bytes(leaf.script), ctrl]


def max_htlcs_per_commit(sig_bytes_per_party):
    """Max HTLCs in a 65,535-byte BOLT commitment_signed message.

    Header overhead (channel_id 32 + num_htlcs 2 + msg type 2 = 36 B) plus
    1 funding sig + N HTLC sigs. Half per direction for symmetric worst case.
    """
    n = (BOLT_MAX_MSG - 36 - sig_bytes_per_party) // sig_bytes_per_party
    return n, n // 2


# ---------------------------------------------------------------------------
# Proposal builders
# ---------------------------------------------------------------------------

def measure_dual_leaf(key_pqc, sig_pqc, key_ecc=K_P521, sig_ecc=SIG_P521 + 1):
    """Measure Dual-Leaf P2MR (0xc2 PQC + 0xc4 ECC, always >= 2 leaves)."""
    out_spk = p2mr_spk()

    funding = p2mr_construct([
        ("pqc", CScript([key_pqc, OP_CHECKSIGVERIFY, key_pqc, OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("ecc", CScript([key_ecc, OP_CHECKSIGVERIFY, key_ecc, OP_CHECKSIG]), LEAF_VERSION_ECC),
    ])
    to_local = p2mr_construct([
        ("delayed", CScript([DELAY, OP_CHECKSEQUENCEVERIFY, OP_DROP, key_pqc, OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("revoke", CScript([OP_SHA256, H32, OP_EQUALVERIFY, key_pqc, OP_CHECKSIG]), LEAF_VERSION_PQC),
    ])
    to_remote = p2mr_construct([
        ("pqc", CScript([key_pqc, OP_CHECKSIG]), LEAF_VERSION_PQC),
        ("ecc", CScript([key_ecc, OP_CHECKSIG]), LEAF_VERSION_ECC),
    ])
    recv_htlc = p2mr_construct([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, H32, OP_EQUALVERIFY,
                             key_pqc, OP_CHECKSIGVERIFY, key_pqc, OP_CHECKSIG]), LEAF_VERSION_PQC),
        [("timeout", CScript([CLTV, OP_CHECKLOCKTIMEVERIFY, OP_DROP, key_pqc, OP_CHECKSIG]), LEAF_VERSION_PQC),
         ("revoke", CScript([OP_SHA256, H32, OP_EQUALVERIFY, key_pqc, OP_CHECKSIG]), LEAF_VERSION_PQC)],
    ])

    commit_vb = measure_tx(1, [out_spk, out_spk], [p2mr_wit([bytes(sig_pqc), bytes(sig_pqc)], funding.leaves["pqc"])])
    coop_pqc_vb = commit_vb
    coop_ecc_vb = measure_tx(1, [out_spk, out_spk], [p2mr_wit([bytes(sig_ecc), bytes(sig_ecc)], funding.leaves["ecc"])])
    splice_in_vb = measure_tx(2, [out_spk, out_spk], [
        p2mr_wit([bytes(sig_pqc), bytes(sig_pqc)], funding.leaves["pqc"]),
        p2mr_wit([bytes(sig_pqc)], to_remote.leaves["pqc"]),
    ])
    splice_in_ecc_vb = measure_tx(2, [out_spk, out_spk], [
        p2mr_wit([bytes(sig_ecc), bytes(sig_ecc)], funding.leaves["ecc"]),
        p2mr_wit([bytes(sig_ecc)], to_remote.leaves["ecc"]),
    ])
    htlc_succ_vb = measure_tx(1, [out_spk], [p2mr_wit([bytes(sig_pqc), bytes(sig_pqc), H32], recv_htlc.leaves["success"])])
    to_local_vb = measure_tx(1, [out_spk], [p2mr_wit([bytes(sig_pqc)], to_local.leaves["delayed"])])
    to_remote_pqc_vb = measure_tx(1, [out_spk], [p2mr_wit([bytes(sig_pqc)], to_remote.leaves["pqc"])])
    to_remote_ecc_vb = measure_tx(1, [out_spk], [p2mr_wit([bytes(sig_ecc)], to_remote.leaves["ecc"])])
    penalty_vb = measure_tx(2, [out_spk], [
        p2mr_wit([bytes(sig_pqc)], to_remote.leaves["pqc"]),
        p2mr_wit([bytes(sig_pqc), H32], to_local.leaves["revoke"]),
    ])
    return {
        "commit": commit_vb,
        "coop": coop_pqc_vb,
        "coop_ecc": coop_ecc_vb,
        "splice_in": splice_in_vb,
        "splice_out": coop_pqc_vb,
        "splice_in_ecc": splice_in_ecc_vb,
        "splice_out_ecc": coop_ecc_vb,
        "htlc_success": htlc_succ_vb,
        "to_local": to_local_vb,
        "to_remote": to_remote_pqc_vb,
        "to_remote_ecc": to_remote_ecc_vb,
        "penalty": penalty_vb,
    }


def measure_hashcover_p2mr(sig_shrincs=SIG_SHRINCS_D8, hybrid=None, secp_fallback_leaf=False):
    """Measure Hashcover P2MR (0xc0 tapscript, single-leaf allowed).

    hybrid:
      None          -> SHRINCS alone (OP_CHECKSIG*)
      "secp"        -> script hybrid: 1 secp256k1 + 1 SHRINCS sig per party
      "secp_musig2" -> script hybrid: 1 aggregated MuSig2 secp256k1 sig on 2-of-2 spends + 2 SHRINCS sigs
    secp_fallback_leaf:
      If True, adds a second 0xc0 secp256k1-only leaf to funding and to_remote
      (demonstrating the size vs. quantum-security trade-off).
    """
    out_spk = p2mr_spk()

    def s1():
        if hybrid is None:
            return [K_SHRINCS, OP_CHECKSIG], [bytes(sig_shrincs)]
        return [K_SECP, OP_CHECKSIGVERIFY, K_SHRINCS, OP_CHECKSIG], [bytes(sig_shrincs), bytes(SIG_SECP)]

    def s2():
        if hybrid is None:
            return [K_SHRINCS, OP_CHECKSIGVERIFY, K_SHRINCS, OP_CHECKSIG], [bytes(sig_shrincs), bytes(sig_shrincs)]
        if hybrid == "secp":
            ops = [K_SECP, OP_CHECKSIGVERIFY, K_SECP, OP_CHECKSIGVERIFY,
                   K_SHRINCS, OP_CHECKSIGVERIFY, K_SHRINCS, OP_CHECKSIG]
            return ops, [bytes(sig_shrincs), bytes(sig_shrincs), bytes(SIG_SECP), bytes(SIG_SECP)]
        if hybrid == "secp_musig2":
            ops = [K_SECP, OP_CHECKSIGVERIFY,
                   K_SHRINCS, OP_CHECKSIGVERIFY, K_SHRINCS, OP_CHECKSIG]
            return ops, [bytes(sig_shrincs), bytes(sig_shrincs), bytes(SIG_SECP)]
        raise ValueError(hybrid)

    s1_ops, s1_stack = s1()
    s2_ops, s2_stack = s2()

    funding_leaves = [("pqc", CScript(s2_ops), LEAF_VERSION_TAPSCRIPT_C2)]
    remote_leaves = [("pqc", CScript(s1_ops), LEAF_VERSION_TAPSCRIPT_C2)]
    if secp_fallback_leaf:
        funding_leaves.append(("ecc", CScript([K_SECP, OP_CHECKSIGVERIFY, K_SECP, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2))
        remote_leaves.append(("ecc", CScript([K_SECP, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_C2))

    funding = p2mr_construct(funding_leaves)
    to_remote = p2mr_construct(remote_leaves)
    to_local = p2mr_construct([
        ("delayed", CScript([DELAY, OP_CHECKSEQUENCEVERIFY, OP_DROP] + s1_ops), LEAF_VERSION_TAPSCRIPT_C2),
        ("revoke", CScript([OP_SHA256, H32, OP_EQUALVERIFY] + s1_ops), LEAF_VERSION_TAPSCRIPT_C2),
    ])
    recv_htlc = p2mr_construct([
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, H32, OP_EQUALVERIFY] + s2_ops), LEAF_VERSION_TAPSCRIPT_C2),
        [("timeout", CScript([CLTV, OP_CHECKLOCKTIMEVERIFY, OP_DROP] + s1_ops), LEAF_VERSION_TAPSCRIPT_C2),
         ("revoke", CScript([OP_SHA256, H32, OP_EQUALVERIFY] + s1_ops), LEAF_VERSION_TAPSCRIPT_C2)],
    ])

    commit_vb = measure_tx(1, [out_spk, out_spk], [p2mr_wit(s2_stack, funding.leaves["pqc"])])
    splice_in_vb = measure_tx(2, [out_spk, out_spk], [
        p2mr_wit(s2_stack, funding.leaves["pqc"]),
        p2mr_wit(s1_stack, to_remote.leaves["pqc"]),
    ])
    htlc_succ_vb = measure_tx(1, [out_spk], [p2mr_wit(s2_stack + [H32], recv_htlc.leaves["success"])])
    to_local_vb = measure_tx(1, [out_spk], [p2mr_wit(s1_stack, to_local.leaves["delayed"])])
    to_remote_vb = measure_tx(1, [out_spk], [p2mr_wit(s1_stack, to_remote.leaves["pqc"])])
    penalty_vb = measure_tx(2, [out_spk], [
        p2mr_wit(s1_stack, to_remote.leaves["pqc"]),
        p2mr_wit(s1_stack + [H32], to_local.leaves["revoke"]),
    ])
    res = {
        "commit": commit_vb,
        "coop": commit_vb,
        "splice_in": splice_in_vb,
        "splice_out": commit_vb,
        "htlc_success": htlc_succ_vb,
        "to_local": to_local_vb,
        "to_remote": to_remote_vb,
        "penalty": penalty_vb,
    }
    if secp_fallback_leaf:
        res["coop_ecc"] = measure_tx(1, [out_spk, out_spk], [p2mr_wit([bytes(SIG_SECP), bytes(SIG_SECP)], funding.leaves["ecc"])])
        res["to_remote_ecc"] = measure_tx(1, [out_spk], [p2mr_wit([bytes(SIG_SECP)], to_remote.leaves["ecc"])])
    return res


def measure_hashcover_taproot(sig_shrincs=SIG_SHRINCS_D8, hybrid=None):
    """Measure Hashcover inside Taproot (v1, NUMS internal key -> +32 B control block per input)."""
    out_spk = p2tr_spk()

    def s1():
        if hybrid is None:
            return [K_SHRINCS, OP_CHECKSIG], [bytes(sig_shrincs)]
        return [K_SECP, OP_CHECKSIGVERIFY, K_SHRINCS, OP_CHECKSIG], [bytes(sig_shrincs), bytes(SIG_SECP)]

    def s2():
        if hybrid is None:
            return [K_SHRINCS, OP_CHECKSIGVERIFY, K_SHRINCS, OP_CHECKSIG], [bytes(sig_shrincs), bytes(sig_shrincs)]
        ops = [K_SECP, OP_CHECKSIGVERIFY, K_SECP, OP_CHECKSIGVERIFY,
               K_SHRINCS, OP_CHECKSIGVERIFY, K_SHRINCS, OP_CHECKSIG]
        return ops, [bytes(sig_shrincs), bytes(sig_shrincs), bytes(SIG_SECP), bytes(SIG_SECP)]

    s1_ops, s1_stack = s1()
    s2_ops, s2_stack = s2()

    funding = taproot_construct(NUMS_XONLY, [("pqc", CScript(s2_ops))])
    to_remote = taproot_construct(NUMS_XONLY, [("pqc", CScript(s1_ops))])
    to_local = taproot_construct(NUMS_XONLY, [
        ("delayed", CScript([DELAY, OP_CHECKSEQUENCEVERIFY, OP_DROP] + s1_ops)),
        ("revoke", CScript([OP_SHA256, H32, OP_EQUALVERIFY] + s1_ops)),
    ])
    recv_htlc = taproot_construct(NUMS_XONLY, [
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, H32, OP_EQUALVERIFY] + s2_ops)),
        [("timeout", CScript([CLTV, OP_CHECKLOCKTIMEVERIFY, OP_DROP] + s1_ops)),
         ("revoke", CScript([OP_SHA256, H32, OP_EQUALVERIFY] + s1_ops))],
    ])

    commit_vb = measure_tx(1, [out_spk, out_spk], [taproot_wit(s2_stack, funding, "pqc")])
    splice_in_vb = measure_tx(2, [out_spk, out_spk], [
        taproot_wit(s2_stack, funding, "pqc"),
        taproot_wit(s1_stack, to_remote, "pqc"),
    ])
    htlc_succ_vb = measure_tx(1, [out_spk], [taproot_wit(s2_stack + [H32], recv_htlc, "success")])
    to_local_vb = measure_tx(1, [out_spk], [taproot_wit(s1_stack, to_local, "delayed")])
    to_remote_vb = measure_tx(1, [out_spk], [taproot_wit(s1_stack, to_remote, "pqc")])
    penalty_vb = measure_tx(2, [out_spk], [
        taproot_wit(s1_stack, to_remote, "pqc"),
        taproot_wit(s1_stack + [H32], to_local, "revoke"),
    ])
    return {
        "commit": commit_vb,
        "coop": commit_vb,
        "splice_in": splice_in_vb,
        "splice_out": commit_vb,
        "htlc_success": htlc_succ_vb,
        "to_local": to_local_vb,
        "to_remote": to_remote_vb,
        "penalty": penalty_vb,
    }


def measure_bolt3_p2wsh():
    """Classical BOLT 3 (P2WSH funding/to_local/HTLC, P2WPKH to_remote, secp256k1 ECDSA)."""
    funding_script = CScript([OP_2, K_SECP_COMP, K_SECP_COMP, OP_2, OP_CHECKMULTISIG])
    to_local_script = CScript([
        OP_IF, K_SECP_COMP, OP_ELSE, DELAY, OP_CHECKSEQUENCEVERIFY, OP_DROP, K_SECP_COMP, OP_ENDIF, OP_CHECKSIG,
    ])
    # BOLT 3 received HTLC witnessScript (~139 bytes).
    htlc_script = CScript([
        OP_IF, K_SECP_COMP, OP_CHECKSIG,
        OP_ELSE, OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, H32, OP_EQUALVERIFY,
        OP_2, K_SECP_COMP, K_SECP_COMP, OP_2, OP_CHECKMULTISIG, OP_ENDIF,
    ])
    commit_vb = measure_tx(1, [p2wsh_spk(), p2wpkh_spk()], [[b"", bytes(SIG_ECDSA), bytes(SIG_ECDSA), bytes(funding_script)]])
    coop_vb = measure_tx(1, [p2wpkh_spk(), p2wpkh_spk()], [[b"", bytes(SIG_ECDSA), bytes(SIG_ECDSA), bytes(funding_script)]])
    splice_in_vb = measure_tx(2, [p2wsh_spk(), p2wpkh_spk()], [
        [b"", bytes(SIG_ECDSA), bytes(SIG_ECDSA), bytes(funding_script)],
        [bytes(SIG_ECDSA), K_SECP_COMP],
    ])
    htlc_succ_vb = measure_tx(1, [p2wsh_spk()], [[b"", bytes(SIG_ECDSA), bytes(SIG_ECDSA), H32, bytes(htlc_script)]])
    to_local_vb = measure_tx(1, [p2wpkh_spk()], [[bytes(SIG_ECDSA), b"", bytes(to_local_script)]])
    to_remote_vb = measure_tx(1, [p2wpkh_spk()], [[bytes(SIG_ECDSA), K_SECP_COMP]])
    penalty_vb = measure_tx(2, [p2wpkh_spk()], [
        [bytes(SIG_ECDSA), K_SECP_COMP],
        [bytes(SIG_ECDSA), b"\x01", bytes(to_local_script)],
    ])
    return {
        "commit": commit_vb,
        "coop": coop_vb,
        "splice_in": splice_in_vb,
        "splice_out": commit_vb,
        "htlc_success": htlc_succ_vb,
        "to_local": to_local_vb,
        "to_remote": to_remote_vb,
        "penalty": penalty_vb,
    }


def measure_taproot_musig2():
    """Simple Taproot Channels (secp256k1 Schnorr + MuSig2 key-path funding/to_remote/revocation)."""
    out_spk = p2tr_spk()
    to_local = taproot_construct(K_SECP, [
        ("delayed", CScript([DELAY, OP_CHECKSEQUENCEVERIFY, OP_DROP, K_SECP, OP_CHECKSIG])),
    ])
    recv_htlc = taproot_construct(K_SECP, [
        ("success", CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, H32, OP_EQUALVERIFY, K_SECP, OP_CHECKSIG])),
        ("timeout", CScript([CLTV, OP_CHECKLOCKTIMEVERIFY, OP_DROP, K_SECP, OP_CHECKSIG])),
    ])
    commit_vb = measure_tx(1, [out_spk, out_spk], [[bytes(SIG_SECP)]])
    splice_in_vb = measure_tx(2, [out_spk, out_spk], [[bytes(SIG_SECP)], [bytes(SIG_SECP)]])
    htlc_succ_vb = measure_tx(1, [out_spk], [taproot_wit([bytes(SIG_SECP), H32], recv_htlc, "success")])
    to_local_vb = measure_tx(1, [out_spk], [taproot_wit([bytes(SIG_SECP)], to_local, "delayed")])
    to_remote_vb = measure_tx(1, [out_spk], [[bytes(SIG_SECP)]])
    penalty_vb = measure_tx(2, [out_spk], [[bytes(SIG_SECP)], [bytes(SIG_SECP)]])
    return {
        "commit": commit_vb,
        "coop": commit_vb,
        "splice_in": splice_in_vb,
        "splice_out": commit_vb,
        "htlc_success": htlc_succ_vb,
        "to_local": to_local_vb,
        "to_remote": to_remote_vb,
        "penalty": penalty_vb,
    }


def main():
    rows = [
        ("BOLT 3 P2WSH (v0)", "secp256k1 ECDSA (baseline)", 33, SIG_ECDSA, SIG_ECDSA, measure_bolt3_p2wsh()),
        ("Simple Taproot (v1)", "secp256k1 Schnorr + MuSig2 (baseline)", 32, SIG_SECP, SIG_SECP, measure_taproot_musig2()),
        ("Dual-Leaf P2MR (0xc4 ECC)", "P-521 alone (coop/fallback only)", 66, 132, 132,
         {k: v for k, v in measure_dual_leaf(K_D_01, SIG_SHRINCS_D8 + 1, K_P521, SIG_P521).items()}),
        ("Dual-Leaf P2MR (0xc4 ECC)", "P-521 + secp256k1 (coop/fallback only)", 98, 196, 196,
         {k: v for k, v in measure_dual_leaf(K_D_01, SIG_SHRINCS_D8 + 1, K_P521_SECP, SIG_P521 + SIG_SECP).items()}),
        ("Dual-Leaf P2MR (0xc2)", "SHRINCS alone (0x01)", 49, SIG_SHRINCS_D8 + 1, SIG_SHRINCS_D8 + 1,
         measure_dual_leaf(K_D_01, SIG_SHRINCS_D8 + 1)),
        ("Dual-Leaf P2MR (0xc2)", "SHRINCS + P-521 (0x03)", 115, SIG_SHRINCS_D8 + SIG_P521 + 1, SIG_SHRINCS_D8 + SIG_P521 + 1,
         measure_dual_leaf(K_D_03, SIG_SHRINCS_D8 + SIG_P521 + 1)),
        ("Dual-Leaf P2MR (0xc2)", "SHRINCS + P-521 + secp256k1 (0x07)", 147, SIG_SHRINCS_D8 + SIG_P521 + SIG_SECP + 1, SIG_SHRINCS_D8 + SIG_P521 + SIG_SECP + 1,
         measure_dual_leaf(K_D_07, SIG_SHRINCS_D8 + SIG_P521 + SIG_SECP + 1)),
        ("Hashcover P2MR (0xc0)", "SHRINCS alone (single-leaf)", 48, SIG_SHRINCS_D8, SIG_SHRINCS_D8,
         measure_hashcover_p2mr(SIG_SHRINCS_D8, hybrid=None)),
        ("Hashcover P2MR (0xc0)", "SHRINCS + secp256k1 (script hybrid)", 80, SIG_SHRINCS_D8 + SIG_SECP, SIG_SHRINCS_D8 + SIG_SECP,
         measure_hashcover_p2mr(SIG_SHRINCS_D8, hybrid="secp")),
        ("Hashcover P2MR (0xc0)", "SHRINCS + secp256k1 MuSig2 (2-of-2)", 80, SIG_SHRINCS_D8 + 32, SIG_SHRINCS_D8 + 32,
         measure_hashcover_p2mr(SIG_SHRINCS_D8, hybrid="secp_musig2")),
        ("Hashcover Taproot (v1 NUMS)", "SHRINCS alone", 48, SIG_SHRINCS_D8, SIG_SHRINCS_D8,
         measure_hashcover_taproot(SIG_SHRINCS_D8, hybrid=None)),
        ("Hashcover Taproot (v1 NUMS)", "SHRINCS + secp256k1 (script hybrid)", 80, SIG_SHRINCS_D8 + SIG_SECP, SIG_SHRINCS_D8 + SIG_SECP,
         measure_hashcover_taproot(SIG_SHRINCS_D8, hybrid="secp")),
    ]

    print("## Channel transaction vsizes (depth-8 balanced SHRINCS, 660 B stateful)\n")
    print("| Proposal / Output | Curve / Scheme | Key/party | Sig/party | Commit | Coop / Splice-out | Splice-in (2 in) | HTLC-succ | to_local | to_remote | Penalty (2 in) | Max HTLCs (per dir) |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for prop, scheme, ksz, ssz, msg_sig, m in rows:
        if "coop/fallback only" in scheme:
            print(f"| {prop} | {scheme} | {ksz} B | {ssz} B | - | {m['coop_ecc']} vB | {m['splice_in_ecc']} vB | - | - | {m['to_remote_ecc']} vB | - | - |")
            continue
        htlc_tot, htlc_dir = max_htlcs_per_commit(msg_sig)
        coop_col = f"{m['coop']} / {m['splice_out']} vB" if m['coop'] != m['splice_out'] else f"{m['coop']} vB"
        print(f"| {prop} | {scheme} | {ksz} B | {ssz} B | {m['commit']} vB | {coop_col} | {m['splice_in']} vB | {m['htlc_success']} vB | {m['to_local']} vB | {m['to_remote']} vB | {m['penalty']} vB | {htlc_tot} ({htlc_dir}) |")

    print("\n## Optional secp256k1 fallback leaf in Hashcover P2MR (0xc0, 2-leaf funding/to_remote)\n")
    hc2 = measure_hashcover_p2mr(SIG_SHRINCS_D8, hybrid=None, secp_fallback_leaf=True)
    print(f"- PQC leaf spend (funding/commit): {hc2['commit']} vB (+{hc2['commit'] - rows[7][5]['commit']} vB vs single-leaf)")
    print(f"- secp256k1 leaf coop close (2-of-2): {hc2['coop_ecc']} vB")
    print(f"- secp256k1 leaf to_remote sweep: {hc2['to_remote_ecc']} vB")

    print("\n## SHRINCS signature-size sensitivity (Dual-Leaf 0xc2 0x01 vs Hashcover 0xc0 SHRINCS alone)\n")
    print("| SHRINCS state / tree | Sig size | Dual-Leaf Commit | Hashcover Commit | Dual-Leaf HTLC-succ | Hashcover HTLC-succ | Dual-Leaf Penalty | Hashcover Penalty | Max HTLCs (HC) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for label, ssz in [
        ("Unbalanced ctr 0 (min stateful)", SIG_SHRINCS_C0),
        ("Balanced depth-8 (256 sigs, pqln)", SIG_SHRINCS_D8),
        ("Unbalanced ctr 64 (BDK default max)", SIG_SHRINCS_C64),
        ("Unbalanced ctr 254 (max stateful)", SIG_SHRINCS_MAX_SF),
        ("Stateless fallback (SLH-DSA)", SIG_SHRINCS_SL),
    ]:
        dm = measure_dual_leaf(K_D_01, ssz + 1)
        hm = measure_hashcover_p2mr(ssz, hybrid=None)
        htot, hdir = max_htlcs_per_commit(ssz)
        print(f"| {label} | {ssz} B | {dm['commit']} vB | {hm['commit']} vB | {dm['htlc_success']} vB | {hm['htlc_success']} vB | {dm['penalty']} vB | {hm['penalty']} vB | {htot} ({hdir}) |")


if __name__ == "__main__":
    main()
