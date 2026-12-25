"""P2MR (BIP 360) construction and signature messages, on top of the node's test framework.

SHRINCSnet runs Hashstone since its relaunch on 2026-12-23 (node: shrincsnet/bitcoin-dev
`hashstone-pr7-signet`, i.e. bitcoin-hashstone/bitcoin#7). Its test framework has the signers
(SHRINCS, P-521, secp256k1) and BIP 341 signature messages with `leaf_ver` and `key_version`,
but no P2MR helpers, so they are here:

- a P2MR output is `OP_2 <Merkle root>`; leaves and branches are BIP 341 TapLeaf/TapBranch hashes;
  no internal key; leaves run at every depth, a one-leaf tree included;
- the control block is `leaf version | 1`, then the Merkle path;
- the signature message is BIP 342's with the leaf's version (0xc2 here) and the key's key_version.

Hashstone's leaf version 0xc2 (bip-tapscript-c2) is BIP 342 tapscript whose OP_CHECKSIG* select the
scheme by key length: 32 bytes secp256k1 (key_version 0), 48 bytes SHRINCS (key_version 3, context
b"bitcoin/tapscript"), 66 bytes P-521 (key_version 4). Elements may be up to 6000 bytes.

The LEAF_VERSION_PQC/ECC and KEY_TYPE_* names below belong to SHRINCSnet's previous rules (Dual-Leaf
P2MR). They are kept only so that old code paths import; those proposals are refused, because under
Hashstone a 0xc4 leaf is an undefined leaf version (spendable by anyone who knows it)."""
import hashlib
from collections import namedtuple

from test_framework.key import ORDER as SECP256K1_ORDER
from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.script import (
    LEAF_VERSION_TAPSCRIPT_C2,
    OP_2,
    CScript,
    TaprootSignatureHash,
    taproot_tree_helper,
)

KEY_VERSION_SECP256K1 = 0x00
KEY_VERSION_SHRINCS = 0x03
KEY_VERSION_P521 = 0x04

# Retired (previous chain): Dual-Leaf P2MR leaf versions and PQC key types.
LEAF_VERSION_PQC = 0xc2
LEAF_VERSION_ECC = 0xc4
KEY_TYPE_SHRINCS = 0x01
KEY_TYPE_HYBRID = 0x03
KEY_TYPE_HYBRID_SECP256K1 = 0x07

P2MRInfo = namedtuple("P2MRInfo", "scriptPubKey,leaves,merkle_root")
P2MRLeafInfo = namedtuple("P2MRLeafInfo", "script,version,merklebranch,leaf_hash")


def p2mr_construct(scripts):
    """A P2MR output from a tree of (name, script, leaf version) items, nested as taproot_construct takes."""
    ret, h = taproot_tree_helper(scripts)
    leaves = {name: P2MRLeafInfo(script, version, branch, leaf) for name, version, script, branch, leaf in ret}
    return P2MRInfo(CScript([OP_2, h]), leaves, h)


def p2mr_control_block(leaf):
    return bytes([leaf.version | 1]) + leaf.merklebranch


def p2mr_sighash(tx, spent_utxos, hash_type, input_index, leaf, *, key_version=0, **kwargs):
    kwargs.setdefault("codeseparator_pos", 0xffffffff)
    return TaprootSignatureHash(tx, spent_utxos, hash_type, input_index, scriptpath=True, leaf_script=leaf.script,
                                leaf_ver=leaf.version, key_version=key_version, **kwargs)


def generate_secp256k1_key(seed):
    """A (secret key, x-only public key) secp256k1 pair derived from a seed (same derivation as before)."""
    d = int.from_bytes(hashlib.sha256(b"P2MR test secp256k1 key" + seed).digest(), "big") % (SECP256K1_ORDER - 1) + 1
    seckey = d.to_bytes(32, "big")
    return seckey, compute_xonly_pubkey(seckey)[0]


def sign_secp256k1(seckey, msg, aux=None):
    return sign_schnorr(seckey, msg, aux=aux)


assert LEAF_VERSION_TAPSCRIPT_C2 == 0xc2
