"""Imports from the functional test framework of the SHRINCSnet node (shrincsnet/bitcoin-dev).

The framework has the SHRINCS, P-521 and secp256k1 reference signers and the BIP 341/342 signature
message with leaf_ver and key_version. Set PQLN_BITCOIN_DEV to a checkout of the
`hashstone-pr7-signet` branch (the Hashstone node SHRINCSnet runs since 2026-12-23). P2MR trees,
control blocks and signature messages are built in pqln/p2mr.py."""
import os
import sys

BITCOIN_DEV = os.environ.get("PQLN_BITCOIN_DEV", os.path.expanduser("~/Repos/shrincsnet/bitcoin-dev"))
if os.environ.get("PQLN_BITCOIN_DEV") or not getattr(sys, "frozen", False):
    sys.path.insert(0, os.path.join(BITCOIN_DEV, "test", "functional"))
# else: a frozen app bundles the framework; `import test_framework` finds it as is

from test_framework import p521  # noqa: E402,F401
from test_framework.crypto import shrincs  # noqa: E402,F401
from test_framework.crypto.secp256k1 import FAST_G, GE  # noqa: E402,F401
from test_framework.key import ORDER, TaggedHash, verify_schnorr  # noqa: E402,F401
from test_framework.script_util import PAY_TO_ANCHOR  # noqa: E402,F401
from test_framework.messages import (  # noqa: E402,F401
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    sha256,
    tx_from_hex,
)
from test_framework.script import (  # noqa: E402,F401
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_C2,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    OP_SIZE,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
)
from .p2mr import (  # noqa: E402,F401
    KEY_TYPE_HYBRID,
    KEY_TYPE_HYBRID_SECP256K1,
    KEY_TYPE_SHRINCS,
    KEY_VERSION_SHRINCS,
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    generate_secp256k1_key,
    p2mr_construct,
    p2mr_control_block,
    p2mr_sighash,
    sign_secp256k1,
)
