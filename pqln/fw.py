"""Imports from the functional test framework of the SHRINCSnet node (shrincsnet/bitcoin-dev).

The framework has the only P2MR signers that exist: SHRINCS and P-521 reference
code, P2MR tree construction and the P2MR signature message. Set PQLN_BITCOIN_DEV
to the checkout of the 26-12-08-p2mr-shrincs-p521 branch."""
import os
import sys

BITCOIN_DEV = os.environ.get("PQLN_BITCOIN_DEV", os.path.expanduser("~/Repos/shrincsnet/bitcoin-dev"))
if os.environ.get("PQLN_BITCOIN_DEV") or not getattr(sys, "frozen", False):
    sys.path.insert(0, os.path.join(BITCOIN_DEV, "test", "functional"))
# else: a frozen app bundles the framework; `import test_framework` finds it as is

from test_framework.crypto import p521, shrincs  # noqa: E402,F401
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
from test_framework.p2mr import (  # noqa: E402,F401
    KEY_TYPE_HYBRID,
    KEY_TYPE_HYBRID_SECP256K1,
    KEY_TYPE_SHRINCS,
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    generate_secp256k1_key,
    p2mr_construct,
    p2mr_control_block,
    p2mr_sighash,
    sign_secp256k1,
)
from test_framework.script import (  # noqa: E402,F401
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSHRINCS,
    OP_CHECKSHRINCSADD,
    OP_CHECKSHRINCSVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    OP_SIZE,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
)
