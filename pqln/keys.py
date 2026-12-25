"""Channel keys: SHRINCS keys with a durable signing counter, and P-521 keys.

SHRINCS is stateful. Signing two different messages with the same key and counter
lets anyone who sees both signatures forge. Every signature here first writes the
next counter to disk (fsync, then rename), then signs with the old one. A crash
between the two burns a counter and never reuses one. The state file also logs
the SHA-256 of every message signed, by counter, so reuse can be audited."""
import hashlib
import json
import os
import threading

from . import musig2
from .fw import (
    KEY_TYPE_HYBRID,
    KEY_TYPE_HYBRID_SECP256K1,
    KEY_TYPE_SHRINCS,
    generate_secp256k1_key,
    p521,
    shrincs,
    sign_secp256k1,
    verify_schnorr,
)

# Balanced FXMSS tree of depth 8: 256 stateful signatures, each 660 bytes.
STRUCTURE = bytes([1, 8])
CAPACITY = 256
SHRINCS_SIG_SIZE = 660
SHRINCS_STATELESS_SIG_SIZE = 5777
# Signatures as pushed in Dual-Leaf P2MR PQC (0xc2) leaves (mandatory hash type byte).
PQC_SIG_SIZE = SHRINCS_SIG_SIZE + 1
PQC_HYBRID_03_SIG_SIZE = 132 + SHRINCS_SIG_SIZE + 1
PQC_HYBRID_07_SIG_SIZE = 64 + 132 + SHRINCS_SIG_SIZE + 1
# A signature as pushed in a Hashstone (0xc2) leaf: bare SHRINCS signature (SIGHASH_DEFAULT).
HASHSTONE_SIG_SIZE = SHRINCS_SIG_SIZE
HASHSTONE_CTX = b"bitcoin/tapscript"
HASHSTONE_KEY_VERSION = 0x03
# BIP 340 Schnorr signature (SIGHASH_DEFAULT) for Hashstone secp256k1 script hybrids.
SECP_SIG_SIZE = 64
# A P-521 signature with an explicit hash type, in the Dual-Leaf P2MR ECC (0xc4) leaf version.
ECC_SIG_SIZE = 133

SHRINCS_ROLES = ("funding", "htlc", "delayed", "payment", "revocation")
P521_ROLES = ("funding_ecc", "payment_ecc")


class StateExhausted(Exception):
    pass


def _atomic_write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    dirfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)


class ShrincsSigner:
    """A SHRINCS key whose counter is persisted before each signature."""

    def __init__(self, path, seed48):
        self.path = path
        self.seed48 = seed48
        self.lock = threading.Lock()
        if os.path.exists(path):
            with open(path) as f:
                st = json.load(f)
            self.pubkey = bytes.fromhex(st["pubkey"])
            self.next = st["next"]
            self.log = st["log"]
            if "seckey" in st:  # an older file kept the secret key in the clear: seal it now
                self.seckey = bytes.fromhex(st["seckey"])
                self._persist()
            else:
                self.seckey = self._unseal(bytes.fromhex(st["seckey_sealed"]), bytes.fromhex(st["seckey_check"]))
        else:
            result = shrincs.shrincs_keygen(seed48, STRUCTURE)
            assert isinstance(result, tuple), result
            self.seckey, self.pubkey = result
            self.next = 0
            self.log = []
            self._persist()

    # The secret key is cached (keygen takes seconds) but sealed with a pad derived from this key's
    # seed, which derives from the node seed: without the node seed the file reveals nothing.
    def _pad(self, n):
        return hashlib.shake_256(b"pqln/seckey-pad" + self.seed48).digest(n)

    def _check(self, seckey):
        return hashlib.sha256(b"pqln/seckey-check" + self.seed48 + seckey).digest()[:16]

    def _unseal(self, sealed, check):
        seckey = bytes(a ^ b for a, b in zip(sealed, self._pad(len(sealed))))
        if self._check(seckey) != check:
            raise ValueError(f"{self.path}: the key file does not belong to this node seed")
        return seckey

    def _persist(self):
        _atomic_write(self.path, json.dumps({
            "seckey_sealed": bytes(a ^ b for a, b in zip(self.seckey, self._pad(len(self.seckey)))).hex(),
            "seckey_check": self._check(self.seckey).hex(),
            "pubkey": self.pubkey.hex(),
            "structure": STRUCTURE.hex(),
            "next": self.next,
            "log": self.log,
        }, indent=1))

    @property
    def pqc_pubkey(self):
        """The key as it appears in a script of the PQC leaf version (type 0x01, 49 bytes)."""
        return bytes([KEY_TYPE_SHRINCS]) + self.pubkey

    def sign(self, msg, ctx=b"", *, stateless=False):
        """A SHRINCS signature of msg under ctx (no hash type byte).

        When stateless=False (default), persists the next counter before signing.
        When stateless=True, uses the SLH-DSA stateless fallback (5,777 B)."""
        if stateless:
            sig = shrincs.shrincs_sign(msg, ctx, self.seckey, None, None)
            assert isinstance(sig, bytes) and len(sig) == SHRINCS_STATELESS_SIG_SIZE, len(sig)
            return sig
        with self.lock:
            ctr = self.next
            if ctr >= CAPACITY:
                raise StateExhausted(f"{self.path}: all {CAPACITY} stateful signatures used")
            self.next = ctr + 1
            self.log.append([ctr, hashlib.sha256(ctx + msg).hexdigest()])
            self._persist()
        sig = shrincs.shrincs_sign(msg, ctx, self.seckey, ctr, None)
        assert isinstance(sig, bytes), sig
        assert len(sig) == SHRINCS_SIG_SIZE, len(sig)
        return sig


def verify_pqc(pqc_pubkey, msg, sig_with_ht):
    """Check a signature, as pushed, for a 49-byte SHRINCS key of the PQC leaf version."""
    if len(pqc_pubkey) != 49 or pqc_pubkey[0] != KEY_TYPE_SHRINCS or len(sig_with_ht) < 2:
        return False
    return shrincs.shrincs_verify(msg, sig_with_ht[:-1], b"", pqc_pubkey[1:])


def verify_dual_leaf_0x03(pqc_pubkey, msg, sig_with_ht):
    """Check a chained 0x03 (SHRINCS + P-521) signature: p521_132 || shrincs || ht."""
    if len(pqc_pubkey) != 115 or pqc_pubkey[0] != KEY_TYPE_HYBRID or len(sig_with_ht) < 134:
        return False
    shrincs_pk, p521_pk = pqc_pubkey[1:49], pqc_pubkey[49:115]
    p521_sig, shrincs_sig = sig_with_ht[:132], sig_with_ht[132:-1]
    return (p521.verify(msg, p521_pk, p521_sig)
            and shrincs.shrincs_verify(msg + p521_sig, shrincs_sig, b"", shrincs_pk))


def verify_dual_leaf_0x07(pqc_pubkey, msg, sig_with_ht):
    """Check a chained 0x07 (SHRINCS + P-521 + secp256k1) signature: secp_64 || p521_132 || shrincs || ht."""
    if len(pqc_pubkey) != 147 or pqc_pubkey[0] != KEY_TYPE_HYBRID_SECP256K1 or len(sig_with_ht) < 198:
        return False
    shrincs_pk, p521_pk, secp_pk = pqc_pubkey[1:49], pqc_pubkey[49:115], pqc_pubkey[115:147]
    secp_sig, p521_sig, shrincs_sig = sig_with_ht[:64], sig_with_ht[64:196], sig_with_ht[196:-1]
    return (verify_schnorr(secp_pk, secp_sig, msg)
            and p521.verify(msg + secp_sig, p521_pk, p521_sig)
            and shrincs.shrincs_verify(msg + secp_sig + p521_sig, shrincs_sig, b"", shrincs_pk))


def verify_hashstone(pubkey, msg, sig):
    """Check a SIGHASH_DEFAULT signature, as pushed, for a bare 48-byte Hashstone SHRINCS key."""
    if len(pubkey) != 48 or len(sig) not in (HASHSTONE_SIG_SIZE, SHRINCS_STATELESS_SIG_SIZE):
        return False
    return shrincs.shrincs_verify(msg, sig, HASHSTONE_CTX, pubkey)


class Secp256k1Key:
    def __init__(self, seed):
        self.seckey, self.pubkey = generate_secp256k1_key(seed)
        self.compressed = musig2.compressed_pubkey(self.seckey)

    def sign(self, msg):
        return sign_secp256k1(self.seckey, msg)


def verify_secp(pubkey, msg, sig):
    if len(pubkey) == 33:
        pubkey = pubkey[1:]
    if len(pubkey) != 32 or len(sig) != SECP_SIG_SIZE:
        return False
    return verify_schnorr(pubkey, sig, msg)


def verify_hashstone_hybrid(shrincs_pub, secp_pub, msg_shrincs, msg_secp, packed_sig):
    """Check a packed Hashstone hybrid signature: secp_sig (64 B) || shrincs_sig."""
    if len(packed_sig) < SECP_SIG_SIZE + 2:
        return False
    return (verify_secp(secp_pub, msg_secp, packed_sig[:SECP_SIG_SIZE])
            and verify_hashstone(shrincs_pub, msg_shrincs, packed_sig[SECP_SIG_SIZE:]))


class P521Key:
    """A P-521 Schnorr key (bip-p521-schnorr, packed66 public key). Only the retired Dual-Leaf proposals
    used these, so the public key is computed on first use (a pure-Python P-521 multiplication is slow)."""

    def __init__(self, seed):
        d = int.from_bytes(hashlib.sha512(b"pqln/p521-seckey" + seed).digest(), "big") % (p521.N - 1) + 1
        self.seckey = d.to_bytes(p521.SIZE, "big")
        self._pubkey = None

    @property
    def pubkey(self):
        if self._pubkey is None:
            self._pubkey = p521.pubkey_gen(self.seckey)
        return self._pubkey

    def sign(self, msg):
        return p521.sign(msg, self.seckey, os.urandom(32))


def verify_ecc(pubkey, msg, sig_with_ht):
    if len(sig_with_ht) != ECC_SIG_SIZE:
        return False
    return p521.verify(msg, pubkey, sig_with_ht[:-1])


class ChannelKeys:
    """The keys of one side of one channel, derived from the node seed and a channel index."""

    def __init__(self, node_seed, keydir, index):
        os.makedirs(keydir, exist_ok=True)
        self.node_seed = node_seed
        self.keydir = keydir
        self.index = index
        self.funding_gen = 0
        self._gen_cache = {0: self}
        self.shrincs = {}
        for role in SHRINCS_ROLES:
            seed = hashlib.sha384(node_seed + b"pqln/shrincs/" + role.encode() + index.to_bytes(4, "big")).digest()
            self.shrincs[role] = ShrincsSigner(os.path.join(keydir, f"{index}-{role}.json"), seed)
        self.p521 = {}
        for role in P521_ROLES:
            seed = hashlib.sha256(node_seed + b"pqln/p521/" + role.encode() + index.to_bytes(4, "big")).digest()
            self.p521[role] = P521Key(seed)
        self.p521_pqc = {}
        for role in SHRINCS_ROLES:
            seed = hashlib.sha256(node_seed + b"pqln/p521_pqc/" + role.encode() + index.to_bytes(4, "big")).digest()
            self.p521_pqc[role] = P521Key(seed)
        self.secp = {}
        for role in SHRINCS_ROLES:
            seed = hashlib.sha256(node_seed + b"pqln/secp256k1/" + role.encode() + index.to_bytes(4, "big")).digest()
            self.secp[role] = Secp256k1Key(seed)
        self.percommit_seed = hashlib.sha256(node_seed + b"pqln/percommit/" + index.to_bytes(4, "big")).digest()

    def at_funding_gen(self, gen):
        """Return a ChannelKeys view whose funding keys are derived for generation `gen`.

        Generation 0 is the initial open keys; gen >= 1 rotates funding keys on each splice,
        replenishing the stateful SHRINCS funding counter while sharing all other role keys."""
        if gen in self._gen_cache:
            return self._gen_cache[gen]
        assert gen > 0, gen
        base = self._gen_cache[0]
        view = object.__new__(ChannelKeys)
        view.node_seed = base.node_seed
        view.keydir = base.keydir
        view.index = base.index
        view.funding_gen = gen
        view._gen_cache = base._gen_cache
        view.percommit_seed = base.percommit_seed
        gbytes = gen.to_bytes(4, "big")
        ibytes = base.index.to_bytes(4, "big")
        view.shrincs = dict(base.shrincs)
        view.shrincs["funding"] = ShrincsSigner(
            os.path.join(base.keydir, f"{base.index}-funding-g{gen}.json"),
            hashlib.sha384(base.node_seed + b"pqln/shrincs/funding/g" + gbytes + ibytes).digest(),
        )
        view.p521 = dict(base.p521)
        view.p521["funding_ecc"] = P521Key(
            hashlib.sha256(base.node_seed + b"pqln/p521/funding_ecc/g" + gbytes + ibytes).digest()
        )
        view.p521_pqc = dict(base.p521_pqc)
        view.p521_pqc["funding"] = P521Key(
            hashlib.sha256(base.node_seed + b"pqln/p521_pqc/funding/g" + gbytes + ibytes).digest()
        )
        view.secp = dict(base.secp)
        view.secp["funding"] = Secp256k1Key(
            hashlib.sha256(base.node_seed + b"pqln/secp256k1/funding/g" + gbytes + ibytes).digest()
        )
        base._gen_cache[gen] = view
        return view

    def funding_public(self, proposal="hashstone"):
        """Only the funding-role public keys for this generation and proposal."""
        pub = self.public(proposal)
        return {k: v for k, v in pub.items() if k.startswith("funding")}

    def per_commitment_secret(self, n):
        import hmac
        return hmac.new(self.percommit_seed, n.to_bytes(8, "big"), hashlib.sha256).digest()

    def revocation_hash(self, n):
        return hashlib.sha256(self.per_commitment_secret(n)).digest()

    def public(self, proposal="hashstone"):
        if proposal == "hashstone":
            return {role: s.pubkey.hex() for role, s in self.shrincs.items()}
        if proposal == "hashstone-hybrid":
            pub = {role: s.pubkey.hex() for role, s in self.shrincs.items()}
            pub.update({f"{role}_secp": k.pubkey.hex() for role, k in self.secp.items()})
            return pub
        if proposal == "hashstone-musig2":
            pub = {role: s.pubkey.hex() for role, s in self.shrincs.items()}
            pub.update({f"{role}_secp": k.compressed.hex() for role, k in self.secp.items()})
            return pub
        if proposal == "dual-leaf-0x03":
            pub = {role: (bytes([KEY_TYPE_HYBRID]) + s.pubkey + self.p521_pqc[role].pubkey).hex()
                   for role, s in self.shrincs.items()}
            pub.update({role: k.pubkey.hex() for role, k in self.p521.items()})
            return pub
        if proposal == "dual-leaf-0x07":
            pub = {role: (bytes([KEY_TYPE_HYBRID_SECP256K1]) + s.pubkey + self.p521_pqc[role].pubkey
                          + self.secp[role].pubkey).hex()
                   for role, s in self.shrincs.items()}
            pub.update({role: k.pubkey.hex() for role, k in self.p521.items()})
            return pub
        pub = {role: s.pqc_pubkey.hex() for role, s in self.shrincs.items()}
        pub.update({role: k.pubkey.hex() for role, k in self.p521.items()})
        return pub
