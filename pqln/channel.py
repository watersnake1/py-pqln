"""Transactions of a channel, built from its state, and their signatures.

A channel's state is a dict persisted as JSON. The balances and HTLCs that a
commitment pays are a snapshot:

    {"bal": {"opener": msat, "accepter": msat},
     "htlcs": [{"id", "offerer", "amount_msat", "payment_hash", "cltv_expiry"}]}

Parties are named "opener" and "accepter" in snapshots, so both sides build
byte-identical transactions. "local" and "remote" are relative to this node.

With truc=False (default), fees are fixed in advance for balanced depth-8
SHRINCS signatures (660 B). With truc=True, commitments are zero-fee v3 (TRUC)
transactions carrying a 0-sat Pay-to-Anchor (P2A) output, so the broadcaster
pays fees dynamically via a v3 CPFP child regardless of actual witness size
(including the 5,777 B stateless SHRINCS fallback)."""
import hashlib

from . import musig2, scripts, scripts_hashstone, scripts_hashstone_hybrid, scripts_hashstone_musig2
from .fw import (
    KEY_TYPE_HYBRID,
    KEY_TYPE_HYBRID_SECP256K1,
    KEY_TYPE_SHRINCS,
    LEAF_VERSION_PQC,
    LEAF_VERSION_TAPSCRIPT_C2,
    PAY_TO_ANCHOR,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
    p2mr_control_block,
    p2mr_sighash,
)
from .keys import (
    ECC_SIG_SIZE,
    HASHSTONE_CTX,
    HASHSTONE_KEY_VERSION,
    HASHSTONE_SIG_SIZE,
    PQC_HYBRID_03_SIG_SIZE,
    PQC_HYBRID_07_SIG_SIZE,
    PQC_SIG_SIZE,
    SECP_SIG_SIZE,
    verify_dual_leaf_0x03,
    verify_dual_leaf_0x07,
    verify_ecc,
    verify_hashstone,
    verify_hashstone_hybrid,
    verify_pqc,
)

# Hashstone (SHRINCSnet since its relaunch on 2026-12-23): every leaf is version 0xc2 tapscript.
PROPOSALS = (
    "hashstone",
    "hashstone-hybrid",
    "hashstone-musig2",
)
# Proposals of SHRINCSnet's previous chain. Dual-Leaf P2MR put typed keys in 0xc2 leaves and P-521 keys
# in 0xc4 leaves; under Hashstone 0xc2 means bip-tapscript-c2 (a 49-byte key is an unknown key type there)
# and 0xc4 is an undefined leaf version, so such outputs could be spent by anyone. Hashcover's 0xc0
# OP_CHECKSHRINCS* scripts became the hashstone* proposals. Their code paths remain but are never used.
RETIRED_PROPOSALS = (
    "dual-leaf", "dual-leaf-0x03", "dual-leaf-0x07", "delving", "delving-0x03", "delving-0x07",
    "hashcover", "hashcover-hybrid", "hashcover-musig2",
)
_LEGACY_PROPOSALS = {
    "delving": "dual-leaf",
    "delving-0x03": "dual-leaf-0x03",
    "delving-0x07": "dual-leaf-0x07",
}


class RetiredProposal(ValueError):
    pass


def check_proposal(proposal):
    """The proposal, if this node can run it on Hashstone; else raise RetiredProposal or ValueError."""
    if proposal in RETIRED_PROPOSALS:
        raise RetiredProposal(
            f"proposal {proposal!r} belongs to SHRINCSnet's retired chain (before the 2026-12-23 relaunch); "
            f"under Hashstone its outputs are unsafe. Use one of: {', '.join(PROPOSALS)}")
    if proposal not in PROPOSALS:
        raise ValueError(f"unknown proposal {proposal!r} (choose {', '.join(PROPOSALS)})")
    return proposal
DUST_LIMIT = 546
SEQUENCE_RBF = 0xfffffffd
MUSIG2_PUBNONCE_SIZE = 66
MUSIG2_PSIG_SIZE = 32


def normalize_proposal(proposal):
    return _LEGACY_PROPOSALS.get(proposal, proposal)


def other(party):
    return "accepter" if party == "opener" else "opener"


def key_version(leaf, proposal="hashstone"):
    proposal = normalize_proposal(proposal)
    if leaf.version == LEAF_VERSION_TAPSCRIPT_C2:
        return HASHSTONE_KEY_VERSION
    if leaf.version == LEAF_VERSION_PQC:
        return {
            "dual-leaf": KEY_TYPE_SHRINCS,
            "dual-leaf-0x03": KEY_TYPE_HYBRID,
            "dual-leaf-0x07": KEY_TYPE_HYBRID_SECP256K1,
        }[proposal]
    return 0


def hash_type(leaf):
    return SIGHASH_DEFAULT if leaf.version == LEAF_VERSION_TAPSCRIPT_C2 else SIGHASH_ALL


def dummy_sig(leaf, proposal="hashstone"):
    proposal = normalize_proposal(proposal)
    if leaf.version == LEAF_VERSION_TAPSCRIPT_C2:
        return bytes(HASHSTONE_SIG_SIZE)
    if leaf.version == LEAF_VERSION_PQC:
        return bytes({
            "dual-leaf": PQC_SIG_SIZE,
            "dual-leaf-0x03": PQC_HYBRID_03_SIG_SIZE,
            "dual-leaf-0x07": PQC_HYBRID_07_SIG_SIZE,
        }[proposal])
    return bytes(ECC_SIG_SIZE)


def dummy_sig_stack(leaf, count=1, proposal="hashstone"):
    """Placeholder witness signature stack for fee estimation (1-of-1 or 2-of-2)."""
    if proposal == "hashstone-hybrid":
        return [bytes(HASHSTONE_SIG_SIZE)] * count + [bytes(SECP_SIG_SIZE)] * count
    if proposal == "hashstone-musig2":
        # 2-of-2 aggregates the secp256k1 side into ONE 64 B Schnorr sig; 1-of-1 also has 1.
        return [bytes(HASHSTONE_SIG_SIZE)] * count + [bytes(SECP_SIG_SIZE)]
    return [dummy_sig(leaf, proposal)] * count


def set_witness(tx, i, stack, leaf):
    while len(tx.wit.vtxinwit) < len(tx.vin):
        tx.wit.vtxinwit.append(CTxInWitness())
    tx.wit.vtxinwit[i].scriptWitness.stack = list(stack) + [bytes(leaf.script), p2mr_control_block(leaf)]


def vsize_with(tx, witnesses):
    """vsize of tx with the given (stack, leaf) witness per input, without changing tx."""
    t = CTransaction(tx)
    for i, (stack, leaf) in enumerate(witnesses):
        set_witness(t, i, stack, leaf)
    return t.get_vsize()


def sighash(tx, spent, i, leaf, proposal="hashstone"):
    return p2mr_sighash(tx, spent, hash_type(leaf), i, leaf, key_version=key_version(leaf, proposal))


def sighash_secp(tx, spent, i, leaf):
    """BIP 342 sighash (key_version 0, SIGHASH_DEFAULT) for a 32-byte secp256k1 key's OP_CHECKSIG* in a 0xc2 leaf."""
    return p2mr_sighash(tx, spent, SIGHASH_DEFAULT, i, leaf, key_version=0)


def bip69_key(out):
    return (out["amount"], bytes(out["tree"].scriptPubKey) if out.get("tree") else out["spk"], out.get("cltv", 0))


class Channel:
    def __init__(self, d, keys):
        self.d = d
        self.keys = keys
        self.proposal = check_proposal(d.get("proposal", "dual-leaf"))  # no field: an old Dual-Leaf channel
        self.truc = bool(d.get("truc", False))
        self.is_hc_secp = self.proposal in ("hashstone-hybrid", "hashstone-musig2")
        self.is_musig2 = self.proposal == "hashstone-musig2"
        self.scripts = {
            "dual-leaf": scripts,
            "dual-leaf-0x03": scripts,
            "dual-leaf-0x07": scripts,
            "hashstone": scripts_hashstone,
            "hashstone-hybrid": scripts_hashstone_hybrid,
            "hashstone-musig2": scripts_hashstone_musig2,
        }[self.proposal]
        self.me = "opener" if d["is_opener"] else "accepter"
        self.them = other(self.me)

    def sign_pqc(self, role, msg, msg_secp=None, *, stateless=False):
        """Return our signature for `role`:
        - dual-leaf: 661 B (SHRINCS + SIGHASH_ALL)
        - dual-leaf-0x03: 793 B (P-521 || SHRINCS + SIGHASH_ALL)
        - dual-leaf-0x07: 857 B (secp256k1 || P-521 || SHRINCS + SIGHASH_ALL)
        - hashstone: 660 B (SHRINCS, SIGHASH_DEFAULT)
        - hashstone-hybrid / hashstone-musig2 (1-of-1): 724 B packed as secp_64 || shrincs."""
        if self.is_hc_secp:
            assert msg_secp is not None
            return self.keys.secp[role].sign(msg_secp) + self.keys.shrincs[role].sign(msg, ctx=HASHSTONE_CTX, stateless=stateless)
        if self.proposal == "hashstone":
            return self.keys.shrincs[role].sign(msg, ctx=HASHSTONE_CTX, stateless=stateless)
        if self.proposal == "dual-leaf-0x03":
            p521_sig = self.keys.p521_pqc[role].sign(msg)
            sh_sig = self.keys.shrincs[role].sign(msg + p521_sig, stateless=stateless)
            return p521_sig + sh_sig + bytes([SIGHASH_ALL])
        if self.proposal == "dual-leaf-0x07":
            secp_sig = self.keys.secp[role].sign(msg)
            p521_sig = self.keys.p521_pqc[role].sign(msg + secp_sig)
            sh_sig = self.keys.shrincs[role].sign(msg + secp_sig + p521_sig, stateless=stateless)
            return secp_sig + p521_sig + sh_sig + bytes([SIGHASH_ALL])
        return self.keys.shrincs[role].sign(msg, stateless=stateless) + bytes([SIGHASH_ALL])

    def verify_remote_pqc(self, role, msg, sig, msg_secp=None):
        if self.proposal == "hashstone-hybrid":
            assert msg_secp is not None
            return verify_hashstone_hybrid(self.pub("remote", role), self.pub("remote", f"{role}_secp"),
                                           msg, msg_secp, sig)
        if self.proposal == "hashstone":
            return verify_hashstone(self.pub("remote", role), msg, sig)
        if self.proposal == "dual-leaf-0x03":
            return verify_dual_leaf_0x03(self.pub("remote", role), msg, sig)
        if self.proposal == "dual-leaf-0x07":
            return verify_dual_leaf_0x07(self.pub("remote", role), msg, sig)
        return verify_pqc(self.pub("remote", role), msg, sig)

    def sig_stack_1(self, sig):
        """Witness stack items for a 1-of-1 spend (bottom to top)."""
        if self.is_hc_secp:
            return [sig[SECP_SIG_SIZE:], sig[:SECP_SIG_SIZE]]
        return [sig]

    def sig_stack_2(self, sig1, sig2):
        """Witness stack items for a 2-of-2 spend where sig1 is key 1 and sig2 is key 2."""
        if self.proposal == "hashstone-hybrid":
            return [sig2[SECP_SIG_SIZE:], sig1[SECP_SIG_SIZE:], sig2[:SECP_SIG_SIZE], sig1[:SECP_SIG_SIZE]]
        return [sig2, sig1]

    # ---- MuSig2 helpers (hashstone-musig2) ----
    def musig2_ctx(self, role, holder=None):
        """BIP 327 KeyAgg (agg_xonly, ctx) matching the exact key order in the 2-of-2 script."""
        if role == "funding":
            pks = ([self.pub("local", "funding_secp"), self.pub("remote", "funding_secp")]
                   if self.local_first() else
                   [self.pub("remote", "funding_secp"), self.pub("local", "funding_secp")])
        else:
            cp = "remote" if holder == "local" else "local"
            pks = [self.pub(holder, "htlc_secp"), self.pub(cp, "htlc_secp")]
        return musig2.key_agg(pks)

    def musig2_gen_nonce(self, role, holder="local"):
        agg_xonly, _ = self.musig2_ctx(role, holder)
        sk = self.keys.secp[role].seckey
        pk33 = self.keys.secp[role].compressed
        return musig2.nonce_gen(sk, pk33, agg_xonly)

    def _musig2_sign_for_peer(self, role, holder, peer_pubnonce, msg_sh, msg_secp):
        """Produce packed `our_pubnonce (66) || our_psig (32) || our_shrincs` for a peer's tx."""
        _, ctx = self.musig2_ctx(role, holder)
        our_sn, our_pn = self.musig2_gen_nonce(role, holder)
        an = musig2.nonce_agg([our_pn, peer_pubnonce])
        psig = musig2.sign(our_sn, self.keys.secp[role].seckey, an, ctx, msg_secp)
        sh_sig = self.keys.shrincs[role].sign(msg_sh, ctx=HASHSTONE_CTX)
        return our_pn + psig + sh_sig

    def _musig2_verify_from_peer(self, role, holder, our_pubnonce, packed, msg_sh, msg_secp):
        if len(packed) < MUSIG2_PUBNONCE_SIZE + MUSIG2_PSIG_SIZE + 2:
            return False
        peer_pn = packed[:MUSIG2_PUBNONCE_SIZE]
        peer_psig = packed[MUSIG2_PUBNONCE_SIZE:MUSIG2_PUBNONCE_SIZE + MUSIG2_PSIG_SIZE]
        sh_sig = packed[MUSIG2_PUBNONCE_SIZE + MUSIG2_PSIG_SIZE:]
        _, ctx = self.musig2_ctx(role, holder)
        an = musig2.nonce_agg([peer_pn, our_pubnonce])
        return (musig2.partial_sig_verify(peer_psig, peer_pn, self.pub("remote", f"{role}_secp"), an, ctx, msg_secp)
                and verify_hashstone(self.pub("remote", role), msg_sh, sh_sig))

    def _musig2_complete(self, role, holder, our_secnonce, packed_peer, msg_sh, msg_secp, *, stateless=False):
        """Combine peer's packed signature with our secnonce + SHRINCS sig -> (musig2_sig_64, our_sh, peer_sh)."""
        peer_pn = packed_peer[:MUSIG2_PUBNONCE_SIZE]
        peer_psig = packed_peer[MUSIG2_PUBNONCE_SIZE:MUSIG2_PUBNONCE_SIZE + MUSIG2_PSIG_SIZE]
        peer_sh = packed_peer[MUSIG2_PUBNONCE_SIZE + MUSIG2_PSIG_SIZE:]
        our_pn_k1 = musig2.FAST_G.mul(int.from_bytes(our_secnonce[:32], "big")).to_bytes_compressed()
        our_pn_k2 = musig2.FAST_G.mul(int.from_bytes(our_secnonce[32:64], "big")).to_bytes_compressed()
        our_pn = our_pn_k1 + our_pn_k2
        _, ctx = self.musig2_ctx(role, holder)
        an = musig2.nonce_agg([peer_pn, our_pn])
        our_psig = musig2.sign(our_secnonce, self.keys.secp[role].seckey, an, ctx, msg_secp)
        agg_sig = musig2.partial_sig_agg([peer_psig, our_psig], an, ctx, msg_secp)
        our_sh = self.keys.shrincs[role].sign(msg_sh, ctx=HASHSTONE_CTX, stateless=stateless)
        return agg_sig, our_sh, peer_sh

    # ---- keys ----
    def pub(self, side, role):
        return bytes.fromhex(self.d[side + "_keys"][role])

    def side_of(self, party):
        return "local" if party == self.me else "remote"

    def delay_of(self, side):
        """The blocks the holder `side` waits for its own outputs (set by the other side)."""
        return self.d[side + "_delay"]

    # ---- funding ----
    def funding_info(self):
        if self.is_hc_secp:
            return self.scripts.funding_tree(self.pub("local", "funding"), self.pub("remote", "funding"),
                                             self.pub("local", "funding_secp"), self.pub("remote", "funding_secp"))
        if self.proposal == "hashstone":
            return self.scripts.funding_tree(self.pub("local", "funding"), self.pub("remote", "funding"))
        return self.scripts.funding_tree(self.pub("local", "funding"), self.pub("remote", "funding"),
                                         self.pub("local", "funding_ecc"), self.pub("remote", "funding_ecc"))

    def funding_txout(self):
        return CTxOut(self.d["funding_sat"], self.funding_info().scriptPubKey)

    def funding_outpoint(self):
        return COutPoint(int(self.d["funding_txid"], 16), self.d["funding_vout"])

    def local_first(self):
        return self.scripts.funding_order(self.pub("local", "funding"), self.pub("remote", "funding"))

    def funding_witness(self, local_sig, remote_sig):
        """The stack for the 2-of-2 funding script."""
        sig1, sig2 = (local_sig, remote_sig) if self.local_first() else (remote_sig, local_sig)
        return self.sig_stack_2(sig1, sig2)

    # ---- commitments ----
    def obscure(self):
        o = self.pub("local" if self.me == "opener" else "remote", "payment")
        a = self.pub("remote" if self.me == "opener" else "local", "payment")
        return int.from_bytes(hashlib.sha256(o + a).digest()[-6:], "big")

    def commitment_number_of(self, tx):
        if len(tx.vin) != 1 or tx.vin[0].nSequence >> 24 != 0x80 or tx.nLockTime >> 24 != 0x20:
            return None
        obscured = ((tx.vin[0].nSequence & 0xffffff) << 24) | (tx.nLockTime & 0xffffff)
        return obscured ^ self.obscure()

    def htlc_tree(self, holder, h, rev_hash):
        hp = self.me if holder == "local" else self.them
        cp_side = "remote" if holder == "local" else "local"
        ph = bytes.fromhex(h["payment_hash"])
        if self.is_hc_secp:
            if h["offerer"] == hp:
                return self.scripts.offered_htlc_tree(
                    ph, self.pub(holder, "htlc"), self.pub(holder, "htlc_secp"),
                    self.pub(cp_side, "htlc"), self.pub(cp_side, "htlc_secp"),
                    rev_hash, self.pub(cp_side, "revocation"), self.pub(cp_side, "revocation_secp"))
            return self.scripts.received_htlc_tree(
                ph, h["cltv_expiry"], self.pub(holder, "htlc"), self.pub(holder, "htlc_secp"),
                self.pub(cp_side, "htlc"), self.pub(cp_side, "htlc_secp"),
                rev_hash, self.pub(cp_side, "revocation"), self.pub(cp_side, "revocation_secp"))
        if h["offerer"] == hp:
            return self.scripts.offered_htlc_tree(ph, self.pub(holder, "htlc"), self.pub(cp_side, "htlc"),
                                                  rev_hash, self.pub(cp_side, "revocation"))
        return self.scripts.received_htlc_tree(ph, h["cltv_expiry"], self.pub(holder, "htlc"), self.pub(cp_side, "htlc"),
                                               rev_hash, self.pub(cp_side, "revocation"))

    def delayed_tree(self, holder, rev_hash):
        cp_side = "remote" if holder == "local" else "local"
        if self.is_hc_secp:
            return self.scripts.to_local_tree(
                self.pub(holder, "delayed"), self.pub(holder, "delayed_secp"),
                self.delay_of(holder), rev_hash,
                self.pub(cp_side, "revocation"), self.pub(cp_side, "revocation_secp"))
        return self.scripts.to_local_tree(self.pub(holder, "delayed"), self.delay_of(holder), rev_hash,
                                          self.pub(cp_side, "revocation"))

    def remote_tree(self, cp_side):
        if self.is_hc_secp:
            return self.scripts.to_remote_tree(self.pub(cp_side, "payment"), self.pub(cp_side, "payment_secp"))
        if self.proposal == "hashstone":
            return self.scripts.to_remote_tree(self.pub(cp_side, "payment"))
        return self.scripts.to_remote_tree(self.pub(cp_side, "payment"), self.pub(cp_side, "payment_ecc"))

    def htlc_tx_fee(self, holder, h, rev_hash):
        hp = self.me if holder == "local" else self.them
        offered = h["offerer"] == hp
        htree = self.htlc_tree(holder, h, rev_hash)
        leaf = htree.leaves["timeout" if offered else "success"]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(0, 0), nSequence=0)]
        tx.vout = [CTxOut(0, self.delayed_tree(holder, rev_hash).scriptPubKey)]
        stack = dummy_sig_stack(leaf, 2, proposal=self.proposal) + ([] if offered else [bytes(32)])
        return self.d["feerate"] * vsize_with(tx, [(stack, leaf)])

    def commitment(self, holder, n, snap, rev_hash):
        """The commitment transaction of `holder` ("local" or "remote") number n, and
        what each of its outputs is, in output order."""
        hp = self.me if holder == "local" else self.them
        cp = other(hp)
        cp_side = "remote" if holder == "local" else "local"
        outs = []
        for h in snap["htlcs"]:
            amount = h["amount_msat"] // 1000
            if amount - self.htlc_tx_fee(holder, h, rev_hash) < self.d["dust_limit"]:
                continue  # trimmed: its amount goes to fees
            outs.append({"kind": "htlc", "htlc": h, "amount": amount, "cltv": h["cltv_expiry"],
                         "tree": self.htlc_tree(holder, h, rev_hash)})
        local_tree = self.delayed_tree(holder, rev_hash)
        remote_tree = self.remote_tree(cp_side)

        tx = CTransaction()
        tx.version = 3 if self.truc else 2
        obscured = n ^ self.obscure()
        tx.vin = [CTxIn(self.funding_outpoint(), nSequence=(0x80 << 24) | ((obscured >> 24) & 0xffffff))]
        tx.nLockTime = (0x20 << 24) | (obscured & 0xffffff)
        if self.truc:
            # Zero-fee TRUC v3 commitment with a 0-sat Pay-to-Anchor output for CPFP.
            fee = 0
            outs.append({"kind": "anchor", "amount": 0, "spk": bytes(PAY_TO_ANCHOR)})
        else:
            tx.vout = [CTxOut(0, o["tree"].scriptPubKey) for o in outs] + \
                      [CTxOut(0, local_tree.scriptPubKey), CTxOut(0, remote_tree.scriptPubKey)]
            leaf = self.funding_info().leaves["pqc"]
            fee = self.d["feerate"] * vsize_with(tx, [(dummy_sig_stack(leaf, 2, proposal=self.proposal), leaf)])

        bal = {p: snap["bal"][p] // 1000 for p in ("opener", "accepter")}
        if bal["opener"] < fee:
            raise ValueError(f"opener cannot pay the commitment fee of {fee} sat")
        bal["opener"] -= fee
        if bal[hp] >= self.d["dust_limit"]:
            outs.append({"kind": "to_local", "amount": bal[hp], "tree": local_tree})
        if bal[cp] >= self.d["dust_limit"]:
            outs.append({"kind": "to_remote", "amount": bal[cp], "tree": remote_tree})
        outs.sort(key=bip69_key)
        tx.vout = [CTxOut(o["amount"], o["tree"].scriptPubKey if o.get("tree") else o["spk"]) for o in outs]
        return tx, outs

    def commitment_sighash(self, tx):
        return sighash(tx, [self.funding_txout()], 0, self.funding_info().leaves["pqc"], proposal=self.proposal)

    def commitment_sighash_secp(self, tx):
        return sighash_secp(tx, [self.funding_txout()], 0, self.funding_info().leaves["pqc"]) if self.is_hc_secp else None

    def htlc_txs(self, holder, commit_tx, outs, rev_hash):
        """HTLC-timeout and HTLC-success transactions of a commitment, by HTLC id."""
        hp = self.me if holder == "local" else self.them
        res = {}
        for i, o in enumerate(outs):
            if o["kind"] != "htlc":
                continue
            h = o["htlc"]
            offered = h["offerer"] == hp
            tx = CTransaction()
            tx.version = 2
            tx.vin = [CTxIn(COutPoint(commit_tx.txid_int, i), nSequence=0)]
            fee = self.htlc_tx_fee(holder, h, rev_hash)
            tx.vout = [CTxOut(o["amount"] - fee, self.delayed_tree(holder, rev_hash).scriptPubKey)]
            tx.nLockTime = h["cltv_expiry"] if offered else 0
            leaf = o["tree"].leaves["timeout" if offered else "success"]
            res[h["id"]] = {"tx": tx, "vout": i, "leaf": leaf, "offered": offered,
                            "spent": commit_tx.vout[i], "htlc": h}
        return res

    def htlc_sighash(self, htx):
        return sighash(htx["tx"], [htx["spent"]], 0, htx["leaf"], proposal=self.proposal)

    def htlc_sighash_secp(self, htx):
        return sighash_secp(htx["tx"], [htx["spent"]], 0, htx["leaf"]) if self.is_hc_secp else None

    def sign_remote_commitment(self, n, snap, rev_hash, peer_nonces=None):
        """Our signatures for the counterparty's commitment n: one of the funding
        input, one of each HTLC transaction."""
        tx, outs = self.commitment("remote", n, snap, rev_hash)
        htxs = sorted(self.htlc_txs("remote", tx, outs, rev_hash).items())
        if self.is_musig2:
            assert peer_nonces is not None
            sig = self._musig2_sign_for_peer("funding", "remote", bytes.fromhex(peer_nonces["funding"]),
                                             self.commitment_sighash(tx), self.commitment_sighash_secp(tx))
            htlc_sigs = {}
            for hid, htx in htxs:
                htlc_sigs[str(hid)] = self._musig2_sign_for_peer(
                    "htlc", "remote", bytes.fromhex(peer_nonces["htlcs"][str(hid)]),
                    self.htlc_sighash(htx), self.htlc_sighash_secp(htx)).hex()
            return tx, sig, htlc_sigs
        sig = self.sign_pqc("funding", self.commitment_sighash(tx), self.commitment_sighash_secp(tx))
        htlc_sigs = {}
        for hid, htx in htxs:
            htlc_sigs[str(hid)] = self.sign_pqc("htlc", self.htlc_sighash(htx), self.htlc_sighash_secp(htx)).hex()
        return tx, sig, htlc_sigs

    def verify_local_commitment(self, n, snap, sig, htlc_sigs, local_pubnonces=None):
        rev_hash = self.keys.revocation_hash(n)
        tx, outs = self.commitment("local", n, snap, rev_hash)
        htxs = self.htlc_txs("local", tx, outs, rev_hash)
        if set(map(int, htlc_sigs)) != set(htxs):
            raise ValueError("HTLC signatures do not match the HTLC outputs")
        if self.is_musig2:
            assert local_pubnonces is not None
            if not self._musig2_verify_from_peer("funding", "local", bytes.fromhex(local_pubnonces["funding"]),
                                                 sig, self.commitment_sighash(tx), self.commitment_sighash_secp(tx)):
                raise ValueError(f"bad MuSig2/SHRINCS signature for our commitment {n}")
            for hid, htx in htxs.items():
                if not self._musig2_verify_from_peer(
                        "htlc", "local", bytes.fromhex(local_pubnonces["htlcs"][str(hid)]),
                        bytes.fromhex(htlc_sigs[str(hid)]), self.htlc_sighash(htx), self.htlc_sighash_secp(htx)):
                    raise ValueError(f"bad MuSig2/SHRINCS signature for HTLC {hid}")
            return tx
        if not self.verify_remote_pqc("funding", self.commitment_sighash(tx), sig, self.commitment_sighash_secp(tx)):
            raise ValueError(f"bad signature for our commitment {n}")
        for hid, htx in htxs.items():
            if not self.verify_remote_pqc("htlc", self.htlc_sighash(htx), bytes.fromhex(htlc_sigs[str(hid)]),
                                          self.htlc_sighash_secp(htx)):
                raise ValueError(f"bad signature for the HTLC transaction of HTLC {hid}")
        return tx

    def signed_local_commitment(self, lc, *, stateless=False):
        """Our commitment from a stored local_commit, with both signatures. Signs it:
        a SHRINCS signature, so call only to broadcast."""
        rev_hash = self.keys.revocation_hash(lc["n"])
        tx, outs = self.commitment("local", lc["n"], lc["snap"], rev_hash)
        if self.is_musig2:
            our_sn = bytes.fromhex(lc["musig2_secnonces"]["funding"])
            agg_sig, our_sh, peer_sh = self._musig2_complete(
                "funding", "local", our_sn, bytes.fromhex(lc["sig"]),
                self.commitment_sighash(tx), self.commitment_sighash_secp(tx), stateless=stateless)
            sh1, sh2 = (our_sh, peer_sh) if self.local_first() else (peer_sh, our_sh)
            set_witness(tx, 0, [sh2, sh1, agg_sig], self.funding_info().leaves["pqc"])
            return tx, outs
        local_sig = self.sign_pqc("funding", self.commitment_sighash(tx), self.commitment_sighash_secp(tx), stateless=stateless)
        set_witness(tx, 0, self.funding_witness(local_sig, bytes.fromhex(lc["sig"])), self.funding_info().leaves["pqc"])
        return tx, outs

    def signed_htlc_tx(self, lc, htx, preimage=None):
        """Our HTLC transaction with the counterparty's stored signature and ours."""
        hid = str(htx["htlc"]["id"])
        remote_sig = bytes.fromhex(lc["htlc_sigs"][hid])
        if self.is_musig2:
            our_sn = bytes.fromhex(lc["musig2_secnonces"]["htlcs"][hid])
            agg_sig, our_sh, peer_sh = self._musig2_complete(
                "htlc", "local", our_sn, remote_sig,
                self.htlc_sighash(htx), self.htlc_sighash_secp(htx))
            stack = [peer_sh, our_sh, agg_sig] + ([] if htx["offered"] else [preimage])
            tx = CTransaction(htx["tx"])
            set_witness(tx, 0, stack, htx["leaf"])
            return tx
        local_sig = self.sign_pqc("htlc", self.htlc_sighash(htx), self.htlc_sighash_secp(htx))
        # timeout/success: holder is key 1, remote is key 2; preimage on top for success.
        stack = self.sig_stack_2(local_sig, remote_sig) + ([] if htx["offered"] else [preimage])
        tx = CTransaction(htx["tx"])
        set_witness(tx, 0, stack, htx["leaf"])
        return tx

    def with_funding(self, txid, vout, funding_sat, local_funding_keys=None, remote_funding_keys=None, keys=None):
        """Return a Channel view bound to a candidate funding outpoint and/or rotated funding keys."""
        nd = dict(self.d)
        nd["funding_txid"] = txid
        nd["funding_vout"] = vout
        nd["funding_sat"] = funding_sat
        if local_funding_keys is not None:
            nd["local_keys"] = {**self.d["local_keys"], **local_funding_keys}
        if remote_funding_keys is not None:
            nd["remote_keys"] = {**self.d["remote_keys"], **remote_funding_keys}
        return Channel(nd, keys or self.keys)

    # ---- cooperative close & splicing ----
    def closing_tx(self, fee):
        snap = self.d["snap"]
        assert not snap["htlcs"]
        outs = []
        for party in ("opener", "accepter"):
            amount = snap["bal"][party] // 1000 - (fee if party == "opener" else 0)
            if amount >= self.d["dust_limit"]:
                spk = bytes.fromhex(self.d["shutdown"][party])
                outs.append({"amount": amount, "spk": spk})
        outs.sort(key=bip69_key)
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(self.funding_outpoint(), nSequence=SEQUENCE_RBF)]
        tx.vout = [CTxOut(o["amount"], o["spk"]) for o in outs]
        return tx

    def closing_fee(self, leaf_name):
        leaf = self.funding_info().leaves[leaf_name]
        tx = self.closing_tx(0)
        prop = self.proposal if leaf_name == "pqc" else "dual-leaf"
        return self.d["feerate"] * vsize_with(tx, [(dummy_sig_stack(leaf, 2, proposal=prop), leaf)])

    def funding_spend_sign(self, tx, spent, leaf_name="pqc", *, musig2_secnonce=None, musig2_aggnonce=None):
        """Sign vin[0] (the 2-of-2 funding input) of a closing or splice transaction."""
        leaf = self.funding_info().leaves[leaf_name]
        m = sighash(tx, spent, 0, leaf, proposal=self.proposal)
        if leaf_name == "pqc":
            if self.is_musig2:
                ms = sighash_secp(tx, spent, 0, leaf)
                _, ctx = self.musig2_ctx("funding")
                psig = musig2.sign(musig2_secnonce, self.keys.secp["funding"].seckey, musig2_aggnonce, ctx, ms)
                sh_sig = self.keys.shrincs["funding"].sign(m, ctx=HASHSTONE_CTX)
                return psig + sh_sig
            ms = sighash_secp(tx, spent, 0, leaf) if self.is_hc_secp else None
            return self.sign_pqc("funding", m, ms)
        return self.keys.p521["funding_ecc"].sign(m) + bytes([SIGHASH_ALL])

    def funding_spend_verify(self, tx, spent, leaf_name, sig, *, peer_pubnonce=None, musig2_aggnonce=None):
        """Verify peer's signature for vin[0] of a closing or splice transaction."""
        leaf = self.funding_info().leaves[leaf_name]
        m = sighash(tx, spent, 0, leaf, proposal=self.proposal)
        if leaf_name == "pqc":
            if self.is_musig2:
                ms = sighash_secp(tx, spent, 0, leaf)
                _, ctx = self.musig2_ctx("funding")
                psig, sh_sig = sig[:MUSIG2_PSIG_SIZE], sig[MUSIG2_PSIG_SIZE:]
                return (musig2.partial_sig_verify(psig, peer_pubnonce, self.pub("remote", "funding_secp"),
                                                  musig2_aggnonce, ctx, ms)
                        and verify_hashstone(self.pub("remote", "funding"), m, sh_sig))
            ms = sighash_secp(tx, spent, 0, leaf) if self.is_hc_secp else None
            return self.verify_remote_pqc("funding", m, sig, ms)
        return verify_ecc(self.pub("remote", "funding_ecc"), m, sig)

    def funding_spend_witness_musig2(self, tx, spent, local_sig, remote_sig, musig2_aggnonce):
        leaf = self.funding_info().leaves["pqc"]
        ms = sighash_secp(tx, spent, 0, leaf)
        _, ctx = self.musig2_ctx("funding")
        agg_sig = musig2.partial_sig_agg([local_sig[:MUSIG2_PSIG_SIZE], remote_sig[:MUSIG2_PSIG_SIZE]],
                                         musig2_aggnonce, ctx, ms)
        our_sh, peer_sh = local_sig[MUSIG2_PSIG_SIZE:], remote_sig[MUSIG2_PSIG_SIZE:]
        sh1, sh2 = (our_sh, peer_sh) if self.local_first() else (peer_sh, our_sh)
        return [sh2, sh1, agg_sig]

    def closing_sign(self, tx, leaf_name, *, musig2_secnonce=None, musig2_aggnonce=None):
        return self.funding_spend_sign(tx, [self.funding_txout()], leaf_name,
                                       musig2_secnonce=musig2_secnonce, musig2_aggnonce=musig2_aggnonce)

    def closing_verify(self, tx, leaf_name, sig, *, peer_pubnonce=None, musig2_aggnonce=None):
        return self.funding_spend_verify(tx, [self.funding_txout()], leaf_name, sig,
                                         peer_pubnonce=peer_pubnonce, musig2_aggnonce=musig2_aggnonce)

    def closing_witness_musig2(self, tx, local_sig, remote_sig, musig2_aggnonce):
        return self.funding_spend_witness_musig2(tx, [self.funding_txout()], local_sig, remote_sig, musig2_aggnonce)

    def splice_out_tx(self, out_sat, dest_spk, new_funding_spk, leaf_name="pqc"):
        """Build an unsigned 1-in, 2-out splice-out transaction spending the current
        funding output to vout[0]=new_funding_spk and vout[1]=dest_spk (out_sat)."""
        if out_sat < self.d["dust_limit"]:
            raise ValueError(f"splice-out amount {out_sat} sat below dust limit")
        leaf = self.funding_info().leaves[leaf_name]
        prop = self.proposal if leaf_name == "pqc" else "dual-leaf"
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(self.funding_outpoint(), nSequence=SEQUENCE_RBF)]
        tx.vout = [CTxOut(0, new_funding_spk), CTxOut(out_sat, dest_spk)]
        fee = self.d["feerate"] * vsize_with(tx, [(dummy_sig_stack(leaf, 2, proposal=prop), leaf)])
        new_funding_sat = self.d["funding_sat"] - out_sat - fee
        if new_funding_sat < 20_000:
            raise ValueError(f"remaining funding {new_funding_sat} sat too small after splice-out")
        tx.vout[0].nValue = new_funding_sat
        return tx, 0, new_funding_sat, fee

    def splice_expected_fee(self, tx, leaf_name="pqc", wallet_leaf=None):
        """Minimum expected fee for a splice tx with vin[0]=funding and vin[1:]=P2MR wallet inputs."""
        fleaf = self.funding_info().leaves[leaf_name]
        fprop = self.proposal if leaf_name == "pqc" else "dual-leaf"
        wits = [(dummy_sig_stack(fleaf, 2, proposal=fprop), fleaf)]
        for _ in range(1, len(tx.vin)):
            assert wallet_leaf is not None
            wits.append((dummy_sig_stack(wallet_leaf, 1, proposal=self.proposal), wallet_leaf))
        return self.d["feerate"] * vsize_with(tx, wits)


def build_sweep(inputs, dest_spk, feerate):
    """A transaction spending P2MR outputs to dest_spk.

    Each input is a dict: txid (hex), vout, txout (CTxOut), leaf, sequence,
    signer (sighash[, sighash_secp] -> witness signature stack items or bytes),
    top (elements pushed above the signature(s), such as a preimage), and
    optionally cltv, proposal, and hybrid (bool)."""
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(int(i["txid"], 16), i["vout"]), nSequence=i["sequence"]) for i in inputs]
    tx.nLockTime = max([i.get("cltv", 0) for i in inputs])
    total = sum(i["txout"].nValue for i in inputs)
    tx.vout = [CTxOut(0, dest_spk)]
    fee = feerate * vsize_with(
        tx, [(dummy_sig_stack(i["leaf"], 1, proposal=i.get("proposal", "dual-leaf")) + i["top"], i["leaf"]) for i in inputs])
    if total - fee < DUST_LIMIT:
        raise ValueError(f"sweep of {total} sat cannot pay its fee of {fee} sat")
    tx.vout[0].nValue = total - fee
    spent = [i["txout"] for i in inputs]
    for n, i in enumerate(inputs):
        prop = i.get("proposal", "dual-leaf")
        m = sighash(tx, spent, n, i["leaf"], proposal=prop)
        if i.get("hybrid"):
            sig_items = i["signer"](m, sighash_secp(tx, spent, n, i["leaf"]))
        else:
            s = i["signer"](m)
            sig_items = list(s) if isinstance(s, (list, tuple)) else [s]
        set_witness(tx, n, sig_items + i["top"], i["leaf"])
    return tx
