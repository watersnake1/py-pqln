"""A one-address P2MR wallet, so channels can be funded and CPFP-bumped with P2MR coins.

- Dual-Leaf P2MR (0x01 / 0x03 / 0x07): 2-leaf P2MR tree (0xc2 PQC leaf + 0xc4 P-521 leaf).
- Hashcover: single-leaf 0xc0 P2MR tree: `<SHRINCS_48> OP_CHECKSHRINCS` (ctrl = 0xc1).
- Hashcover hybrid / MuSig2: single-leaf 0xc0 P2MR tree:
  `<secp_32> OP_CHECKSIGVERIFY <SHRINCS_48> OP_CHECKSHRINCS` (ctrl = 0xc1).

Coins are found with bitcoind's `scantxoutset`, so only confirmed coins count.
Inputs are signed through the SHRINCS leaf with a counter-persisted key."""
import hashlib
import math
import os
import time

from . import scripts, scripts_hashcover, scripts_hashcover_hybrid
from .chain import RPCError
from .channel import DUST_LIMIT, dummy_sig_stack, normalize_proposal, set_witness, sighash, sighash_secp, vsize_with
from .fw import (
    KEY_TYPE_HYBRID,
    KEY_TYPE_HYBRID_SECP256K1,
    LEAF_VERSION_ECC,
    LEAF_VERSION_PQC,
    LEAF_VERSION_TAPSCRIPT,
    PAY_TO_ANCHOR,
    COutPoint,
    CScript,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    OP_CHECKSHRINCS,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    SIGHASH_ALL,
)
from .keys import HASHCOVER_CTX, P521Key, Secp256k1Key, ShrincsSigner

SEQUENCE_RBF = 0xfffffffd
TRUC_CHILD_MAX_VSIZE = 1000


class PqWallet:
    def __init__(self, node_seed, keydir, rpc, proposal="dual-leaf"):
        os.makedirs(keydir, exist_ok=True)
        self.rpc = rpc
        proposal = normalize_proposal(proposal)
        self.proposal = proposal
        state_name = "wallet-shrincs.json" if proposal == "dual-leaf" else f"wallet-shrincs-{proposal}.json"
        seed_tag = b"pqln/wallet/shrincs" if proposal == "dual-leaf" else f"pqln/wallet/shrincs/{proposal}".encode()
        self.shrincs = ShrincsSigner(os.path.join(keydir, state_name),
                                     hashlib.sha384(node_seed + seed_tag).digest())
        self.secp = None
        self.p521_pqc = None
        if proposal in ("hashcover-hybrid", "hashcover-musig2"):
            self.p521 = None
            self.secp = Secp256k1Key(hashlib.sha256(node_seed + f"pqln/wallet/secp256k1/{proposal}".encode()).digest())
            self.tree = scripts_hashcover_hybrid.tree([
                ("pqc", CScript([self.secp.pubkey, OP_CHECKSIGVERIFY, self.shrincs.pubkey, OP_CHECKSHRINCS]), LEAF_VERSION_TAPSCRIPT),
            ])
        elif proposal == "hashcover":
            self.p521 = None
            self.tree = scripts_hashcover.tree([
                ("pqc", CScript([self.shrincs.pubkey, OP_CHECKSHRINCS]), LEAF_VERSION_TAPSCRIPT),
            ])
        elif proposal == "dual-leaf-0x03":
            self.p521 = P521Key(hashlib.sha256(node_seed + b"pqln/wallet/p521/dual-leaf-0x03").digest())
            self.p521_pqc = P521Key(hashlib.sha256(node_seed + b"pqln/wallet/p521_pqc/dual-leaf-0x03").digest())
            pk = bytes([KEY_TYPE_HYBRID]) + self.shrincs.pubkey + self.p521_pqc.pubkey
            self.tree = scripts.tree([
                ("pqc", CScript([pk, OP_CHECKSIG]), LEAF_VERSION_PQC),
                ("ecc", CScript([self.p521.pubkey, OP_CHECKSIG]), LEAF_VERSION_ECC),
            ])
        elif proposal == "dual-leaf-0x07":
            self.p521 = P521Key(hashlib.sha256(node_seed + b"pqln/wallet/p521/dual-leaf-0x07").digest())
            self.p521_pqc = P521Key(hashlib.sha256(node_seed + b"pqln/wallet/p521_pqc/dual-leaf-0x07").digest())
            self.secp = Secp256k1Key(hashlib.sha256(node_seed + b"pqln/wallet/secp256k1/dual-leaf-0x07").digest())
            pk = bytes([KEY_TYPE_HYBRID_SECP256K1]) + self.shrincs.pubkey + self.p521_pqc.pubkey + self.secp.pubkey
            self.tree = scripts.tree([
                ("pqc", CScript([pk, OP_CHECKSIG]), LEAF_VERSION_PQC),
                ("ecc", CScript([self.p521.pubkey, OP_CHECKSIG]), LEAF_VERSION_ECC),
            ])
        else:
            self.p521 = P521Key(hashlib.sha256(node_seed + b"pqln/wallet/p521").digest())
            self.tree = scripts.tree([
                ("pqc", CScript([self.shrincs.pqc_pubkey, OP_CHECKSIG]), LEAF_VERSION_PQC),
                ("ecc", CScript([self.p521.pubkey, OP_CHECKSIG]), LEAF_VERSION_ECC),
            ])
        self.spk = bytes(self.tree.scriptPubKey)
        self.reserved = set()

    def address(self):
        return self.rpc.decodescript(self.spk.hex())["address"]

    def utxos(self):
        for _ in range(30):
            try:
                res = self.rpc.scantxoutset("start", [f"raw({self.spk.hex()})"])
                return [u for u in res["unspents"] if (u["txid"], u["vout"]) not in self.reserved]
            except RPCError as e:
                if "Scan already in progress" in str(e):
                    time.sleep(0.5)
                    continue
                raise
        raise RuntimeError("scantxoutset timed out waiting for another scan")

    def balance(self):
        return sum(round(u["amount"] * 1e8) for u in self.utxos())

    def _sign_input(self, tx, spent, i, leaf):
        m = sighash(tx, spent, i, leaf, proposal=self.proposal)
        if self.proposal in ("hashcover-hybrid", "hashcover-musig2"):
            ms = sighash_secp(tx, spent, i, leaf)
            return [self.shrincs.sign(m, ctx=HASHCOVER_CTX), self.secp.sign(ms)]
        if self.proposal == "hashcover":
            return [self.shrincs.sign(m, ctx=HASHCOVER_CTX)]
        if self.proposal == "dual-leaf-0x03":
            p521_sig = self.p521_pqc.sign(m)
            return [p521_sig + self.shrincs.sign(m + p521_sig) + bytes([SIGHASH_ALL])]
        if self.proposal == "dual-leaf-0x07":
            secp_sig = self.secp.sign(m)
            p521_sig = self.p521_pqc.sign(m + secp_sig)
            return [secp_sig + p521_sig + self.shrincs.sign(m + secp_sig + p521_sig) + bytes([SIGHASH_ALL])]
        return [self.shrincs.sign(m) + bytes([SIGHASH_ALL])]

    def fund(self, outputs, feerate):
        """An unsigned transaction paying `outputs` (CTxOut) from this wallet, with
        change back to it, and the outputs it spends. Reserves the coins."""
        leaf = self.tree.leaves["pqc"]
        coins = sorted(self.utxos(), key=lambda u: -u["amount"])
        need = sum(o.nValue for o in outputs)
        tx = CTransaction()
        tx.version = 2
        tx.vout = list(outputs) + [CTxOut(0, self.spk)]
        chosen = []
        for u in coins:
            chosen.append(u)
            tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), c["vout"]), nSequence=SEQUENCE_RBF) for c in chosen]
            have = sum(round(c["amount"] * 1e8) for c in chosen)
            fee = feerate * vsize_with(tx, [(dummy_sig_stack(leaf, 1, proposal=self.proposal), leaf)] * len(chosen))
            if have >= need + fee:
                break
        else:
            raise ValueError(f"P2MR wallet has {sum(round(c['amount'] * 1e8) for c in coins)} sat, needs {need} plus fees")
        change = have - need - fee
        if change < DUST_LIMIT:
            tx.vout.pop()
        else:
            tx.vout[-1].nValue = change
        spent = [CTxOut(round(c["amount"] * 1e8), self.spk) for c in chosen]
        self.reserved.update((c["txid"], c["vout"]) for c in chosen)
        return tx, spent

    def sweep_all(self, dest_spk, feerate):
        """An unsigned transaction moving every confirmed coin of this wallet to dest_spk (one output,
        no change), and the outputs it spends. Reserves the coins."""
        leaf = self.tree.leaves["pqc"]
        coins = self.utxos()
        if not coins:
            raise ValueError("the P2MR wallet has no confirmed coins")
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), c["vout"]), nSequence=SEQUENCE_RBF) for c in coins]
        tx.vout = [CTxOut(0, CScript(dest_spk))]
        have = sum(round(c["amount"] * 1e8) for c in coins)
        fee = math.ceil(feerate * vsize_with(tx, [(dummy_sig_stack(leaf, 1, proposal=self.proposal), leaf)] * len(coins)))
        if have - fee < DUST_LIMIT:
            raise ValueError(f"P2MR wallet has {have} sat; that does not cover the {fee} sat fee")
        tx.vout[0].nValue = have - fee
        spent = [CTxOut(round(c["amount"] * 1e8), self.spk) for c in coins]
        self.reserved.update((c["txid"], c["vout"]) for c in coins)
        return tx, spent

    def sign_inputs(self, tx, spent, indices):
        leaf = self.tree.leaves["pqc"]
        for i in indices:
            set_witness(tx, i, self._sign_input(tx, spent, i, leaf), leaf)
        return tx

    def sign(self, tx, spent):
        return self.sign_inputs(tx, spent, range(len(tx.vin)))

    def select_for_splice(self, funding_in, funding_leaf, new_funding_out, delta_sat, feerate, funding_proposal=None):
        """Build an unsigned splice-in transaction spending funding_in (vin[0]) plus
        confirmed P2MR wallet UTXOs (vin[1:]) covering delta_sat + full splice fee.
        Outputs: vout[0] = new_funding_out, optional vout[1] = change to self.spk."""
        wleaf = self.tree.leaves["pqc"]
        fprop = funding_proposal or self.proposal
        coins = sorted(self.utxos(), key=lambda u: -u["amount"])
        tx = CTransaction()
        tx.version = 2
        tx.vout = [new_funding_out, CTxOut(0, self.spk)]
        chosen = []
        for u in coins:
            chosen.append(u)
            tx.vin = [funding_in] + [
                CTxIn(COutPoint(int(c["txid"], 16), c["vout"]), nSequence=SEQUENCE_RBF) for c in chosen
            ]
            have = sum(round(c["amount"] * 1e8) for c in chosen)
            wits = [(dummy_sig_stack(funding_leaf, 2, proposal=fprop), funding_leaf)] + [
                (dummy_sig_stack(wleaf, 1, proposal=self.proposal), wleaf) for _ in chosen
            ]
            fee = feerate * vsize_with(tx, wits)
            if have >= delta_sat + fee:
                break
        else:
            raise ValueError(
                f"P2MR wallet has {sum(round(c['amount'] * 1e8) for c in coins)} sat, needs {delta_sat} plus splice fee"
            )
        change = have - delta_sat - fee
        if change < DUST_LIMIT:
            tx.vout.pop()
            fee = have - delta_sat
        else:
            tx.vout[1].nValue = change
        wallet_spent = [CTxOut(round(c["amount"] * 1e8), self.spk) for c in chosen]
        self.reserved.update((c["txid"], c["vout"]) for c in chosen)
        return tx, wallet_spent, fee

    def build_cpfp_truc(self, parent_tx, anchor_vout, feerate):
        """Build and sign a v3 TRUC CPFP child spending the parent's 0-sat P2A anchor
        plus one confirmed P2MR UTXO from this wallet, paying fees for parent + child."""
        leaf = self.tree.leaves["pqc"]
        parent_vb = parent_tx.get_vsize()
        coins = sorted(self.utxos(), key=lambda u: -u["amount"])
        if not coins:
            raise ValueError("P2MR wallet has no confirmed UTXOs to CPFP the TRUC commitment")
        coin = coins[0]
        have = round(coin["amount"] * 1e8)

        child = CTransaction()
        child.version = 3
        child.vin = [
            CTxIn(COutPoint(parent_tx.txid_int, anchor_vout), nSequence=SEQUENCE_RBF),
            CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]), nSequence=SEQUENCE_RBF),
        ]
        child.vout = [CTxOut(0, self.spk)]

        # Measure exact child vsize with empty P2A witness on vin[0] and dummy sig on vin[1].
        probe = CTransaction(child)
        probe.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        set_witness(probe, 1, dummy_sig_stack(leaf, 1, proposal=self.proposal), leaf)
        child_vb = probe.get_vsize()
        assert child_vb <= TRUC_CHILD_MAX_VSIZE, f"TRUC child {child_vb} vB exceeds {TRUC_CHILD_MAX_VSIZE} vB limit"

        fee = feerate * (parent_vb + child_vb)
        change = have - fee
        if change < DUST_LIMIT:
            raise ValueError(f"P2MR UTXO of {have} sat cannot pay TRUC package fee of {fee} sat")
        child.vout[0].nValue = change

        spent = [CTxOut(0, PAY_TO_ANCHOR), CTxOut(have, self.spk)]
        child.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        set_witness(child, 1, self._sign_input(child, spent, 1, leaf), leaf)
        self.reserved.add((coin["txid"], coin["vout"]))
        return child
