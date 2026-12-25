"""A Lightning node whose channels are signed with SHRINCS, over P2MR.

One process per node. It listens for peers (JSON lines over TCP) and for control
requests (one JSON line per request) on localhost, and polls bitcoind.

Channel updates are serialized: one side proposes updates and a
commitment_signed, the other answers revoke_and_ack and commitment_signed, the
first answers revoke_and_ack. Proposals that cross are not handled."""
import argparse
import asyncio
import copy
import hashlib
import json
import logging
import os
import secrets
import traceback

from . import channel as chanmod
from . import musig2
from .chain import BitcoinRPC, RPCError
from .channel import DUST_LIMIT, PROPOSALS, RETIRED_PROPOSALS, Channel, build_sweep, other
from .fw import (
    KEY_TYPE_HYBRID,
    KEY_TYPE_HYBRID_SECP256K1,
    KEY_TYPE_SHRINCS,
    SIGHASH_ALL,
    CScript,
    CTxOut,
    tx_from_hex,
)
from .keys import ChannelKeys, _atomic_write
from .wallet import PqWallet

log = logging.getLogger("pqln")

MIN_FINAL_CLTV = 10
CLTV_DELTA = 40
SEQUENCE_RBF = 0xfffffffd


class ProtocolError(Exception):
    pass


def sha256(b):
    return hashlib.sha256(b).digest()


def _witness_spk(spk_hex, what):
    """A witness-program scriptPubKey from hex (any version), or ProtocolError."""
    try:
        spk = bytes.fromhex(spk_hex)
    except (TypeError, ValueError):
        raise ProtocolError(f"{what} must be a scriptPubKey in hex") from None
    if not (4 <= len(spk) <= 42 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60) and spk[1] == len(spk) - 2):
        raise ProtocolError(f"{what} must be a witness-program scriptPubKey (hex)")
    return spk


class Peer:
    def __init__(self, node, reader, writer):
        self.node = node
        self.reader = reader
        self.writer = writer
        self.node_id = None

    async def send(self, msg):
        log.info("-> %s %s", self.node_id and self.node_id[:8], msg["type"])
        self.writer.write((json.dumps(msg) + "\n").encode())
        await self.writer.drain()

    async def run(self):
        self.writer.write((json.dumps({"type": "init", "node_id": self.node.node_id, "network": self.node.network}) + "\n").encode())
        await self.writer.drain()
        line = await self.reader.readline()
        init = json.loads(line)
        if init.get("type") != "init" or init.get("network") != self.node.network:
            raise ProtocolError(f"bad init: {init}")
        self.node_id = init["node_id"]
        self.node.peers[self.node_id] = self
        log.info("peer %s connected", self.node_id)
        try:
            while True:
                line = await self.reader.readline()
                if not line:
                    break
                msg = json.loads(line)
                log.info("<- %s %s", self.node_id[:8], msg["type"])
                self.node.dispatch(self, msg)
        finally:
            if self.node.peers.get(self.node_id) is self:
                del self.node.peers[self.node_id]
            log.info("peer %s disconnected", self.node_id)


EXT_FUNDING_TIMEOUT = 540  # s; the peer waits 600 s for funding_created


class ChannelRuntime:
    """A channel's persisted state, keys, and the worker that runs its flows."""

    def __init__(self, node, d):
        self.node = node
        self.d = d
        self.keys = None
        self.ch = None
        self.q = asyncio.Queue()
        self.deferred = []
        self.tick_pending = False
        self.path = os.path.join(node.datadir, "channels", d["channel_id"] + ".json")
        # External funding (openext/fundext): the caller supplies the funding transaction.
        self.ext_request = None   # resolved with the funding address once the peer accepted
        self.ext_tx = None        # resolved by fundext with the unsigned funding transaction
        self.open_future = None

    @property
    def rpc(self):
        return self.node.rpc

    async def load_keys(self):
        if self.keys is None:
            base = await asyncio.to_thread(ChannelKeys, self.node.seed, os.path.join(self.node.datadir, "keys"), self.d["chan_index"])
            self.keys = base.at_funding_gen(self.d.get("funding_gen", 0))
            self.ch = Channel(self.d, self.keys)

    def save(self):
        _atomic_write(self.path, json.dumps(self.d, indent=1, sort_keys=True))

    async def send(self, msg):
        msg["channel_id"] = self.d["channel_id"]
        peer = self.node.peers.get(self.d["peer_id"])
        if peer is None:
            raise ProtocolError("peer not connected")
        await peer.send(msg)

    async def recv(self, *types, timeout=600):
        while True:
            kind, item = await asyncio.wait_for(self.q.get(), timeout)
            if kind == "cmd":
                self.deferred.append(item)
                continue
            if item["type"] == "error":
                raise ProtocolError(f"peer error: {item.get('message')}")
            if types and item["type"] not in types:
                raise ProtocolError(f"expected {types}, got {item['type']}")
            return item

    def command(self, name, *args):
        fut = asyncio.get_running_loop().create_future()
        self.q.put_nowait(("cmd", (name, args, fut)))
        return fut

    async def worker(self):
        if "local_keys" in self.d:
            await self.load_keys()
        while True:
            if self.deferred:
                kind, item = "cmd", self.deferred.pop(0)
            else:
                kind, item = await self.q.get()
            fut = None
            try:
                if kind == "cmd":
                    name, args, fut = item
                    res = await getattr(self, "cmd_" + name)(*args)
                    if fut and not fut.done():
                        fut.set_result(res)
                else:
                    await self.on_message(item)
            except Exception as e:
                log.error("channel %s: %s\n%s", self.d["channel_id"][:8], e, traceback.format_exc())
                if fut and not fut.done():
                    fut.set_exception(e)
                if kind == "msg" or not isinstance(e, ProtocolError):
                    try:
                        await self.send({"type": "error", "message": str(e)})
                    except Exception:
                        pass

    # ---------------------------------------------------------------- messages
    async def on_message(self, msg):
        t = msg["type"]
        if t == "open_channel":
            await self.flow_accept(msg)
        elif t == "channel_ready":
            self.d["remote_rev_hashes"]["1"] = msg["next_revocation_hash"]
            self.d["got_ready"] = True
            self.maybe_normal()
            self.save()
        elif t in ("update_add_htlc", "update_fulfill_htlc", "update_fail_htlc"):
            await self.respond_round(msg)
        elif t == "shutdown":
            await self.respond_close(msg)
        elif t == "splice_propose":
            await self.respond_splice(msg)
        elif t == "splice_locked":
            await self.on_splice_locked(msg)
        elif t == "error":
            log.error("peer error on %s: %s", self.d["channel_id"][:8], msg.get("message"))
        else:
            raise ProtocolError(f"unexpected {t}")

    def maybe_normal(self):
        if self.d.get("got_ready") and self.d.get("sent_ready") and self.d["state"] == "AWAITING_FUNDING":
            self.d["state"] = "NORMAL"
            log.info("channel %s is NORMAL", self.d["channel_id"][:8])

    # ---------------------------------------------------------------- opening
    def check_keys(self, keys, proposal="hashstone"):
        if proposal in ("hashstone", "hashstone-hybrid", "hashstone-musig2"):
            secp_len = 33 if proposal == "hashstone-musig2" else 32
            for role in ("funding", "htlc", "delayed", "payment", "revocation"):
                k = bytes.fromhex(keys[role])
                if len(k) != 48:
                    raise ProtocolError(f"bad Hashstone SHRINCS {role} key")
                if proposal in ("hashstone-hybrid", "hashstone-musig2"):
                    sk = bytes.fromhex(keys[f"{role}_secp"])
                    if len(sk) != secp_len:
                        raise ProtocolError(f"bad Hashstone secp256k1 {role}_secp key")
            return
        expected = {
            "dual-leaf": (49, KEY_TYPE_SHRINCS),
            "dual-leaf-0x03": (115, KEY_TYPE_HYBRID),
            "dual-leaf-0x07": (147, KEY_TYPE_HYBRID_SECP256K1),
        }[proposal]
        for role in ("funding", "htlc", "delayed", "payment", "revocation"):
            k = bytes.fromhex(keys[role])
            if len(k) != expected[0] or k[0] != expected[1]:
                raise ProtocolError(f"bad {proposal} {role} key")
        for role in ("funding_ecc", "payment_ecc"):
            if len(bytes.fromhex(keys[role])) != 66:
                raise ProtocolError(f"bad P-521 {role} key")

    def check_funding_keys(self, fkeys, proposal="hashstone"):
        if proposal in ("hashstone", "hashstone-hybrid", "hashstone-musig2"):
            secp_len = 33 if proposal == "hashstone-musig2" else 32
            expected_names = {"funding"} if proposal == "hashstone" else {"funding", "funding_secp"}
            if set(fkeys) != expected_names:
                raise ProtocolError(f"bad funding key set for {proposal}: {sorted(fkeys)}")
            if len(bytes.fromhex(fkeys["funding"])) != 48:
                raise ProtocolError("bad Hashstone SHRINCS funding key")
            if "funding_secp" in expected_names and len(bytes.fromhex(fkeys["funding_secp"])) != secp_len:
                raise ProtocolError("bad Hashstone secp256k1 funding_secp key")
            return
        expected = {
            "dual-leaf": (49, KEY_TYPE_SHRINCS),
            "dual-leaf-0x03": (115, KEY_TYPE_HYBRID),
            "dual-leaf-0x07": (147, KEY_TYPE_HYBRID_SECP256K1),
        }[proposal]
        if set(fkeys) != {"funding", "funding_ecc"}:
            raise ProtocolError(f"bad funding key set for {proposal}: {sorted(fkeys)}")
        k = bytes.fromhex(fkeys["funding"])
        if len(k) != expected[0] or k[0] != expected[1]:
            raise ProtocolError(f"bad {proposal} funding key")
        if len(bytes.fromhex(fkeys["funding_ecc"])) != 66:
            raise ProtocolError("bad P-521 funding_ecc key")

    def alloc_musig2_nonces(self, n, htlc_ids):
        """Generate and store fresh MuSig2 (secnonce, pubnonce) pairs for our local commitment n."""
        sn_f, pn_f = self.ch.musig2_gen_nonce("funding", "local")
        sec = {"funding": sn_f.hex(), "htlcs": {}}
        pub = {"funding": pn_f.hex(), "htlcs": {}}
        for hid in htlc_ids:
            sn_h, pn_h = self.ch.musig2_gen_nonce("htlc", "local")
            sec["htlcs"][str(hid)] = sn_h.hex()
            pub["htlcs"][str(hid)] = pn_h.hex()
        self.d.setdefault("pending_musig2", {})[str(n)] = {"sec": sec, "pub": pub}
        self.save()
        return pub

    async def await_external_funding(self, spk, address, funding_sat):
        """openext: publish the funding output, then wait for fundext's unsigned transaction.

        The transaction must pay exactly funding_sat to the funding output once, and spend only
        witness (segwit, Taproot or P2MR) outputs, so its txid cannot change when it is signed."""
        d = self.d
        loop = asyncio.get_running_loop()
        self.ext_tx = loop.create_future()
        d["funding_source"] = "external"
        self.save()
        self.ext_request.set_result({
            "channel_id": d["channel_id"], "funding_address": address, "funding_spk": spk.hex(),
            "funding_sat": funding_sat, "timeout_s": EXT_FUNDING_TIMEOUT,
        })
        try:
            unsigned = await asyncio.wait_for(self.ext_tx, EXT_FUNDING_TIMEOUT)
        except asyncio.TimeoutError:
            d["state"] = "ABANDONED"
            self.save()
            raise ProtocolError(f"no funding transaction within {EXT_FUNDING_TIMEOUT} s; channel abandoned")
        try:
            return self.check_external_funding(unsigned, spk, address, funding_sat)
        except Exception:
            d["state"] = "ABANDONED"  # the peer gave up on funding_created; nothing was signed
            self.save()
            raise

    def check_external_funding(self, unsigned, spk, address, funding_sat):
        tx = tx_from_hex(unsigned)
        hits = [i for i, o in enumerate(tx.vout) if bytes(o.scriptPubKey) == spk]
        if len(hits) != 1 or tx.vout[hits[0]].nValue != funding_sat:
            raise ProtocolError(f"funding tx must pay exactly {funding_sat} sat to {address} once")
        if not tx.vin:
            raise ProtocolError("funding tx has no inputs")
        for txin in tx.vin:
            prev = self.rpc.gettxout(f"{txin.prevout.hash:064x}", txin.prevout.n, True)
            if prev is None:
                raise ProtocolError(f"funding input {txin.prevout.hash:064x}:{txin.prevout.n} is unknown or spent")
            prog = bytes.fromhex(prev["scriptPubKey"]["hex"])
            if not (4 <= len(prog) <= 42 and (prog[0] == 0 or 0x51 <= prog[0] <= 0x60) and prog[1] == len(prog) - 2):
                raise ProtocolError("funding inputs must spend witness outputs (the txid must not change when signed)")
        self.d.update(funding_txid=tx.txid_hex, funding_vout=hits[0], funding_unsigned=unsigned)
        return hits[0], unsigned

    async def cmd_open(self, funding_sat, external=False):
        d = self.d
        proposal = d.get("proposal", "dual-leaf")
        await self.load_keys()
        d["local_keys"] = self.keys.public(proposal)
        self.save()
        await self.send({
            "type": "open_channel", "proposal": proposal, "truc": bool(d.get("truc", False)),
            "funding_sat": funding_sat, "feerate": d["feerate"],
            "dust_limit": d["dust_limit"], "to_self_delay": d["remote_delay"], "keys": d["local_keys"],
            "first_revocation_hash": self.keys.revocation_hash(0).hex(),
        })
        acc = await self.recv("accept_channel")
        self.check_keys(acc["keys"], proposal)
        d["remote_keys"] = acc["keys"]
        d["local_delay"] = acc["to_self_delay"]
        d["min_depth"] = acc["minimum_depth"]
        d["remote_rev_hashes"] = {"0": acc["first_revocation_hash"]}

        spk = bytes(self.ch.funding_info().scriptPubKey)
        address = self.rpc.decodescript(spk.hex())["address"]
        pqw = self.node.pq_wallet if self.node.pq_funding and not external else None
        if external:
            vout, unsigned = await self.await_external_funding(spk, address, funding_sat)
        elif pqw:
            ftx, fspent = pqw.fund([CTxOut(funding_sat, spk)], d["feerate"])
            unsigned = ftx.serialize().hex()
            d.update(funding_txid=ftx.txid_hex, funding_vout=0, funding_unsigned=unsigned, funding_source="p2mr",
                     funding_spent=[[o.nValue, bytes(o.scriptPubKey).hex()] for o in fspent])
            vout = 0
        else:
            raw = self.rpc.createrawtransaction([], [{address: f"{funding_sat / 1e8:.8f}"}])
            unsigned = self.rpc.fundrawtransaction(raw, {"fee_rate": d["feerate"], "lockUnspents": True})["hex"]
            tx = self.rpc.decoderawtransaction(unsigned)
            vout, = [o["n"] for o in tx["vout"] if o["scriptPubKey"]["hex"] == spk.hex()]
            d.update(funding_txid=tx["txid"], funding_vout=vout, funding_unsigned=unsigned, funding_source="core_wallet")
        d["snap"] = {"bal": {"opener": funding_sat * 1000, "accepter": 0}, "htlcs": [], "next_htlc_id": 0}

        peer_nonces = {"funding": acc["musig2_funding_nonce"], "htlcs": {}} if self.ch.is_musig2 else None
        rtx, sig, _ = self.ch.sign_remote_commitment(0, d["snap"], bytes.fromhex(d["remote_rev_hashes"]["0"]), peer_nonces=peer_nonces)
        self.record_remote_commit(rtx, 0, d["snap"])
        d["remote_commit_txid"] = rtx.txid_hex
        d["remote_n"] = 0
        fc_msg = {"type": "funding_created", "funding_txid": d["funding_txid"], "funding_vout": vout, "sig": sig.hex()}
        if self.ch.is_musig2:
            pub0 = self.alloc_musig2_nonces(0, [])
            fc_msg["musig2_funding_nonce"] = pub0["funding"]
        self.save()
        await self.send(fc_msg)

        fs = await self.recv("funding_signed")
        pending0 = d.get("pending_musig2", {}).pop("0", None) if self.ch.is_musig2 else None
        ltx = self.ch.verify_local_commitment(0, d["snap"], bytes.fromhex(fs["sig"]), {},
                                              local_pubnonces=pending0["pub"] if pending0 else None)
        self.set_local_commit(0, d["snap"], fs["sig"], {}, ltx,
                              musig2_secnonces=pending0["sec"] if pending0 else None)
        d["state"] = "AWAITING_FUNDING"
        self.save()

        if external:
            # Commitments are signed both ways, so the caller may now sign and broadcast the funding tx.
            log.info("funding %s:%d: commitments signed; waiting for the caller to broadcast it", d["funding_txid"], vout)
            return {"channel_id": d["channel_id"], "funding_txid": d["funding_txid"], "funding_vout": vout,
                    "funding_address": address, "broadcast": "by the caller: sign and broadcast the funding tx now"}
        if pqw:
            stx = await asyncio.to_thread(pqw.sign, ftx, fspent)
            assert stx.txid_hex == d["funding_txid"]
            self.broadcast(stx, "funding (P2MR inputs, SHRINCS)")
        else:
            signed = self.rpc.signrawtransactionwithwallet(unsigned)
            assert signed["complete"], signed
            assert self.rpc.decoderawtransaction(signed["hex"])["txid"] == d["funding_txid"]
            self.rpc.sendrawtransaction(signed["hex"])
        log.info("funding %s:%d broadcast", d["funding_txid"], vout)
        return {"channel_id": d["channel_id"], "funding_txid": d["funding_txid"], "funding_vout": vout,
                "funding_address": address}

    async def flow_accept(self, msg):
        d = self.d
        proposal = msg.get("proposal", "dual-leaf")
        if proposal not in PROPOSALS:
            raise ProtocolError(f"unknown proposal {proposal}")
        if proposal != self.node.proposal:
            raise ProtocolError(f"proposal mismatch: peer offered {proposal}, node runs {self.node.proposal}")
        truc = bool(msg.get("truc", False))
        if truc != self.node.truc:
            raise ProtocolError(f"truc mismatch: peer offered {truc}, node runs {self.node.truc}")
        self.check_keys(msg["keys"], proposal)
        if msg["funding_sat"] < 20_000:
            raise ProtocolError("funding too small")
        d["proposal"] = proposal
        d["truc"] = truc
        await self.load_keys()
        d.update(funding_sat=msg["funding_sat"], feerate=msg["feerate"], dust_limit=msg["dust_limit"],
                 local_delay=msg["to_self_delay"], remote_delay=self.node.delay, min_depth=self.node.min_depth,
                 remote_keys=msg["keys"], local_keys=self.keys.public(proposal),
                 remote_rev_hashes={"0": msg["first_revocation_hash"]})
        acc_msg = {"type": "accept_channel", "to_self_delay": d["remote_delay"], "minimum_depth": d["min_depth"],
                   "keys": d["local_keys"], "first_revocation_hash": self.keys.revocation_hash(0).hex()}
        if self.ch.is_musig2:
            pub0 = self.alloc_musig2_nonces(0, [])
            acc_msg["musig2_funding_nonce"] = pub0["funding"]
        self.save()
        await self.send(acc_msg)
        fc = await self.recv("funding_created")
        d.update(funding_txid=fc["funding_txid"], funding_vout=fc["funding_vout"])
        d["snap"] = {"bal": {"opener": d["funding_sat"] * 1000, "accepter": 0}, "htlcs": [], "next_htlc_id": 0}
        pending0 = d.get("pending_musig2", {}).pop("0", None) if self.ch.is_musig2 else None
        ltx = self.ch.verify_local_commitment(0, d["snap"], bytes.fromhex(fc["sig"]), {},
                                              local_pubnonces=pending0["pub"] if pending0 else None)
        self.set_local_commit(0, d["snap"], fc["sig"], {}, ltx,
                              musig2_secnonces=pending0["sec"] if pending0 else None)
        peer_nonces = {"funding": fc["musig2_funding_nonce"], "htlcs": {}} if self.ch.is_musig2 else None
        rtx, sig, _ = self.ch.sign_remote_commitment(0, d["snap"], bytes.fromhex(d["remote_rev_hashes"]["0"]), peer_nonces=peer_nonces)
        self.record_remote_commit(rtx, 0, d["snap"])
        d["remote_commit_txid"] = rtx.txid_hex
        d["remote_n"] = 0
        d["state"] = "AWAITING_FUNDING"
        self.save()
        await self.send({"type": "funding_signed", "sig": sig.hex()})

    async def cmd_funding_locked(self, height):
        d = self.d
        if d.get("sent_ready"):
            return
        d["funding_height"] = height
        d["sent_ready"] = True
        self.save()
        await self.send({"type": "channel_ready", "next_revocation_hash": self.keys.revocation_hash(1).hex()})
        self.maybe_normal()
        self.save()

    def record_remote_commit(self, tx, n, snap):
        self.d.setdefault("remote_commits", {})[tx.txid_hex] = {
            "n": n, "snap": copy.deepcopy(snap), "rev_hash": self.d["remote_rev_hashes"][str(n)]}

    def set_local_commit(self, n, snap, sig, htlc_sigs, tx, musig2_secnonces=None):
        lc = {"n": n, "snap": copy.deepcopy(snap), "sig": sig, "htlc_sigs": htlc_sigs, "txid": tx.txid_hex}
        if musig2_secnonces is not None:
            lc["musig2_secnonces"] = musig2_secnonces
        self.d["local_commit"] = lc
        self.d.setdefault("local_history", {})[str(n)] = lc
        self.d["local_n"] = n

    # ---------------------------------------------------------------- updates
    def apply_update(self, snap, u, proposer):
        t = u["type"]
        if t == "update_add_htlc":
            if u["id"] != snap["next_htlc_id"]:
                raise ProtocolError(f"HTLC id {u['id']}, expected {snap['next_htlc_id']}")
            if u["amount_msat"] <= 0 or u["amount_msat"] > snap["bal"][proposer]:
                raise ProtocolError("HTLC amount out of range")
            if len(bytes.fromhex(u["payment_hash"])) != 32:
                raise ProtocolError("bad payment hash")
            snap["next_htlc_id"] += 1
            snap["bal"][proposer] -= u["amount_msat"]
            snap["htlcs"].append({"id": u["id"], "offerer": proposer, "amount_msat": u["amount_msat"],
                                  "payment_hash": u["payment_hash"], "cltv_expiry": u["cltv_expiry"]})
        elif t in ("update_fulfill_htlc", "update_fail_htlc"):
            h, = [h for h in snap["htlcs"] if h["id"] == u["id"]]
            u["payment_hash"] = h["payment_hash"]
            if h["offerer"] == proposer:
                raise ProtocolError("only the receiver of an HTLC settles it")
            if t == "update_fulfill_htlc":
                if sha256(bytes.fromhex(u["preimage"])).hex() != h["payment_hash"]:
                    raise ProtocolError("wrong preimage")
                snap["bal"][proposer] += h["amount_msat"]
                self.d.setdefault("preimages", {})[h["payment_hash"]] = u["preimage"]
            else:
                snap["bal"][h["offerer"]] += h["amount_msat"]
            snap["htlcs"].remove(h)
        else:
            raise ProtocolError(f"not an update: {t}")

    def remote_rev_hash(self, n):
        return bytes.fromhex(self.d["remote_rev_hashes"][str(n)])

    def process_raa(self, raa):
        d = self.d
        old = d["remote_n"]
        secret = bytes.fromhex(raa["secret"])
        if sha256(secret) != self.remote_rev_hash(old):
            raise ProtocolError(f"secret does not match revocation hash of commitment {old}")
        d.setdefault("remote_secrets", {})[str(old)] = raa["secret"]
        d["remote_rev_hashes"][str(old + 2)] = raa["next_revocation_hash"]
        d["remote_n"] = old + 1
        d["remote_commit_txid"], = [t for t, rc in d["remote_commits"].items() if rc["n"] == old + 1]

    async def sign_and_send_commitment(self, snap):
        rn = self.d["remote_n"] + 1
        peer_nonces = None
        if self.ch.is_musig2:
            _, outs = self.ch.commitment("remote", rn, snap, self.remote_rev_hash(rn))
            htlc_ids = [o["htlc"]["id"] for o in outs if o["kind"] == "htlc"]
            await self.send({"type": "musig2_nonce_req", "n": rn, "htlc_ids": htlc_ids})
            res = await self.recv("musig2_nonce_res")
            peer_nonces = {"funding": res["funding"], "htlcs": res["htlcs"]}
        rtx, sig, htlc_sigs = await asyncio.to_thread(
            self.ch.sign_remote_commitment, rn, snap, self.remote_rev_hash(rn), peer_nonces)
        self.record_remote_commit(rtx, rn, snap)
        self.save()
        await self.send({"type": "commitment_signed", "sig": sig.hex(), "htlc_sigs": htlc_sigs})

    async def answer_musig2_nonce_req(self, req):
        pub = self.alloc_musig2_nonces(req["n"], req["htlc_ids"])
        await self.send({"type": "musig2_nonce_res", "n": req["n"], "funding": pub["funding"], "htlcs": pub["htlcs"]})

    async def accept_commitment_and_revoke(self, snap, cs):
        d = self.d
        ln = d["local_n"] + 1
        sig = bytes.fromhex(cs["sig"])
        pending = d.get("pending_musig2", {}).pop(str(ln), None) if self.ch.is_musig2 else None
        tx = self.ch.verify_local_commitment(ln, snap, sig, cs["htlc_sigs"],
                                             local_pubnonces=pending["pub"] if pending else None)
        self.set_local_commit(ln, snap, cs["sig"], cs["htlc_sigs"], tx,
                              musig2_secnonces=pending["sec"] if pending else None)
        d["snap"] = copy.deepcopy(snap)
        self.save()
        await self.send({"type": "revoke_and_ack", "secret": self.keys.per_commitment_secret(ln - 1).hex(),
                         "next_revocation_hash": self.keys.revocation_hash(ln + 1).hex()})

    async def propose_round(self, updates):
        if self.d["state"] != "NORMAL":
            raise ProtocolError(f"channel is {self.d['state']}")
        snap = copy.deepcopy(self.d["snap"])
        for u in updates:
            self.apply_update(snap, u, self.me)
        for u in updates:
            await self.send(dict(u))
        await self.sign_and_send_commitment(snap)
        self.process_raa(await self.recv("revoke_and_ack"))
        self.save()
        if self.ch.is_musig2:
            await self.answer_musig2_nonce_req(await self.recv("musig2_nonce_req"))
        await self.accept_commitment_and_revoke(snap, await self.recv("commitment_signed"))
        self.after_round(updates, self.me)

    async def respond_round(self, first):
        updates = [first]
        while True:
            m = await self.recv("update_add_htlc", "update_fulfill_htlc", "update_fail_htlc",
                                "musig2_nonce_req", "commitment_signed")
            if m["type"] == "musig2_nonce_req":
                await self.answer_musig2_nonce_req(m)
                continue
            if m["type"] == "commitment_signed":
                break
            updates.append(m)
        snap = copy.deepcopy(self.d["snap"])
        for u in updates:
            self.apply_update(snap, u, self.them)
        await self.accept_commitment_and_revoke(snap, m)
        await self.sign_and_send_commitment(snap)
        self.process_raa(await self.recv("revoke_and_ack"))
        self.save()
        self.after_round(updates, self.them)

    def after_round(self, updates, proposer):
        for u in updates:
            if u["type"] == "update_fulfill_htlc" and proposer == self.them:
                fut = self.node.payments.get(sha256(bytes.fromhex(u["preimage"])).hex())
                if fut and not fut.done():
                    fut.set_result(u["preimage"])
            elif u["type"] == "update_fail_htlc" and proposer == self.them:
                fut = self.node.payments.get(u.get("payment_hash"))
                if fut and not fut.done():
                    fut.set_exception(ProtocolError("payment failed"))
            elif u["type"] == "update_add_htlc" and proposer == self.them:
                inv = self.node.invoices.get(u["payment_hash"])
                height = self.rpc.getblockcount()
                if inv and inv.get("hold"):
                    inv["status"] = "held"
                    inv["htlc"] = [self.d["channel_id"], u["id"]]
                    self.node.save_invoices()
                elif inv and u["amount_msat"] >= inv["amount_msat"] and u["cltv_expiry"] >= height + MIN_FINAL_CLTV:
                    self.command("settle", {"type": "update_fulfill_htlc", "id": u["id"], "preimage": inv["preimage"]})
                    inv["status"] = "paid"
                    self.node.save_invoices()
                else:
                    self.command("settle", {"type": "update_fail_htlc", "id": u["id"]})
        self.save()

    @property
    def me(self):
        return "opener" if self.d["is_opener"] else "accepter"

    @property
    def them(self):
        return other(self.me)

    async def cmd_pay(self, amount_msat, payment_hash, cltv_expiry):
        u = {"type": "update_add_htlc", "id": self.d["snap"]["next_htlc_id"], "amount_msat": amount_msat,
             "payment_hash": payment_hash, "cltv_expiry": cltv_expiry}
        await self.propose_round([u])
        return u["id"]

    async def cmd_settle(self, u):
        await self.propose_round([u])

    # ---------------------------------------------------------------- closing
    def wallet_spk(self):
        if self.d.get("close_to"):  # set by openext: closes, sweeps and splice-outs pay here
            return self.d["close_to"]
        if self.node.pq_funding:
            return self.node.pq_wallet.spk.hex()
        addr = self.rpc.getnewaddress("", "bech32m")
        return self.rpc.getaddressinfo(addr)["scriptPubKey"]

    async def cmd_close(self, leaf="pqc"):
        d = self.d
        if d["state"] != "NORMAL" or d["snap"]["htlcs"]:
            raise ProtocolError("close needs a NORMAL channel without HTLCs")
        d["shutdown"] = {self.me: self.wallet_spk()}
        d["state"] = "SHUTDOWN"
        self.save()
        sd_msg = {"type": "shutdown", "scriptpubkey": d["shutdown"][self.me]}
        our_sn = our_pn = peer_pn = aggnonce = None
        if self.ch.is_musig2:
            our_sn, our_pn = self.ch.musig2_gen_nonce("funding")
            sd_msg["musig2_nonce"] = our_pn.hex()
        await self.send(sd_msg)
        m = await self.recv("shutdown")
        d["shutdown"][self.them] = m["scriptpubkey"]
        if self.ch.is_musig2:
            peer_pn = bytes.fromhex(m["musig2_nonce"])
            aggnonce = musig2.nonce_agg([our_pn, peer_pn])
        fee = self.ch.closing_fee(leaf)
        tx = self.ch.closing_tx(fee)
        sig = self.ch.closing_sign(tx, leaf, musig2_secnonce=our_sn, musig2_aggnonce=aggnonce)
        self.save()
        await self.send({"type": "closing_signed", "fee_sat": fee, "leaf": leaf, "sig": sig.hex()})
        m = await self.recv("closing_signed")
        return self.finish_close(tx, leaf, sig, bytes.fromhex(m["sig"]), peer_pubnonce=peer_pn, musig2_aggnonce=aggnonce)

    async def respond_close(self, msg):
        d = self.d
        if d["snap"]["htlcs"]:
            raise ProtocolError("cannot close with HTLCs")
        d["shutdown"] = {self.them: msg["scriptpubkey"], self.me: self.wallet_spk()}
        d["state"] = "SHUTDOWN"
        self.save()
        sd_msg = {"type": "shutdown", "scriptpubkey": d["shutdown"][self.me]}
        our_sn = our_pn = peer_pn = aggnonce = None
        if self.ch.is_musig2:
            our_sn, our_pn = self.ch.musig2_gen_nonce("funding")
            peer_pn = bytes.fromhex(msg["musig2_nonce"])
            aggnonce = musig2.nonce_agg([our_pn, peer_pn])
            sd_msg["musig2_nonce"] = our_pn.hex()
        await self.send(sd_msg)
        cs = await self.recv("closing_signed")
        leaf = cs["leaf"]
        fee = self.ch.closing_fee(leaf)
        if cs["fee_sat"] != fee:
            raise ProtocolError(f"closing fee {cs['fee_sat']}, expected {fee}")
        tx = self.ch.closing_tx(fee)
        their = bytes.fromhex(cs["sig"])
        if not self.ch.closing_verify(tx, leaf, their, peer_pubnonce=peer_pn, musig2_aggnonce=aggnonce):
            raise ProtocolError("bad closing signature")
        sig = self.ch.closing_sign(tx, leaf, musig2_secnonce=our_sn, musig2_aggnonce=aggnonce)
        res = self.finish_close(tx, leaf, sig, their, peer_pubnonce=peer_pn, musig2_aggnonce=aggnonce)
        await self.send({"type": "closing_signed", "fee_sat": fee, "leaf": leaf, "sig": sig.hex()})
        return res

    def finish_close(self, tx, leaf, local_sig, remote_sig, *, peer_pubnonce=None, musig2_aggnonce=None):
        if not self.ch.closing_verify(tx, leaf, remote_sig, peer_pubnonce=peer_pubnonce, musig2_aggnonce=musig2_aggnonce):
            raise ProtocolError("bad closing signature")
        if self.ch.is_musig2 and leaf == "pqc":
            wit = self.ch.closing_witness_musig2(tx, local_sig, remote_sig, musig2_aggnonce)
        else:
            wit = self.ch.funding_witness(local_sig, remote_sig)
        chanmod.set_witness(tx, 0, wit, self.ch.funding_info().leaves[leaf])
        txid = self.broadcast(tx, "closing")
        self.d["state"] = "CLOSING"
        self.d["closing_txid"] = txid
        self.save()
        return {"closing_txid": txid, "leaf": leaf, "vsize": tx.get_vsize()}

    # ---------------------------------------------------------------- splicing
    def _splice_new_snap(self, delta_sat, fee_sat, initiator):
        snap = copy.deepcopy(self.d["snap"])
        if delta_sat > 0:
            new_funding_sat = self.d["funding_sat"] + delta_sat
            snap["bal"][initiator] += delta_sat * 1000
        else:
            out_sat = -delta_sat
            new_funding_sat = self.d["funding_sat"] - out_sat - fee_sat
            snap["bal"][initiator] -= (out_sat + fee_sat) * 1000
        if snap["bal"][initiator] < 0 or new_funding_sat < 20_000:
            raise ProtocolError(f"insufficient balance for splice delta={delta_sat}, fee={fee_sat}")
        assert snap["bal"]["opener"] + snap["bal"]["accepter"] == new_funding_sat * 1000
        return snap, new_funding_sat

    async def cmd_splice(self, delta_sat, leaf="pqc"):
        d = self.d
        delta_sat = int(delta_sat)
        if delta_sat == 0:
            raise ProtocolError("splice delta_sat must be non-zero")
        if d["state"] != "NORMAL" or d["snap"]["htlcs"]:
            raise ProtocolError("splice needs a NORMAL channel without HTLCs")
        if leaf not in self.ch.funding_info().leaves:
            raise ProtocolError(f"leaf {leaf!r} not available for proposal {self.ch.proposal}")
        if delta_sat > 0 and not self.node.pq_funding:
            raise ProtocolError("splice-in requires --pq-wallet")

        old_gen = d.get("funding_gen", 0)
        new_gen = old_gen + 1
        new_keys = await asyncio.to_thread(self.keys.at_funding_gen, new_gen)
        new_local_fkeys = new_keys.funding_public(self.ch.proposal)

        # 1. Exchange fresh funding keys for generation new_gen.
        await self.send({
            "type": "splice_propose", "delta_sat": delta_sat, "leaf": leaf,
            "new_funding_gen": new_gen, "new_funding_keys": new_local_fkeys,
        })
        sk = await self.recv("splice_keys")
        if sk.get("new_funding_gen") != new_gen:
            raise ProtocolError(f"splice funding_gen mismatch: {sk.get('new_funding_gen')} != {new_gen}")
        new_remote_fkeys = sk["new_funding_keys"]
        self.check_funding_keys(new_remote_fkeys, self.ch.proposal)

        # Build the new funding scriptPubKey using rotated generation keys.
        probe_ch = self.ch.with_funding("00" * 32, 0, d["funding_sat"], new_local_fkeys, new_remote_fkeys, keys=new_keys)
        new_funding_spk = probe_ch.funding_info().scriptPubKey

        # 2. Construct unsigned splice tx (splice-in or splice-out).
        if delta_sat > 0:
            new_funding_sat = d["funding_sat"] + delta_sat
            fleaf = self.ch.funding_info().leaves[leaf]
            fprop = self.ch.proposal if leaf == "pqc" else "dual-leaf"
            funding_in = chanmod.CTxIn(self.ch.funding_outpoint(), nSequence=SEQUENCE_RBF)
            tx, wallet_spent, fee_sat = await asyncio.to_thread(
                self.node.pq_wallet.select_for_splice,
                funding_in, fleaf, CTxOut(new_funding_sat, new_funding_spk), delta_sat, d["feerate"], fprop,
            )
            new_funding_vout = 0
        else:
            tx, new_funding_vout, new_funding_sat, fee_sat = self.ch.splice_out_tx(
                -delta_sat, bytes.fromhex(self.wallet_spk()), new_funding_spk, leaf_name=leaf,
            )
            wallet_spent = []

        new_snap, check_sat = self._splice_new_snap(delta_sat, fee_sat, self.me)
        assert check_sat == new_funding_sat
        splice_txid = tx.txid_hex
        new_ch = self.ch.with_funding(splice_txid, new_funding_vout, new_funding_sat,
                                      new_local_fkeys, new_remote_fkeys, keys=new_keys)
        # Validate that opener can afford the commitment fee on the post-splice channel.
        ln_new = d["local_n"] + 1
        rn_new = d["remote_n"] + 1
        new_ch.commitment("local", ln_new, new_snap, self.keys.revocation_hash(ln_new))
        new_ch.commitment("remote", rn_new, new_snap, self.remote_rev_hash(rn_new))

        init_msg = {
            "type": "splice_init", "delta_sat": delta_sat, "leaf": leaf,
            "fee_sat": fee_sat, "new_funding_vout": new_funding_vout, "new_funding_sat": new_funding_sat,
            "tx_hex": tx.serialize().hex(),
            "wallet_spent": [[o.nValue, bytes(o.scriptPubKey).hex()] for o in wallet_spent],
        }
        our_c_sn = our_c_pn = our_sp_sn = our_sp_pn = peer_sp_pn = sp_aggnonce = None
        if self.ch.is_musig2:
            our_c_sn, our_c_pn = new_ch.musig2_gen_nonce("funding", "local")
            our_sp_sn, our_sp_pn = self.ch.musig2_gen_nonce("funding")
            init_msg["musig2_commit_nonce"] = our_c_pn.hex()
            init_msg["musig2_splice_nonce"] = our_sp_pn.hex()
        await self.send(init_msg)

        # 3. Receive responder's signature on our new commitment L+1 (spending F_new).
        ack = await self.recv("splice_ack")
        l_pubnonces = {"funding": our_c_pn.hex(), "htlcs": {}} if self.ch.is_musig2 else None
        ltx = new_ch.verify_local_commitment(ln_new, new_snap, bytes.fromhex(ack["commit_sig"]), {},
                                             local_pubnonces=l_pubnonces)
        lc_new = {
            "n": ln_new, "snap": copy.deepcopy(new_snap), "sig": ack["commit_sig"],
            "htlc_sigs": {}, "txid": ltx.txid_hex,
        }
        if self.ch.is_musig2:
            lc_new["musig2_secnonces"] = {"funding": our_c_sn.hex(), "htlcs": {}}
            peer_sp_pn = bytes.fromhex(ack["musig2_splice_nonce"])
            sp_aggnonce = musig2.nonce_agg([our_sp_pn, peer_sp_pn])

        # 4. Sign responder's new commitment R+1 (spending F_new) and persist pending_splice.
        r_peer_nonces = {"funding": ack["musig2_commit_nonce"], "htlcs": {}} if self.ch.is_musig2 else None
        r_rev_hash = self.remote_rev_hash(rn_new)
        rtx, rsig, _ = await asyncio.to_thread(
            new_ch.sign_remote_commitment, rn_new, new_snap, r_rev_hash, r_peer_nonces,
        )
        d["pending_splice"] = {
            "txid": splice_txid, "vout": new_funding_vout, "funding_sat": new_funding_sat,
            "delta_sat": delta_sat, "fee_sat": fee_sat, "leaf": leaf,
            "new_funding_gen": new_gen, "new_local_funding_keys": new_local_fkeys,
            "new_remote_funding_keys": new_remote_fkeys, "snap": copy.deepcopy(new_snap),
            "local_commit": lc_new,
            "remote_commit": {"n": rn_new, "txid": rtx.txid_hex, "rev_hash": r_rev_hash.hex()},
            "sent_locked": False, "got_locked": False,
        }
        d["state"] = "SPLICING"
        self.save()
        await self.send({"type": "splice_commit", "commit_sig": rsig.hex()})

        # 5. Receive responder's signature on splice vin[0], verify, sign vin[0] + wallet inputs, broadcast.
        ss = await self.recv("splice_sig")
        spent_all = [self.ch.funding_txout()] + wallet_spent
        peer_sp_sig = bytes.fromhex(ss["sig"])
        if not self.ch.funding_spend_verify(tx, spent_all, leaf, peer_sp_sig,
                                            peer_pubnonce=peer_sp_pn, musig2_aggnonce=sp_aggnonce):
            raise ProtocolError("bad peer splice signature")
        local_sp_sig = await asyncio.to_thread(
            self.ch.funding_spend_sign, tx, spent_all, leaf,
            musig2_secnonce=our_sp_sn, musig2_aggnonce=sp_aggnonce,
        )
        if self.ch.is_musig2 and leaf == "pqc":
            wit0 = self.ch.funding_spend_witness_musig2(tx, spent_all, local_sp_sig, peer_sp_sig, sp_aggnonce)
        else:
            wit0 = self.ch.funding_witness(local_sp_sig, peer_sp_sig)
        chanmod.set_witness(tx, 0, wit0, self.ch.funding_info().leaves[leaf])
        if wallet_spent:
            await asyncio.to_thread(self.node.pq_wallet.sign_inputs, tx, spent_all, range(1, len(tx.vin)))
        assert tx.txid_hex == splice_txid
        kind = "splice-in" if delta_sat > 0 else "splice-out"
        self.broadcast(tx, f"{kind} (gen {old_gen}->{new_gen}, leaf={leaf})")
        self.save()
        return {
            "splice_txid": splice_txid, "kind": kind, "delta_sat": delta_sat,
            "new_funding_sat": new_funding_sat, "fee_sat": fee_sat,
            "vsize": tx.get_vsize(), "leaf": leaf, "funding_gen": new_gen,
        }

    async def respond_splice(self, msg):
        d = self.d
        if d["state"] != "NORMAL" or d["snap"]["htlcs"]:
            raise ProtocolError("splice needs a NORMAL channel without HTLCs")
        delta_sat = int(msg["delta_sat"])
        if delta_sat == 0:
            raise ProtocolError("splice delta_sat must be non-zero")
        leaf = msg.get("leaf", "pqc")
        if leaf not in self.ch.funding_info().leaves:
            raise ProtocolError(f"leaf {leaf!r} not available for proposal {self.ch.proposal}")
        old_gen = d.get("funding_gen", 0)
        new_gen = int(msg["new_funding_gen"])
        if new_gen != old_gen + 1:
            raise ProtocolError(f"unexpected new_funding_gen {new_gen}, expected {old_gen + 1}")
        new_remote_fkeys = msg["new_funding_keys"]
        self.check_funding_keys(new_remote_fkeys, self.ch.proposal)

        new_keys = await asyncio.to_thread(self.keys.at_funding_gen, new_gen)
        new_local_fkeys = new_keys.funding_public(self.ch.proposal)
        await self.send({
            "type": "splice_keys", "new_funding_gen": new_gen, "new_funding_keys": new_local_fkeys,
        })

        # 2. Receive and validate splice_init.
        init = await self.recv("splice_init")
        if int(init["delta_sat"]) != delta_sat or init.get("leaf", "pqc") != leaf:
            raise ProtocolError("splice_init parameters do not match splice_propose")
        fee_sat = int(init["fee_sat"])
        new_funding_vout = int(init["new_funding_vout"])
        new_funding_sat = int(init["new_funding_sat"])
        tx = tx_from_hex(init["tx_hex"])
        op = self.ch.funding_outpoint()
        if tx.version != 2 or len(tx.vin) < 1 or (tx.vin[0].prevout.hash, tx.vin[0].prevout.n) != (op.hash, op.n):
            raise ProtocolError("bad splice tx input 0")
        wallet_spent = [CTxOut(int(v), bytes.fromhex(spk)) for v, spk in init["wallet_spent"]]
        if len(wallet_spent) != len(tx.vin) - 1:
            raise ProtocolError("wallet_spent length mismatch")

        new_snap, expected_sat = self._splice_new_snap(delta_sat, fee_sat, self.them)
        if new_funding_sat != expected_sat:
            raise ProtocolError(f"new_funding_sat {new_funding_sat}, expected {expected_sat}")
        splice_txid = tx.txid_hex
        new_ch = self.ch.with_funding(splice_txid, new_funding_vout, new_funding_sat,
                                      new_local_fkeys, new_remote_fkeys, keys=new_keys)
        if new_funding_vout < 0 or new_funding_vout >= len(tx.vout):
            raise ProtocolError("bad new_funding_vout")
        nf_out = tx.vout[new_funding_vout]
        if nf_out.nValue != new_funding_sat or bytes(nf_out.scriptPubKey) != bytes(new_ch.funding_info().scriptPubKey):
            raise ProtocolError("splice funding output does not match rotated funding script/amount")

        total_in = d["funding_sat"] + sum(o.nValue for o in wallet_spent)
        total_out = sum(o.nValue for o in tx.vout)
        if total_in - total_out != fee_sat:
            raise ProtocolError(f"splice fee mismatch: {total_in - total_out} != {fee_sat}")
        wleaf = self.node.pq_wallet.tree.leaves["pqc"] if wallet_spent else None
        min_fee = self.ch.splice_expected_fee(tx, leaf_name=leaf, wallet_leaf=wleaf)
        if delta_sat < 0:
            if len(tx.vin) != 1 or len(tx.vout) != 2 or tx.vout[1].nValue != -delta_sat or fee_sat != min_fee:
                raise ProtocolError(f"bad splice-out tx (fee {fee_sat}, expected {min_fee})")
        else:
            if len(tx.vin) < 2 or not (min_fee <= fee_sat <= min_fee + DUST_LIMIT):
                raise ProtocolError(f"bad splice-in fee {fee_sat}, expected [{min_fee}, {min_fee + DUST_LIMIT}]")

        # 3. Sign initiator's new commitment R+1 (spending F_new) and send splice_ack.
        ln_new = d["local_n"] + 1
        rn_new = d["remote_n"] + 1
        new_ch.commitment("local", ln_new, new_snap, self.keys.revocation_hash(ln_new))
        r_peer_nonces = {"funding": init["musig2_commit_nonce"], "htlcs": {}} if self.ch.is_musig2 else None
        r_rev_hash = self.remote_rev_hash(rn_new)
        rtx, rsig, _ = await asyncio.to_thread(
            new_ch.sign_remote_commitment, rn_new, new_snap, r_rev_hash, r_peer_nonces,
        )
        ack_msg = {"type": "splice_ack", "commit_sig": rsig.hex()}
        our_c_sn = our_c_pn = our_sp_sn = our_sp_pn = sp_aggnonce = None
        if self.ch.is_musig2:
            our_c_sn, our_c_pn = new_ch.musig2_gen_nonce("funding", "local")
            our_sp_sn, our_sp_pn = self.ch.musig2_gen_nonce("funding")
            peer_sp_pn = bytes.fromhex(init["musig2_splice_nonce"])
            sp_aggnonce = musig2.nonce_agg([peer_sp_pn, our_sp_pn])
            ack_msg["musig2_commit_nonce"] = our_c_pn.hex()
            ack_msg["musig2_splice_nonce"] = our_sp_pn.hex()
        await self.send(ack_msg)

        # 4. Verify initiator's signature for our new commitment L+1 BEFORE signing splice vin[0].
        sc = await self.recv("splice_commit")
        l_pubnonces = {"funding": our_c_pn.hex(), "htlcs": {}} if self.ch.is_musig2 else None
        ltx = new_ch.verify_local_commitment(ln_new, new_snap, bytes.fromhex(sc["commit_sig"]), {},
                                             local_pubnonces=l_pubnonces)
        lc_new = {
            "n": ln_new, "snap": copy.deepcopy(new_snap), "sig": sc["commit_sig"],
            "htlc_sigs": {}, "txid": ltx.txid_hex,
        }
        if self.ch.is_musig2:
            lc_new["musig2_secnonces"] = {"funding": our_c_sn.hex(), "htlcs": {}}
        d["pending_splice"] = {
            "txid": splice_txid, "vout": new_funding_vout, "funding_sat": new_funding_sat,
            "delta_sat": delta_sat, "fee_sat": fee_sat, "leaf": leaf,
            "new_funding_gen": new_gen, "new_local_funding_keys": new_local_fkeys,
            "new_remote_funding_keys": new_remote_fkeys, "snap": copy.deepcopy(new_snap),
            "local_commit": lc_new,
            "remote_commit": {"n": rn_new, "txid": rtx.txid_hex, "rev_hash": r_rev_hash.hex()},
            "sent_locked": False, "got_locked": False,
        }
        d["state"] = "SPLICING"
        self.save()

        spent_all = [self.ch.funding_txout()] + wallet_spent
        sp_sig = await asyncio.to_thread(
            self.ch.funding_spend_sign, tx, spent_all, leaf,
            musig2_secnonce=our_sp_sn, musig2_aggnonce=sp_aggnonce,
        )
        await self.send({"type": "splice_sig", "sig": sp_sig.hex()})

    async def cmd_splice_confirmed(self, height):
        d = self.d
        ps = d.get("pending_splice")
        if d["state"] != "SPLICING" or not ps or ps.get("sent_locked"):
            return
        ps["height"] = height
        ps["sent_locked"] = True
        self.save()
        await self.send({
            "type": "splice_locked", "splice_txid": ps["txid"],
            "next_revocation_hash": self.keys.revocation_hash(ps["local_commit"]["n"] + 1).hex(),
        })
        self.maybe_finish_splice()
        self.save()

    async def on_splice_locked(self, msg):
        d = self.d
        ps = d.get("pending_splice")
        if d["state"] != "SPLICING" or not ps or msg.get("splice_txid") != ps["txid"]:
            raise ProtocolError(f"unexpected splice_locked for {msg.get('splice_txid')}")
        ps["got_locked"] = True
        ps["remote_next_rev_hash"] = msg["next_revocation_hash"]
        self.maybe_finish_splice()
        self.save()

    def maybe_finish_splice(self):
        d = self.d
        ps = d.get("pending_splice")
        if d["state"] != "SPLICING" or not ps or not (ps.get("sent_locked") and ps.get("got_locked")):
            return
        d["funding_gen"] = ps["new_funding_gen"]
        d["local_keys"].update(ps["new_local_funding_keys"])
        d["remote_keys"].update(ps["new_remote_funding_keys"])
        d["funding_txid"] = ps["txid"]
        d["funding_vout"] = ps["vout"]
        d["funding_sat"] = ps["funding_sat"]
        d["funding_height"] = ps["height"]
        d["snap"] = copy.deepcopy(ps["snap"])
        rc = ps["remote_commit"]
        d["remote_rev_hashes"][str(rc["n"] + 1)] = ps["remote_next_rev_hash"]
        d["remote_n"] = rc["n"]
        d["remote_commit_txid"] = rc["txid"]
        d.setdefault("remote_commits", {})[rc["txid"]] = {
            "n": rc["n"], "snap": copy.deepcopy(ps["snap"]), "rev_hash": rc["rev_hash"],
        }
        lc = ps["local_commit"]
        d["local_commit"] = lc
        d.setdefault("local_history", {})[str(lc["n"])] = lc
        d["local_n"] = lc["n"]
        d.setdefault("splices", []).append({
            "txid": ps["txid"], "vout": ps["vout"], "delta_sat": ps["delta_sat"],
            "funding_sat": ps["funding_sat"], "fee_sat": ps["fee_sat"], "leaf": ps["leaf"],
            "funding_gen": ps["new_funding_gen"], "height": ps["height"],
        })
        del d["pending_splice"]
        d["state"] = "NORMAL"
        self.keys = self.keys.at_funding_gen(d["funding_gen"])
        self.ch = Channel(d, self.keys)
        log.info("channel %s splice %s locked (gen=%d, capacity=%d sat)",
                 d["channel_id"][:8], d["funding_txid"][:12], d["funding_gen"], d["funding_sat"])

    def broadcast_truc_package(self, commit_tx, outs, what):
        """Broadcast a 0-fee v3 TRUC commitment together with a v3 P2A CPFP child via submitpackage."""
        anchor_vout = next(i for i, o in enumerate(outs) if o["kind"] == "anchor")
        child = self.node.pq_wallet.build_cpfp_truc(commit_tx, anchor_vout, self.d["feerate"])
        res = self.rpc.call("submitpackage", [commit_tx.serialize().hex(), child.serialize().hex()], wallet=False)
        if res.get("package_msg") != "success":
            raise ProtocolError(f"TRUC submitpackage failed: {res}")
        log.info("broadcast TRUC package %s: parent %s (%d vB) + CPFP %s (%d vB)",
                 what, commit_tx.txid_hex, commit_tx.get_vsize(), child.txid_hex, child.get_vsize())
        self.d.setdefault("broadcasts", []).append({
            "what": what, "txid": commit_tx.txid_hex, "vsize": commit_tx.get_vsize(),
            "cpfp_txid": child.txid_hex, "cpfp_vsize": child.get_vsize(),
        })
        return commit_tx.txid_hex, child.txid_hex, child.get_vsize()

    def broadcast(self, tx, what):
        hexed = tx.serialize().hex()
        try:
            txid = self.rpc.sendrawtransaction(hexed)
        except RPCError as e:
            if "already" in str(e) or e.code == -27:
                return tx.txid_hex
            raise
        log.info("broadcast %s %s (%d vB)", what, txid, tx.get_vsize())
        self.d.setdefault("broadcasts", []).append({"what": what, "txid": txid, "vsize": tx.get_vsize()})
        return txid

    # ---------------------------------------------------------------- unilateral
    async def cmd_forceclose(self, mode=None):
        stateless = mode in (True, "true", "stateless")
        tx, outs = await asyncio.to_thread(self.ch.signed_local_commitment, self.d["local_commit"], stateless=stateless)
        label = f"commitment {self.d['local_commit']['n']}" + (" (stateless)" if stateless else "")
        res = {"txid": tx.txid_hex, "n": self.d["local_commit"]["n"], "vsize": tx.get_vsize(), "stateless": stateless}
        if self.ch.truc:
            txid, cpfp_txid, cpfp_vb = await asyncio.to_thread(self.broadcast_truc_package, tx, outs, label)
            res.update(txid=txid, cpfp_txid=cpfp_txid, cpfp_vsize=cpfp_vb)
        else:
            res["txid"] = self.broadcast(tx, label)
        self.d["state"] = "FORCE_CLOSING"
        self.save()
        return res

    async def cmd_cheat(self, n):
        """Broadcast our revoked commitment n. For demonstrating the penalty only."""
        lc = self.d["local_history"][str(n)]
        tx, outs = await asyncio.to_thread(self.ch.signed_local_commitment, lc)
        res = {"txid": tx.txid_hex, "n": n, "vsize": tx.get_vsize()}
        if self.ch.truc:
            txid, cpfp_txid, cpfp_vb = await asyncio.to_thread(self.broadcast_truc_package, tx, outs, f"REVOKED commitment {n}")
            res.update(txid=txid, cpfp_txid=cpfp_txid, cpfp_vsize=cpfp_vb)
        else:
            res["txid"] = self.broadcast(tx, f"REVOKED commitment {n}")
        self.d["state"] = "FORCE_CLOSING"
        self.save()
        return res

    def local_commit_by_txid(self, txid):
        for lc in self.d.get("local_history", {}).values():
            if lc["txid"] == txid:
                return lc
        return None

    def add_job(self, job):
        job["done"] = False
        self.d.setdefault("jobs", []).append(job)

    async def cmd_funding_spent(self, txhex, height):
        d = self.d
        tx = tx_from_hex(txhex)
        txid = tx.txid_hex
        if d.get("pending_splice") and txid == d["pending_splice"]["txid"]:
            return
        if d.get("spending_txid") == txid:
            return
        d["spending_txid"] = txid
        log.info("funding of %s spent by %s", d["channel_id"][:8], txid)
        lc = self.local_commit_by_txid(txid)
        rc = d.get("remote_commits", {}).get(txid)
        if lc is not None:
            d["close_kind"] = "local_commitment"
            self.plan_local_commitment(lc, txid)
        elif rc is not None and str(rc["n"]) in d.get("remote_secrets", {}):
            d["close_kind"] = "revoked_remote_commitment"
            self.penalize(rc, txid)
        elif rc is not None:
            d["close_kind"] = "remote_commitment"
            self.plan_remote_commitment(rc, txid)
        else:
            d["close_kind"] = "cooperative"
            d["state"] = "CLOSED"
        self.save()

    def plan_local_commitment(self, lc, txid):
        rev_hash = self.keys.revocation_hash(lc["n"])
        tx, outs = self.ch.commitment("local", lc["n"], lc["snap"], rev_hash)
        assert tx.txid_hex == txid
        for i, o in enumerate(outs):
            if o["kind"] == "to_local":
                self.add_job({"kind": "local_delayed", "parent": txid, "vout": i, "n": lc["n"], "csv": self.d["local_delay"]})
            elif o["kind"] == "htlc":
                h = o["htlc"]
                if h["offerer"] == self.me:
                    self.add_job({"kind": "htlc_tx", "parent": txid, "vout": i, "n": lc["n"], "htlc_id": h["id"], "cltv": h["cltv_expiry"]})
                elif h["payment_hash"] in self.d.get("preimages", {}) or h["payment_hash"] in self.node.invoices:
                    self.add_job({"kind": "htlc_tx", "parent": txid, "vout": i, "n": lc["n"], "htlc_id": h["id"]})

    def plan_remote_commitment(self, rc, txid):
        tx, outs = self.ch.commitment("remote", rc["n"], rc["snap"], bytes.fromhex(rc["rev_hash"]))
        assert tx.txid_hex == txid
        for i, o in enumerate(outs):
            if o["kind"] == "to_remote":
                self.add_job({"kind": "remote_to_us", "parent": txid, "vout": i, "rc_n": rc["n"]})
            elif o["kind"] == "htlc":
                h = o["htlc"]
                if h["offerer"] == self.me:
                    self.add_job({"kind": "remote_htlc_timeout", "parent": txid, "vout": i, "rc_n": rc["n"], "cltv": h["cltv_expiry"]})
                else:
                    self.add_job({"kind": "remote_htlc_success", "parent": txid, "vout": i, "rc_n": rc["n"]})
        self.d["state"] = "CLOSING"

    def penalize(self, rc, txid):
        if self.ch.truc and self.confirmations(txid) < 1:
            # TRUC v3 parent already has the cheater's CPFP child in the mempool; sweep once confirmed.
            self.add_job({"kind": "penalty", "parent": txid, "rc_n": rc["n"]})
            self.d["state"] = "CLOSING"
            return
        secret = bytes.fromhex(self.d["remote_secrets"][str(rc["n"])])
        tx, outs = self.ch.commitment("remote", rc["n"], rc["snap"], bytes.fromhex(rc["rev_hash"]))
        assert tx.txid_hex == txid
        inputs = []
        for i, o in enumerate(outs):
            if o["kind"] == "anchor":
                continue
            if o["kind"] == "to_remote":
                inputs.append(self.sweep_input(txid, i, tx.vout[i], o["tree"].leaves["pqc"], "payment"))
            else:
                inputs.append(self.sweep_input(txid, i, tx.vout[i], o["tree"].leaves["revoke"], "revocation", top=[secret]))
        sweep = build_sweep(inputs, bytes.fromhex(self.wallet_spk()), self.d["feerate"])
        stxid = self.broadcast(sweep, f"penalty for revoked commitment {rc['n']}")
        self.d["penalty_txid"] = stxid
        self.d["state"] = "CLOSED"
        return stxid

    def sweep_input(self, txid, vout, txout, leaf, role, top=(), sequence=SEQUENCE_RBF, cltv=0):
        if self.ch.is_hc_secp:
            signer = lambda m, ms: self.ch.sig_stack_1(self.ch.sign_pqc(role, m, ms))
        else:
            signer = lambda m: self.ch.sign_pqc(role, m)
        return {"txid": txid, "vout": vout, "txout": txout, "leaf": leaf, "sequence": sequence, "top": list(top),
                "cltv": cltv, "proposal": self.ch.proposal, "hybrid": self.ch.is_hc_secp, "signer": signer}

    def confirmations(self, txid):
        try:
            return self.node.get_tx(txid, True).get("confirmations", 0)
        except RPCError:
            return -1

    async def cmd_tick(self, height):
        self.tick_pending = False
        changed = False
        for job in self.d.get("jobs", []):
            if job["done"]:
                continue
            conf = self.confirmations(job["parent"])
            if job["kind"] != "penalty" and conf >= 1 and self.rpc.gettxout(job["parent"], job.get("vout", 0), True) is None:
                job["done"] = True
                job["txid"] = None
                job["note"] = "spent by another transaction"
                changed = True
                continue
            if conf < max(1, job.get("csv", 0)) or height < job.get("cltv", 0):
                continue
            try:
                res_txid = await asyncio.to_thread(self.run_job, job)
                if res_txid is None:
                    continue
                job["txid"] = res_txid
                job["done"] = True
                changed = True
            except Exception as e:
                log.error("job %s: %s\n%s", job["kind"], e, traceback.format_exc())
        if changed:
            jobs = self.d.get("jobs", [])
            if all(j["done"] for j in jobs) and self.d["state"] in ("FORCE_CLOSING", "CLOSING"):
                self.d["state"] = "CLOSED"
            self.save()

    def run_job(self, job):
        ch = self.ch
        dest = bytes.fromhex(self.wallet_spk())
        feerate = self.d["feerate"]
        k = job["kind"]
        if k == "local_delayed":
            lc = self.d["local_history"][str(job["n"])]
            tx, outs = ch.commitment("local", lc["n"], lc["snap"], self.keys.revocation_hash(lc["n"]))
            leaf = outs[job["vout"]]["tree"].leaves["delayed"]
            inp = self.sweep_input(job["parent"], job["vout"], tx.vout[job["vout"]], leaf, "delayed", sequence=self.d["local_delay"])
            return self.broadcast(build_sweep([inp], dest, feerate), "to_local sweep")
        if k == "htlc_tx":
            lc = self.d["local_history"][str(job["n"])]
            rev_hash = self.keys.revocation_hash(lc["n"])
            tx, outs = ch.commitment("local", lc["n"], lc["snap"], rev_hash)
            htx = ch.htlc_txs("local", tx, outs, rev_hash)[job["htlc_id"]]
            ph = htx["htlc"]["payment_hash"]
            preimage = None
            if not htx["offered"]:
                preimage = bytes.fromhex(self.d.get("preimages", {}).get(ph) or self.node.invoices[ph]["preimage"])
            stx = ch.signed_htlc_tx(lc, htx, preimage)
            txid = self.broadcast(stx, ("HTLC-timeout" if htx["offered"] else "HTLC-success") + f" for HTLC {job['htlc_id']}")
            self.add_job({"kind": "htlc_out", "parent": txid, "n": lc["n"], "csv": self.d["local_delay"]})
            return txid
        if k == "htlc_out":
            tree = ch.delayed_tree("local", self.keys.revocation_hash(job["n"]))
            txout = tx_from_hex(self.node.get_tx(job["parent"], False)).vout[0]
            inp = self.sweep_input(job["parent"], 0, txout, tree.leaves["delayed"], "delayed", sequence=self.d["local_delay"])
            return self.broadcast(build_sweep([inp], dest, feerate), "HTLC output sweep")
        if k == "penalty":
            rc = [r for r in self.d["remote_commits"].values() if r["n"] == job["rc_n"]][0]
            return self.penalize(rc, job["parent"])
        rc = [r for r in self.d["remote_commits"].values() if r["n"] == job["rc_n"]][0]
        tx, outs = ch.commitment("remote", rc["n"], rc["snap"], bytes.fromhex(rc["rev_hash"]))
        o = outs[job["vout"]]
        if k == "remote_to_us":
            inp = self.sweep_input(job["parent"], job["vout"], tx.vout[job["vout"]], o["tree"].leaves["pqc"], "payment")
            return self.broadcast(build_sweep([inp], dest, feerate), "to_remote sweep")
        if k == "remote_htlc_success":
            ph = o["htlc"]["payment_hash"]
            inv = self.node.invoices.get(ph, {})
            if inv.get("auto_claim") is False:
                return None
            pre = self.d.get("preimages", {}).get(ph) or inv.get("preimage")
            if pre is None:
                raise ValueError("no preimage")
            inp = self.sweep_input(job["parent"], job["vout"], tx.vout[job["vout"]], o["tree"].leaves["success"], "htlc", top=[bytes.fromhex(pre)])
            return self.broadcast(build_sweep([inp], dest, feerate), "HTLC claim with preimage")
        if k == "remote_htlc_timeout":
            inp = self.sweep_input(job["parent"], job["vout"], tx.vout[job["vout"]], o["tree"].leaves["timeout"], "htlc", cltv=job["cltv"])
            return self.broadcast(build_sweep([inp], dest, feerate), "HTLC timeout claim")
        raise ValueError(k)

    # ---------------------------------------------------------------- summary
    def summary(self):
        d = self.d
        snap = d.get("snap", {"bal": {"opener": 0, "accepter": 0}, "htlcs": []})
        return {
            "channel_id": d["channel_id"], "peer_id": d["peer_id"], "state": d["state"],
            "proposal": d.get("proposal", "dual-leaf"), "truc": bool(d.get("truc", False)),
            "is_opener": d["is_opener"], "capacity_sat": d.get("funding_sat"),
            "local_msat": snap["bal"][self.me], "remote_msat": snap["bal"][self.them],
            "htlcs": snap["htlcs"], "local_n": d.get("local_n"), "remote_n": d.get("remote_n"),
            "funding": f"{d.get('funding_txid')}:{d.get('funding_vout')}",
            "funding_gen": d.get("funding_gen", 0),
            "splices": d.get("splices", []),
            "pending_splice": d.get("pending_splice", {}).get("txid") if d.get("pending_splice") else None,
            "local_commit_txid": d.get("local_commit", {}).get("txid"),
            "closing_txid": d.get("closing_txid"), "spending_txid": d.get("spending_txid"),
            "close_kind": d.get("close_kind"), "penalty_txid": d.get("penalty_txid"),
            "funding_source": d.get("funding_source"),
            "jobs": d.get("jobs", []), "broadcasts": d.get("broadcasts", []),
            "shrincs_counters": {r: s.next for r, s in self.keys.shrincs.items()} if self.keys else None,
        }


class Node:
    def __init__(self, args):
        self.datadir = os.path.abspath(args.datadir)
        os.makedirs(os.path.join(self.datadir, "channels"), exist_ok=True)
        seed_path = os.path.join(self.datadir, "seed")
        if getattr(args, "seed_fd", None) is not None:
            # The seed comes over a pipe from the process that started us (kept encrypted on disk there),
            # so it is never written here.
            with os.fdopen(args.seed_fd, "r") as f:
                self.seed = bytes.fromhex(f.readline().strip())
            if len(self.seed) != 32:
                raise SystemExit("--seed-fd: expected 64 hex characters")
        else:
            if not os.path.exists(seed_path):
                _atomic_write(seed_path, secrets.token_hex(32))
            with open(seed_path) as f:
                self.seed = bytes.fromhex(f.read().strip())
        self.node_id = sha256(self.seed + b"pqln/node_id").hex()
        self.network = args.network
        self.rpc = BitcoinRPC(args.bitcoin_datadir, args.network, args.rpcport, args.wallet)
        if not args.wallet and not args.pq_wallet:
            raise SystemExit("without --wallet (a bitcoind wallet) the node needs --pq-wallet")
        self.tx_blocks_path = os.path.join(self.datadir, "tx_blocks.json")
        self.tx_blocks = {}
        if os.path.exists(self.tx_blocks_path):
            with open(self.tx_blocks_path) as f:
                self.tx_blocks = json.load(f)
        self._locate_next = {}   # txid -> next block height to look in
        self._block_txids = {}   # block hash -> set of txids (small cache)
        self.peer_port = args.peer_port
        self.peer_host = args.peer_host
        self.control_port = args.control_port
        self.feerate = args.feerate
        self.delay = args.delay
        self.min_depth = args.min_depth
        self.poll = args.poll
        self.proposal = args.proposal
        self.truc = args.truc
        self.pq_funding = args.pq_wallet
        self.pq_wallet = PqWallet(self.seed, os.path.join(self.datadir, "keys"), self.rpc, proposal=self.proposal)
        self.peers = {}
        self.channels = {}
        self.payments = {}
        self.invoices_path = os.path.join(self.datadir, "invoices.json")
        self.invoices = json.load(open(self.invoices_path)) if os.path.exists(self.invoices_path) else {}
        for name in sorted(os.listdir(os.path.join(self.datadir, "channels"))):
            if name.endswith(".json"):
                with open(os.path.join(self.datadir, "channels", name)) as f:
                    d = json.load(f)
                if d.get("proposal", "dual-leaf") in RETIRED_PROPOSALS:
                    log.warning(f"skipping channel {name}: proposal {d.get('proposal', 'dual-leaf')!r} of SHRINCSnet's "
                        "retired chain (move it out of channels/ to silence this)")
                    continue
                self.channels[d["channel_id"]] = ChannelRuntime(self, d)

    def save_invoices(self):
        _atomic_write(self.invoices_path, json.dumps(self.invoices, indent=1))

    def next_index(self):
        path = os.path.join(self.datadir, "next_index")
        n = int(open(path).read()) if os.path.exists(path) else 0
        _atomic_write(path, str(n + 1))
        return n

    def dispatch(self, peer, msg):
        cid = msg.get("channel_id")
        rt = self.channels.get(cid)
        if rt is None:
            if msg["type"] != "open_channel":
                log.warning("message %s for unknown channel %s", msg["type"], cid)
                return
            rt = ChannelRuntime(self, {"channel_id": cid, "peer_id": peer.node_id, "is_opener": False,
                                       "chan_index": self.next_index(), "state": "OPENING"})
            self.channels[cid] = rt
            asyncio.get_running_loop().create_task(rt.worker())
        rt.q.put_nowait(("msg", msg))

    # ---------------------------------------------------------------- control
    async def control(self, method, params):
        if method == "getinfo":
            return {"node_id": self.node_id, "network": self.network, "proposal": self.proposal,
                    "truc": self.truc, "peer_port": self.peer_port, "peer_host": self.peer_host, "height": self.rpc.getblockcount(),
                    "peers": list(self.peers), "channels": len(self.channels)}
        if method == "connect":
            host, port = params
            reader, writer = await asyncio.open_connection(host, int(port))
            peer = Peer(self, reader, writer)
            asyncio.get_running_loop().create_task(self.run_peer(peer))
            for _ in range(100):
                if peer.node_id:
                    return {"node_id": peer.node_id}
                await asyncio.sleep(0.05)
            raise ProtocolError("no init from peer")
        if method == "open":
            peer_id, funding_sat = params
            if peer_id not in self.peers:
                raise ProtocolError("peer not connected")
            cid = secrets.token_hex(32)
            rt = ChannelRuntime(self, {"channel_id": cid, "peer_id": peer_id, "is_opener": True,
                                       "proposal": self.proposal, "truc": self.truc,
                                       "chan_index": self.next_index(), "state": "OPENING",
                                       "funding_sat": int(funding_sat), "feerate": self.feerate,
                                       "dust_limit": DUST_LIMIT, "remote_delay": self.delay})
            self.channels[cid] = rt
            asyncio.get_running_loop().create_task(rt.worker())
            return await rt.command("open", int(funding_sat))
        if method == "openext":
            # Single-transaction funding, step 1: negotiate, return the funding address; nothing is signed.
            peer_id, funding_sat = params[0], int(params[1])
            close_to = params[2] if len(params) > 2 and params[2] else None
            if close_to:
                _witness_spk(close_to, "close_to")
            if peer_id not in self.peers:
                raise ProtocolError("peer not connected")
            cid = secrets.token_hex(32)
            rt = ChannelRuntime(self, {"channel_id": cid, "peer_id": peer_id, "is_opener": True,
                                       "proposal": self.proposal, "truc": self.truc,
                                       "chan_index": self.next_index(), "state": "OPENING",
                                       "funding_sat": funding_sat, "feerate": self.feerate,
                                       "dust_limit": DUST_LIMIT, "remote_delay": self.delay,
                                       **({"close_to": close_to} if close_to else {})})
            self.channels[cid] = rt
            loop = asyncio.get_running_loop()
            loop.create_task(rt.worker())
            rt.ext_request = loop.create_future()
            rt.open_future = rt.command("open", funding_sat, True)
            await asyncio.wait({rt.ext_request, rt.open_future}, return_when=asyncio.FIRST_COMPLETED)
            if not rt.ext_request.done():
                rt.open_future.result()  # raises the negotiation error
            return rt.ext_request.result()
        if method == "fundext":
            # Step 2: the unsigned funding tx; returns once both commitments are signed. Then broadcast it.
            cid, unsigned = params
            rt = self.channels.get(cid)
            if rt is None or rt.ext_tx is None or rt.ext_tx.done():
                raise ProtocolError("no channel waiting for an external funding transaction with that id")
            rt.ext_tx.set_result(unsigned)
            return await rt.open_future
        if method == "setcloseto":
            # Where this side's share of a later close (cooperative or forced) and its sweeps go:
            # setcloseto <channel_id> [<scriptPubKey hex>]  (none: back to the node's own wallet)
            rt = self._channel(params[0])
            spk_hex = params[1] if len(params) > 1 else ""
            if rt.d["state"] in ("SHUTDOWN", "CLOSING", "CLOSED", "ABANDONED"):
                raise ProtocolError(f"channel is {rt.d['state']}: its closing outputs are already fixed")
            if spk_hex:
                _witness_spk(spk_hex, "close_to")
                rt.d["close_to"] = spk_hex
            else:
                rt.d.pop("close_to", None)
            rt.save()
            return {"channel_id": rt.d["channel_id"], "close_to": rt.d.get("close_to")}
        if method == "withdraw":
            # Pay from the node's own P2MR wallet: withdraw <scriptPubKey hex> [<sat>|all] [<feerate sat/vB>]
            spk = _witness_spk(params[0], "destination")
            amount = str(params[1]) if len(params) > 1 else "all"
            feerate = int(params[2]) if len(params) > 2 else self.feerate
            w = self.pq_wallet
            if amount == "all":
                tx, spent = await asyncio.to_thread(w.sweep_all, spk, feerate)
            else:
                tx, spent = await asyncio.to_thread(w.fund, [CTxOut(int(amount), CScript(spk))], feerate)
            coins = {(f"{i.prevout.hash:064x}", i.prevout.n) for i in tx.vin}
            try:
                await asyncio.to_thread(w.sign, tx, spent)
                txid = self.rpc.sendrawtransaction(tx.serialize().hex())
            except Exception:
                w.reserved -= coins  # nothing was broadcast: the coins are free again
                raise
            log.info("withdrew %s from the P2MR wallet in %s", amount, txid)
            return {"txid": txid, "sat": sum(o.nValue for o in tx.vout if bytes(o.scriptPubKey) == spk),
                    "fee_sat": sum(o.nValue for o in spent) - sum(o.nValue for o in tx.vout),
                    "vsize": tx.get_vsize(), "inputs": len(tx.vin)}
        if method == "pqaddress":
            return {"address": self.pq_wallet.address(), "balance_sat": self.pq_wallet.balance(),
                    "funding_from_it": self.pq_funding, "shrincs_counter": self.pq_wallet.shrincs.next}
        if method == "listchannels":
            return [rt.summary() for rt in self.channels.values()]
        if method == "invoice":
            amount_msat = params[0]
            mode = params[1] if len(params) > 1 else None
            hold = mode in (True, "true", "hold", "expire")
            auto_claim = mode != "expire"
            preimage = secrets.token_bytes(32)
            ph = sha256(preimage).hex()
            self.invoices[ph] = {"preimage": preimage.hex(), "amount_msat": int(amount_msat),
                                 "status": "unpaid", "hold": hold, "auto_claim": auto_claim}
            self.save_invoices()
            return {"invoice": f"pqln:{self.node_id}:{int(amount_msat)}:{ph}", "payment_hash": ph}
        if method == "pay":
            _, node_id, amount_msat, ph = params[0].split(":")
            rts = [rt for rt in self.channels.values() if rt.d["peer_id"] == node_id and rt.d["state"] == "NORMAL"
                   and (len(params) < 2 or rt.d["channel_id"].startswith(params[1]))]
            if not rts:
                raise ProtocolError("no NORMAL channel with the payee")
            rt = rts[0]
            fut = asyncio.get_running_loop().create_future()
            self.payments[ph] = fut
            cltv = self.rpc.getblockcount() + CLTV_DELTA
            await rt.command("pay", int(amount_msat), ph, cltv)
            preimage = await asyncio.wait_for(fut, 600)
            return {"preimage": preimage, "payment_hash": ph, "channel_id": rt.d["channel_id"]}
        if method == "payasync":
            # Add the HTLC and return without waiting for the payee (for hold/expire invoices).
            # Usage: payasync <invoice> [channel_id] [cltv_delta]
            _, node_id, amount_msat, ph = params[0].split(":")
            cid_prefix = params[1] if len(params) > 1 and params[1] else None
            delta = int(params[2]) if len(params) > 2 else CLTV_DELTA
            rts = [rt for rt in self.channels.values() if rt.d["peer_id"] == node_id and rt.d["state"] == "NORMAL"
                   and (not cid_prefix or rt.d["channel_id"].startswith(cid_prefix))]
            if not rts:
                raise ProtocolError("no NORMAL channel with the payee")
            rt = rts[0]
            self.payments[ph] = asyncio.get_running_loop().create_future()
            cltv = self.rpc.getblockcount() + delta
            hid = await rt.command("pay", int(amount_msat), ph, cltv)
            return {"htlc_id": hid, "cltv_expiry": cltv, "channel_id": rt.d["channel_id"]}
        if method in ("close", "forceclose", "cheat", "splice"):
            rt = self._channel(params[0])
            return await rt.command(method, *params[1:])
        raise ProtocolError(f"unknown method {method}")

    def _channel(self, cid_prefix):
        rts = [rt for c, rt in self.channels.items() if c.startswith(cid_prefix)]
        if len(rts) != 1:
            raise ProtocolError(f"{'no' if not rts else 'more than one'} channel matches {cid_prefix!r}")
        return rts[0]

    async def handle_control(self, reader, writer):
        try:
            req = json.loads(await reader.readline())
            try:
                res = {"result": await self.control(req["method"], req.get("params", []))}
            except Exception as e:
                log.error("control %s: %s\n%s", req.get("method"), e, traceback.format_exc())
                res = {"error": f"{type(e).__name__}: {e}"}
            writer.write((json.dumps(res) + "\n").encode())
            await writer.drain()
        finally:
            writer.close()

    async def run_peer(self, peer):
        try:
            await peer.run()
        except Exception as e:
            log.error("peer: %s", e)

    async def on_peer(self, reader, writer):
        await self.run_peer(Peer(self, reader, writer))

    # ---------------------------------------------------------------- chain
    LOCATE_DEPTH = 2016  # how far back a transaction is looked for, at most

    def get_tx(self, txid, verbose=True):
        """getrawtransaction that also works on a pruned node without txindex: a confirmed transaction is
        found by looking through recent blocks (each block once per txid), and its block is remembered."""
        try:
            return self.rpc.getrawtransaction(txid, verbose)
        except RPCError:
            pass
        bh = self.tx_blocks.get(txid) or self._locate(txid)
        if not bh:
            raise RPCError({"code": -5, "message": f"{txid}: not in the mempool or the recent blocks"})
        try:
            return self.rpc.call("getrawtransaction", txid, verbose, bh)
        except RPCError:
            self.tx_blocks.pop(txid, None)  # reorged away (or pruned): look again next time
            raise

    def _block_has(self, height, txid):
        bh = self.rpc.getblockhash(height)
        if bh not in self._block_txids:
            if len(self._block_txids) > 64:
                self._block_txids.clear()
            self._block_txids[bh] = set(self.rpc.getblock(bh, 1)["tx"])
        return bh if txid in self._block_txids[bh] else None

    def _locate(self, txid):
        tip = self.rpc.getblockcount()
        start = self._locate_next.get(txid)
        if start is None:
            start = max(0, tip - self.LOCATE_DEPTH)
            try:
                start = max(start, int(self.rpc.call("getblockchaininfo", wallet=False).get("pruneheight", 0)))
            except (RPCError, ValueError):
                pass
        for h in range(tip, start - 1, -1):  # newest first: most lookups are for recent transactions
            bh = self._block_has(h, txid)
            if bh:
                self.tx_blocks[txid] = bh
                self._locate_next.pop(txid, None)
                _atomic_write(self.tx_blocks_path, json.dumps(self.tx_blocks))
                return bh
        self._locate_next[txid] = tip + 1
        return None

    def find_spender(self, txid, vout, from_height):
        for mtxid in self.rpc.getrawmempool():
            t = self.rpc.getrawtransaction(mtxid, True)
            if any(i.get("txid") == txid and i.get("vout") == vout for i in t["vin"]):
                return t["hex"], None
        tip = self.rpc.getblockcount()
        for h in range(from_height, tip + 1):
            blk = self.rpc.getblock(self.rpc.getblockhash(h), 2)
            for t in blk["tx"]:
                if any(i.get("txid") == txid and i.get("vout") == vout for i in t["vin"]):
                    self.tx_blocks[t["txid"]] = blk["hash"]
                    return t["hex"], h
        return None, None

    async def watcher(self):
        last = None
        while True:
            try:
                height = self.rpc.getblockcount()
                for rt in list(self.channels.values()):
                    d = rt.d
                    if rt.keys is None or not d.get("funding_txid") or d["state"] == "OPENING":
                        continue
                    if d["state"] == "AWAITING_FUNDING" and not d.get("sent_ready"):
                        conf = rt.confirmations(d["funding_txid"])
                        if conf >= d["min_depth"]:
                            ftx = self.get_tx(d["funding_txid"], True)
                            out = ftx["vout"][d["funding_vout"]]
                            if out["scriptPubKey"]["hex"] != bytes(rt.ch.funding_info().scriptPubKey).hex() or \
                                    round(out["value"] * 1e8) != d["funding_sat"]:
                                log.error("funding output does not match the channel")
                                continue
                            rt.command("funding_locked", height - conf + 1)
                    if d["state"] == "SPLICING":
                        ps = d.get("pending_splice")
                        if ps and not ps.get("sent_locked"):
                            sconf = rt.confirmations(ps["txid"])
                            if sconf >= d["min_depth"]:
                                rt.command("splice_confirmed", height - sconf + 1)
                    if not d.get("spending_txid") and rt.confirmations(d["funding_txid"]) >= 0:
                        ps = d.get("pending_splice")
                        if not (d["state"] == "SPLICING" and ps and rt.confirmations(ps["txid"]) >= 0):
                            if self.rpc.gettxout(d["funding_txid"], d["funding_vout"], True) is None:
                                start = d.get("funding_height") or max(0, height - 50)
                                txhex, h = self.find_spender(d["funding_txid"], d["funding_vout"], start)
                                if txhex:
                                    rt.command("funding_spent", txhex, h)
                    if not rt.tick_pending and any(not j["done"] for j in d.get("jobs", [])):
                        rt.tick_pending = True
                        rt.command("tick", height)
                last = height
            except Exception as e:
                log.error("watcher: %s\n%s", e, traceback.format_exc())
            await asyncio.sleep(self.poll)

    async def run(self):
        loop = asyncio.get_running_loop()
        for rt in self.channels.values():
            loop.create_task(rt.worker())
        await asyncio.start_server(self.on_peer, self.peer_host, self.peer_port)
        await asyncio.start_server(self.handle_control, "127.0.0.1", self.control_port)
        loop.create_task(self.watcher())
        log.info("node %s: peers on %s:%d, control on 127.0.0.1:%d", self.node_id, self.peer_host, self.peer_port,
                 self.control_port)
        await asyncio.Event().wait()


def main():
    p = argparse.ArgumentParser(description="SHRINCS Lightning node (prototype)")
    p.add_argument("--datadir", required=True)
    p.add_argument("--network", default="regtest", choices=["regtest", "signet"])
    p.add_argument("--bitcoin-datadir", required=True)
    p.add_argument("--rpcport", type=int, required=True)
    p.add_argument("--wallet", help="bitcoind wallet (only for classical funding; with --pq-wallet it is not needed)")
    p.add_argument("--seed-fd", type=int, help="read the node seed (64 hex) from this file descriptor instead of DATADIR/seed")
    p.add_argument("--peer-port", type=int, required=True)
    p.add_argument("--peer-host", default="127.0.0.1",
                   help="address to accept peers on (default 127.0.0.1: this machine only; 0.0.0.0: every interface). "
                        "The control port always stays on 127.0.0.1: it has no authentication")
    p.add_argument("--control-port", type=int, required=True)
    p.add_argument("--feerate", type=int, default=2, help="sat/vB for commitments, HTLC transactions and sweeps")
    p.add_argument("--delay", type=int, default=6, help="to_self_delay we ask of the peer")
    p.add_argument("--min-depth", type=int, default=1)
    p.add_argument("--poll", type=float, default=1.0)
    p.add_argument("--proposal", default="hashstone", choices=list(PROPOSALS),
                   help="P2MR channel scripts (Hashstone, leaf 0xc2): hashstone (SHRINCS), hashstone-hybrid "
                        "(SHRINCS + secp256k1 per signer), hashstone-musig2 (SHRINCS + one MuSig2 secp256k1 signature)")
    p.add_argument("--truc", action="store_true",
                   help="use zero-fee TRUC (v3) commitments with a 0-sat P2A anchor, CPFP-bumped via submitpackage")
    p.add_argument("--pq-wallet", action="store_true",
                   help="fund channels from the node's P2MR address and close and sweep to it, so no secp256k1 signature is used")
    args = p.parse_args()
    os.makedirs(args.datadir, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.FileHandler(os.path.join(args.datadir, "node.log")), logging.StreamHandler()])
    asyncio.run(Node(args).run())


if __name__ == "__main__":
    main()
