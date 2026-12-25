#!/usr/bin/env python3
"""End-to-end test on a Hashstone + P2MR regtest: two pqln nodes, four channels.

Every channel uses Hashstone P2MR leaves (version 0xc2, BIP 342 tapscript with
OP_CHECKSIG / OP_CHECKSIGVERIFY, bare 48-byte SHRINCS keys, SIGHASH_DEFAULT
660-byte signatures, and single-leaf 0xc2 trees with 1-byte control blocks 0xc3 for
funding, to_remote, and the node's P2MR wallet).

1. Open, pay both ways, close cooperatively through the single-leaf 0xc2 funding output.
2. Open, pay, force close: both sides sweep, the closer after its CSV delay.
3. Open, pay both ways, the accepter broadcasts a revoked commitment: the opener
   takes every output with the revocation secret.
4. Open, add an HTLC the payee holds, the payee force closes: its HTLC-success
   transaction (pre-signed by the payer) and the sweep of its output.

With --pq-wallet, the nodes fund channels from their single-leaf 0xc2 P2MR address
and close and sweep to it, and the test checks that no transaction it makes carries
a secp256k1 signature.

Usage: tests/e2e_hashstone_regtest.py [--keep] [--pq-wallet]   (bitcoind from $PQLN_BITCOIN_DEV/build/bin)"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pqln.chain import BitcoinRPC  # noqa: E402
from pqln.cli import call  # noqa: E402
from pqln.fw import BITCOIN_DEV  # noqa: E402

BIN = os.path.join(BITCOIN_DEV, "build", "bin")
RPCPORT, P2PPORT = 29543, 29544
NODES = {"alice": (29835, 29836), "bob": (29845, 29846)}  # peer port, control port
DELAY = 6


def wait_for(pred, what, timeout=180, mine=None):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        if mine:
            mine(1)
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


def main():
    keep = "--keep" in sys.argv
    pq = "--pq-wallet" in sys.argv
    tmp = tempfile.mkdtemp(prefix="pqln-hashstone-e2e-")
    print(f"datadir {tmp}")
    bdir = os.path.join(tmp, "bitcoind")
    os.makedirs(bdir)
    with open(os.path.join(bdir, "bitcoin.conf"), "w") as f:
        f.write(f"regtest=1\ntxindex=1\nfallbackfee=0.0001\n[regtest]\n"
                f"testactivationheight=hashstone@1\n"
                f"rpcport={RPCPORT}\nport={P2PPORT}\nlisten=0\n")
    procs = []
    bitcoind = subprocess.Popen([os.path.join(BIN, "bitcoind"), f"-datadir={bdir}"], stdout=subprocess.DEVNULL)
    procs.append(bitcoind)
    ok = False
    try:
        rpc = BitcoinRPC(bdir, "regtest", RPCPORT)
        wait_for(lambda: os.path.exists(os.path.join(bdir, "regtest", ".cookie")), "cookie", 30)
        wait_for(lambda: _try(rpc.getblockcount) is not None, "rpc", 30)
        for w in ("miner", "alice", "bob"):
            rpc.createwallet(w)
        miner = BitcoinRPC(bdir, "regtest", RPCPORT, "miner")
        maddr = miner.getnewaddress()
        miner.generatetoaddress(110, maddr)
        deps = rpc.getdeploymentinfo()["deployments"]
        assert deps["hashstone"]["active"], deps["hashstone"]
        wallets = {n: BitcoinRPC(bdir, "regtest", RPCPORT, n) for n in ("alice", "bob")}
        for n in ("alice", "bob"):
            miner.sendtoaddress(wallets[n].getnewaddress(), 10)
        mine = lambda k=1: miner.generatetoaddress(k, maddr)  # noqa: E731
        mine(1)

        ctl = {}
        for name, (pport, cport) in NODES.items():
            ndir = os.path.join(tmp, name)
            log = open(os.path.join(tmp, f"{name}.out"), "w")
            procs.append(subprocess.Popen(
                [sys.executable, "-m", "pqln.node", "--datadir", ndir, "--network", "regtest",
                 "--proposal", "hashstone",
                 "--bitcoin-datadir", bdir, "--rpcport", str(RPCPORT), "--wallet", name,
                 "--peer-port", str(pport), "--control-port", str(cport), "--delay", str(DELAY), "--poll", "0.5"]
                + (["--pq-wallet"] if pq else []),
                cwd=ROOT, stdout=log, stderr=subprocess.STDOUT))
            ctl[name] = cport
        A = lambda m, *p: call(ctl["alice"], m, *p)  # noqa: E731
        B = lambda m, *p: call(ctl["bob"], m, *p)  # noqa: E731
        wait_for(lambda: _try(lambda: A("getinfo")) and _try(lambda: B("getinfo")), "nodes", 30)
        assert A("getinfo")["proposal"] == "hashstone"
        assert B("getinfo")["proposal"] == "hashstone"
        bob_id = B("getinfo")["node_id"]
        if pq:
            paddr = A("pqaddress")["address"]
            assert paddr.startswith("bcrt1z"), paddr
            for _ in range(4):
                miner.sendtoaddress(paddr, 1)
            mine(1)
            wait_for(lambda: A("pqaddress")["balance_sat"] == 400_000_000, "P2MR wallet funded")
            print(f"alice's Hashstone P2MR wallet {paddr}: {A('pqaddress')['balance_sat']} sat")
        A("connect", "127.0.0.1", NODES["bob"][0])

        def chan(ctl_fn, cid):
            return [c for c in ctl_fn("listchannels") if c["channel_id"] == cid][0]

        def tx_of(txid):
            return rpc.getrawtransaction(txid, True)

        def check_hc(txid, *, single_leaf=None):
            """Every input of txid spends a P2MR output through a Hashstone (0xc2) leaf
            with OP_CHECKSIG* and 660-byte SIGHASH_DEFAULT SHRINCS signatures."""
            t = tx_of(txid)
            for i in t["vin"]:
                prev = tx_of(i["txid"])["vout"][i["vout"]]["scriptPubKey"]
                assert prev["type"] == "witness_v2_p2mr", (txid, prev["type"])
                wit = [bytes.fromhex(w) for w in i["txinwitness"]]
                ctrl, script_bytes = wit[-1], wit[-2]
                assert ctrl[0] & 0xfe == 0xc2, (txid, "not a 0xc2 Hashstone leaf", hex(ctrl[0]))
                if single_leaf is True:
                    assert ctrl == b"\xc3", (txid, "expected 1-byte control block 0xc3", ctrl.hex())
                elif single_leaf is False:
                    assert len(ctrl) >= 33, (txid, "expected multi-leaf control block", len(ctrl))
                asm = rpc.decodescript(script_bytes.hex())["asm"]
                assert "OP_CHECKSIG" in asm, (txid, asm)
                assert any(len(w) == 660 for w in wit[:-2]), (txid, [len(w) for w in wit])
            if pq:
                for o in t["vout"]:
                    assert o["scriptPubKey"]["type"] == "witness_v2_p2mr", (txid, o["scriptPubKey"]["type"])

        def open_channel(sat):
            t = time.time()
            res = A("open", bob_id, sat)
            cid = res["channel_id"]
            print(f"  open: funding {res['funding_txid']}:{res['funding_vout']} ({tx_of(res['funding_txid'])['vsize']} vB, {time.time() - t:.1f}s)")
            if pq:
                check_hc(res["funding_txid"], single_leaf=True)
            mine(1)
            wait_for(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", "NORMAL")
            return cid

        def pay(payer, payee, msat):
            t = time.time()
            inv = payee("invoice", msat)["invoice"]
            res = payer("pay", inv)
            print(f"  paid {msat // 1000} sat ({time.time() - t:.1f}s)")
            return res

        def confirmed(txid):
            return _try(lambda: tx_of(txid).get("confirmations", 0) > 0)

        # ---- 1: cooperative close through the single-leaf 0xc2 SHRINCS leaf
        print("scenario 1: open, pay both ways, cooperative close (Hashstone 0xc2 single-leaf)")
        cid = open_channel(1_000_000)
        pay(A, B, 200_000_000)
        pay(B, A, 50_000_000)
        ca, cb = chan(A, cid), chan(B, cid)
        assert ca["proposal"] == "hashstone" and cb["proposal"] == "hashstone"
        assert cb["local_msat"] == 150_000_000 and ca["remote_msat"] == 150_000_000, (ca, cb)
        assert ca["local_msat"] == 850_000_000
        assert ca["local_n"] == cb["local_n"] == 4, (ca["local_n"], cb["local_n"])
        res = A("close", cid, "pqc")
        mine(1)
        wait_for(lambda: confirmed(res["closing_txid"]), "closing confirmed")
        wit = tx_of(res["closing_txid"])["vin"][0]["txinwitness"]
        assert [len(w) // 2 for w in wit[:2]] == [660, 660], [len(w) // 2 for w in wit]
        outs = sorted(round(o["value"] * 1e8) for o in tx_of(res["closing_txid"])["vout"])
        print(f"  closed in {res['closing_txid']} ({res['vsize']} vB), outputs {outs}")
        check_hc(res["closing_txid"], single_leaf=True)
        assert outs[0] == 150_000
        wait_for(lambda: chan(A, cid)["state"] == "CLOSED" and chan(B, cid)["state"] == "CLOSED", "CLOSED")

        # ---- 2: force close, both sweep
        print("scenario 2: open, pay, force close (Hashstone 0xc2)")
        cid = open_channel(500_000)
        pay(A, B, 120_000_000)
        fc = A("forceclose", cid)
        print(f"  alice broadcast commitment {fc['n']}: {fc['txid']} ({fc['vsize']} vB)")
        mine(1)
        wait_for(lambda: any(j["done"] and j["kind"] == "remote_to_us" for j in chan(B, cid)["jobs"]), "bob to_remote sweep", mine=None)
        bob_sweep = [j for j in chan(B, cid)["jobs"] if j["kind"] == "remote_to_us"][0]["txid"]
        mine(DELAY)
        wait_for(lambda: any(j["done"] and j["kind"] == "local_delayed" for j in chan(A, cid)["jobs"]), "alice to_local sweep")
        alice_sweep = [j for j in chan(A, cid)["jobs"] if j["kind"] == "local_delayed"][0]["txid"]
        mine(1)
        wait_for(lambda: confirmed(bob_sweep) and confirmed(alice_sweep), "sweeps confirmed")
        print(f"  bob swept to_remote {bob_sweep} ({tx_of(bob_sweep)['vsize']} vB), alice swept to_local after {DELAY} blocks {alice_sweep} ({tx_of(alice_sweep)['vsize']} vB)")
        check_hc(fc["txid"], single_leaf=True)
        check_hc(bob_sweep, single_leaf=True)
        check_hc(alice_sweep, single_leaf=False)
        assert round(tx_of(bob_sweep)["vout"][0]["value"] * 1e8) > 119_000

        # ---- 3: breach
        print("scenario 3: open, pay both ways, bob broadcasts a revoked commitment (Hashstone 0xc2)")
        cid = open_channel(800_000)
        pay(A, B, 300_000_000)   # bob's commitment 2 pays bob 300k
        pay(B, A, 100_000_000)   # bob's commitment 4 pays bob 200k; 2 is revoked
        cb = chan(B, cid)
        assert cb["local_n"] == 4
        cheat = B("cheat", cid, 2)
        print(f"  bob broadcast revoked commitment 2: {cheat['txid']} ({cheat['vsize']} vB)")
        wait_for(lambda: chan(A, cid)["penalty_txid"], "penalty", timeout=120)
        penalty = chan(A, cid)["penalty_txid"]
        mine(1)
        wait_for(lambda: confirmed(penalty), "penalty confirmed")
        ptx = tx_of(penalty)
        taken = round(ptx["vout"][0]["value"] * 1e8)
        print(f"  alice took {taken} sat in penalty {penalty} ({ptx['vsize']} vB, {len(ptx['vin'])} inputs)")
        assert len(ptx["vin"]) == 2 and taken > 790_000, (len(ptx["vin"]), taken)
        assert chan(A, cid)["close_kind"] == "revoked_remote_commitment"
        check_hc(penalty)

        # ---- 4: HTLC-success transaction on chain
        print("scenario 4: held HTLC, payee force closes, HTLC-success transaction (Hashstone 0xc2)")
        cid = open_channel(600_000)
        inv = B("invoice", 250_000_000, "hold")["invoice"]
        A("payasync", inv)
        cb = chan(B, cid)
        assert len(cb["htlcs"]) == 1, cb["htlcs"]
        fc = B("forceclose", cid)
        print(f"  bob broadcast commitment {fc['n']} with the HTLC: {fc['txid']} ({fc['vsize']} vB)")
        mine(1)
        wait_for(lambda: any(j["done"] and j["kind"] == "htlc_tx" for j in chan(B, cid)["jobs"]), "HTLC-success")
        htlc_tx = [j for j in chan(B, cid)["jobs"] if j["kind"] == "htlc_tx"][0]["txid"]
        mine(1)
        wait_for(lambda: confirmed(htlc_tx), "HTLC-success confirmed")
        print(f"  bob's HTLC-success transaction {htlc_tx} ({tx_of(htlc_tx)['vsize']} vB)")
        mine(DELAY)
        wait_for(lambda: any(j["done"] and j["kind"] == "htlc_out" for j in chan(B, cid)["jobs"]), "HTLC output sweep")
        out_sweep = [j for j in chan(B, cid)["jobs"] if j["kind"] == "htlc_out"][0]["txid"]
        mine(1)
        wait_for(lambda: confirmed(out_sweep), "HTLC output sweep confirmed")
        print(f"  bob swept the HTLC output after {DELAY} blocks: {out_sweep} ({tx_of(out_sweep)['vsize']} vB)")
        check_hc(htlc_tx, single_leaf=False)
        check_hc(out_sweep, single_leaf=False)
        assert round(tx_of(out_sweep)["vout"][0]["value"] * 1e8) > 245_000
        wait_for(lambda: any(j["done"] and j["kind"] == "remote_to_us" for j in chan(A, cid)["jobs"]), "alice to_remote sweep")

        for name, port in ctl.items():
            ctrs = [c["shrincs_counters"] for c in call(port, "listchannels")]
            print(f"  {name} SHRINCS counters per channel: {ctrs}")
        ok = True
        print("PASS")
    finally:
        for p in procs[1:]:
            p.terminate()
        _try(lambda: BitcoinRPC(bdir, "regtest", RPCPORT).stop())
        bitcoind.wait(timeout=30)
        if not ok:
            for name in NODES:
                print(f"---- {name}.out (tail)")
                print("".join(open(os.path.join(tmp, f"{name}.out")).readlines()[-40:]))
        if ok and not keep:
            shutil.rmtree(tmp)


def _try(f):
    try:
        return f() if callable(f) else f
    except Exception:
        return None


if __name__ == "__main__":
    main()
