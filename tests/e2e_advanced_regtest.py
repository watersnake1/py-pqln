#!/usr/bin/env python3
"""End-to-end regtest suite covering the advanced pqln modes on Hashstone (all with --pq-wallet):

  1. hashstone-musig2: BIP 327 MuSig2 + SHRINCS (520 vB commit/coop, 503 vB HTLC-success,
     plus on-chain HTLC-timeout after CLTV expiry and breach penalty).
  2. hashstone + --truc: zero-fee v3 TRUC commitments with 0-sat P2A anchor (51024e73),
     CPFP-bumped via submitpackage, including a 5,777 B stateless SHRINCS fallback force close
     and a TRUC breach penalty.

(The previous chain's Dual-Leaf 0x03/0x07 modes are retired: Hashstone has no such key types.)

Usage: tests/e2e_advanced_regtest.py [--keep] [mode ...]
  modes: musig2 truc (default: both)"""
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
from pqln.fw import BITCOIN_DEV, PAY_TO_ANCHOR  # noqa: E402

BIN = os.path.join(BITCOIN_DEV, "build", "bin")
RPCPORT, P2PPORT = 29743, 29744
DELAY = 6


def _try(f):
    try:
        return f() if callable(f) else f
    except Exception:
        return None


def wait_for(pred, what, timeout=240, mine=None):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        if mine:
            mine(1)
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


def run_suite(name, proposal, truc, ports, bdir, rpc, miner, maddr, tmp):
    print(f"\n================ {name} (proposal={proposal}, truc={truc}) ================", flush=True)
    mine = lambda k=1: miner.generatetoaddress(k, maddr)  # noqa: E731
    tx_of = lambda txid: rpc.getrawtransaction(txid, True)  # noqa: E731
    confirmed = lambda txid: _try(lambda: tx_of(txid).get("confirmations", 0) > 0)  # noqa: E731

    procs = []
    ctl = {}
    try:
        for who, (pport, cport) in ports.items():
            ndir = os.path.join(tmp, f"{name}-{who}")
            log = open(os.path.join(tmp, f"{name}-{who}.out"), "w")
            cmd = [
                sys.executable, "-m", "pqln.node", "--datadir", ndir, "--network", "regtest",
                "--proposal", proposal, "--pq-wallet",
                "--bitcoin-datadir", bdir, "--rpcport", str(RPCPORT), "--wallet", who,
                "--peer-port", str(pport), "--control-port", str(cport), "--delay", str(DELAY), "--poll", "0.5",
            ]
            if truc:
                cmd.append("--truc")
            procs.append(subprocess.Popen(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT))
            ctl[who] = cport

        A = lambda m, *p: call(ctl["alice"], m, *p)  # noqa: E731
        B = lambda m, *p: call(ctl["bob"], m, *p)  # noqa: E731
        wait_for(lambda: _try(lambda: A("getinfo")) and _try(lambda: B("getinfo")), f"{name} nodes", 30)
        bob_id = B("getinfo")["node_id"]

        # Fund Alice's (and Bob's for TRUC CPFP) P2MR wallet with 6 confirmed UTXOs.
        paddr_a = A("pqaddress")["address"]
        paddr_b = B("pqaddress")["address"]
        for _ in range(6):
            miner.sendtoaddress(paddr_a, 1)
        if truc:
            for _ in range(2):
                miner.sendtoaddress(paddr_b, 1)
        mine(1)
        wait_for(lambda: A("pqaddress")["balance_sat"] >= 600_000_000, "alice P2MR funded")
        if truc:
            wait_for(lambda: B("pqaddress")["balance_sat"] >= 200_000_000, "bob P2MR funded")
        A("connect", "127.0.0.1", ports["bob"][0])

        def chan(fn, cid):
            return [c for c in fn("listchannels") if c["channel_id"] == cid][0]

        def open_ch(sat):
            res = A("open", bob_id, sat)
            cid = res["channel_id"]
            print(f"  open: {res['funding_txid']} ({tx_of(res['funding_txid'])['vsize']} vB)", flush=True)
            mine(1)
            wait_for(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", "NORMAL")
            return cid

        def pay(payer, payee, msat, cid):
            inv = payee("invoice", msat)["invoice"]
            payer("pay", inv, cid)

        # ---- 1: Cooperative close
        cid = open_ch(1_000_000)
        pay(A, B, 200_000_000, cid)
        pay(B, A, 50_000_000, cid)
        cc = A("close", cid, "pqc")
        mine(1)
        wait_for(lambda: confirmed(cc["closing_txid"]), "coop close confirmed")
        print(f"  coop close: {cc['closing_txid']} ({cc['vsize']} vB)", flush=True)
        if proposal == "hashstone-musig2":
            wit = tx_of(cc["closing_txid"])["vin"][0]["txinwitness"]
            assert [len(w) // 2 for w in wit[:3]] == [660, 660, 64], [len(w) // 2 for w in wit]
            assert wit[-1] == "c3"
            assert cc["vsize"] == 520, cc["vsize"]
        elif proposal == "dual-leaf-0x03":
            assert cc["vsize"] == 604, cc["vsize"]
        elif proposal == "dual-leaf-0x07":
            assert cc["vsize"] == 652, cc["vsize"]

        # ---- 2: Force close + both sweeps (stateless SHRINCS fallback when truc=True!)
        cid = open_ch(500_000)
        pay(A, B, 120_000_000, cid)
        fc = A("forceclose", cid, "stateless") if truc else A("forceclose", cid)
        print(f"  force close: {fc['txid']} ({fc['vsize']} vB)"
              + (f" + TRUC CPFP {fc['cpfp_txid']} ({fc['cpfp_vsize']} vB)" if truc else ""), flush=True)
        if truc:
            ftx = tx_of(fc["txid"])
            assert ftx["version"] == 3, ftx["version"]
            assert any(o["scriptPubKey"]["hex"] == PAY_TO_ANCHOR.hex() and o["value"] == 0 for o in ftx["vout"])
            wit = ftx["vin"][0]["txinwitness"]
            assert any(len(w) // 2 == 5777 for w in wit), [len(w) // 2 for w in wit]
            assert fc["cpfp_vsize"] <= 1000, fc["cpfp_vsize"]
        mine(1)
        assert confirmed(fc["txid"])
        if truc:
            assert confirmed(fc["cpfp_txid"])
        wait_for(lambda: any(j["done"] and j["kind"] == "remote_to_us" for j in chan(B, cid)["jobs"]), "bob to_remote")
        bob_sw = [j for j in chan(B, cid)["jobs"] if j["kind"] == "remote_to_us"][0]["txid"]
        mine(DELAY)
        wait_for(lambda: any(j["done"] and j["kind"] == "local_delayed" for j in chan(A, cid)["jobs"]), "alice to_local")
        alice_sw = [j for j in chan(A, cid)["jobs"] if j["kind"] == "local_delayed"][0]["txid"]
        mine(1)
        assert confirmed(bob_sw) and confirmed(alice_sw)
        print(f"  sweeps: to_remote {tx_of(bob_sw)['vsize']} vB, to_local {tx_of(alice_sw)['vsize']} vB", flush=True)

        # ---- 3: Breach + penalty
        cid = open_ch(800_000)
        pay(A, B, 300_000_000, cid)
        pay(B, A, 100_000_000, cid)
        ch = B("cheat", cid, 2)
        print(f"  revoked commit 2: {ch['txid']} ({ch['vsize']} vB)", flush=True)
        if truc:
            mine(1)  # confirm revoked v3 parent + CPFP so TRUC 1-child limit clears
        wait_for(lambda: chan(A, cid)["penalty_txid"], "penalty")
        pen = chan(A, cid)["penalty_txid"]
        mine(1)
        assert confirmed(pen)
        print(f"  penalty: {pen} ({tx_of(pen)['vsize']} vB)", flush=True)
        if proposal == "hashstone-musig2":
            assert tx_of(pen)["vsize"] == 569
        elif proposal == "dual-leaf-0x03":
            assert tx_of(pen)["vsize"] == 628
        elif proposal == "dual-leaf-0x07":
            assert tx_of(pen)["vsize"] == 676

        # ---- 4: HTLC-success (all modes) + HTLC-timeout (musig2 and truc)
        cid = open_ch(600_000)
        inv = B("invoice", 250_000_000, "hold")["invoice"]
        A("payasync", inv, cid, 10)
        fc = B("forceclose", cid)
        mine(1)
        wait_for(lambda: any(j["done"] and j["kind"] == "htlc_tx" for j in chan(B, cid)["jobs"]), "HTLC-success")
        htx = [j for j in chan(B, cid)["jobs"] if j["kind"] == "htlc_tx"][0]["txid"]
        mine(1)
        assert confirmed(htx)
        print(f"  HTLC-success: {htx} ({tx_of(htx)['vsize']} vB)", flush=True)
        if proposal == "hashstone-musig2":
            assert tx_of(htx)["vsize"] == 503, tx_of(htx)["vsize"]
        mine(DELAY)
        wait_for(lambda: any(j["done"] and j["kind"] == "htlc_out" for j in chan(B, cid)["jobs"]), "HTLC-success sweep")
        hsw = [j for j in chan(B, cid)["jobs"] if j["kind"] == "htlc_out"][0]["txid"]
        mine(1)
        assert confirmed(hsw)

        if name in ("musig2", "truc"):
            cid = open_ch(600_000)
            inv = B("invoice", 250_000_000, "expire")["invoice"]
            pa = A("payasync", inv, cid, 4)
            fc = A("forceclose", cid)
            mine(1)
            # Mine past cltv_expiry so HTLC-timeout becomes final.
            while rpc.getblockcount() < pa["cltv_expiry"]:
                mine(1)
            wait_for(lambda: any(j["done"] and j["kind"] == "htlc_tx" for j in chan(A, cid)["jobs"]), "HTLC-timeout")
            ttx = [j for j in chan(A, cid)["jobs"] if j["kind"] == "htlc_tx"][0]["txid"]
            mine(1)
            assert confirmed(ttx)
            print(f"  HTLC-timeout: {ttx} ({tx_of(ttx)['vsize']} vB, cltv={pa['cltv_expiry']})", flush=True)
            mine(DELAY)
            wait_for(lambda: any(j["done"] and j["kind"] == "htlc_out" for j in chan(A, cid)["jobs"]), "HTLC-timeout sweep")
            tsw = [j for j in chan(A, cid)["jobs"] if j["kind"] == "htlc_out"][0]["txid"]
            mine(1)
            assert confirmed(tsw)
            print(f"  HTLC-timeout sweep: {tsw} ({tx_of(tsw)['vsize']} vB)", flush=True)

        print(f"PASS: {name}", flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=15)


def main():
    keep = "--keep" in sys.argv
    selected = [a for a in sys.argv[1:] if not a.startswith("-")]
    if not selected:
        selected = ["musig2", "truc"]

    tmp = tempfile.mkdtemp(prefix="pqln-adv-e2e-")
    print(f"datadir {tmp}", flush=True)
    bdir = os.path.join(tmp, "bitcoind")
    os.makedirs(bdir)
    with open(os.path.join(bdir, "bitcoin.conf"), "w") as f:
        f.write(f"regtest=1\ntxindex=1\nfallbackfee=0.0001\n[regtest]\n"
                f"testactivationheight=hashstone@1\n"
                f"rpcport={RPCPORT}\nport={P2PPORT}\nlisten=0\n")
    bitcoind = subprocess.Popen([os.path.join(BIN, "bitcoind"), f"-datadir={bdir}"], stdout=subprocess.DEVNULL)
    ok = False
    try:
        rpc = BitcoinRPC(bdir, "regtest", RPCPORT)
        wait_for(lambda: os.path.exists(os.path.join(bdir, "regtest", ".cookie")), "cookie", 30)
        wait_for(lambda: _try(rpc.getblockcount) is not None, "rpc", 30)
        for w in ("miner", "alice", "bob"):
            rpc.createwallet(w)
        miner = BitcoinRPC(bdir, "regtest", RPCPORT, "miner")
        maddr = miner.getnewaddress()
        miner.generatetoaddress(120, maddr)

        specs = {
            "musig2": ("hashstone-musig2", False, {"alice": (30135, 30136), "bob": (30145, 30146)}),
            "truc": ("hashstone", True, {"alice": (30435, 30436), "bob": (30445, 30446)}),
        }
        for key in selected:
            prop, truc, ports = specs[key]
            run_suite(key, prop, truc, ports, bdir, rpc, miner, maddr, tmp)
        ok = True
        print("\nALL PASS", flush=True)
    finally:
        _try(lambda: BitcoinRPC(bdir, "regtest", RPCPORT).stop())
        bitcoind.wait(timeout=30)
        if not ok:
            for fn in sorted(os.listdir(tmp)):
                if fn.endswith(".out"):
                    print(f"---- {fn} (tail)")
                    print("".join(open(os.path.join(tmp, fn)).readlines()[-40:]))
        if ok and not keep:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    main()
