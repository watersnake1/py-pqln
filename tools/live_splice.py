#!/usr/bin/env python3
"""Run splice-in and splice-out across all signature variations LIVE on SHRINCSnet in parallel:

  1. dual-leaf        (0xc2 0x01 SHRINCS: 733 vB splice-in, 504 vB splice-out, 248 vB 0xc4 ECC splice-out)
  2. dual-leaf-0x03   (0xc2 0x03 SHRINCS + P-521: 882 vB splice-in, 604 vB splice-out)
  3. dual-leaf-0x07   (0xc2 0x07 SHRINCS + P-521 + secp256k1: 955 vB splice-in, 652 vB splice-out)
  4. hashcover        (0xc0 bare SHRINCS: 716 vB splice-in, 495 vB splice-out)
  5. hashstone-hybrid (0xc0 secp256k1 + SHRINCS: 790 vB splice-in, 545 vB splice-out)
  6. hashstone-musig2 (0xc0 MuSig2 + SHRINCS: 765 vB splice-in, 520 vB splice-out)
  7. hashcover-truc   (0xc0 SHRINCS + zero-fee TRUC v3 commitments: confirmed splices + stateless force close)

All datadirs are persisted under /Users/satoshi/Repos/shrincsnet/ln/splice-* and all
results are written as JSON to /Users/satoshi/Repos/shrincsnet/ln/splice-results.json.

Usage: python3 tools/live_splice.py [variation ...]"""
import json
import os
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pqln.chain import BitcoinRPC  # noqa: E402
from pqln.cli import call  # noqa: E402

BDIR = "/Users/satoshi/Repos/shrincsnet/data/signet"
LNBASE = "/Users/satoshi/Repos/shrincsnet/ln"
RPCPORT = 38432
FEERATE = 3
DELAY = 2

SUITES = {
    "dual-leaf": ("dual-leaf", False, {"alice": (39135, 39136), "bob": (39145, 39146)}, 2, 0),
    "dual-leaf-0x03": ("dual-leaf-0x03", False, {"alice": (39235, 39236), "bob": (39245, 39246)}, 2, 0),
    "dual-leaf-0x07": ("dual-leaf-0x07", False, {"alice": (39335, 39336), "bob": (39345, 39346)}, 2, 0),
    "hashstone": ("hashstone", False, {"alice": (39435, 39436), "bob": (39445, 39446)}, 2, 0),
    "hashstone-hybrid": ("hashstone-hybrid", False, {"alice": (39455, 39456), "bob": (39465, 39466)}, 2, 0),
    "hashstone-musig2": ("hashstone-musig2", False, {"alice": (39475, 39476), "bob": (39485, 39486)}, 2, 0),
    "hashcover-truc": ("hashstone", True, {"alice": (39495, 39496), "bob": (39505, 39506)}, 3, 1),
}


def _try(f):
    try:
        return f() if callable(f) else f
    except Exception:
        return None


def wait(pred, what, timeout=3600):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(10)
    raise RuntimeError(f"timeout waiting for {what}")


def chan(port, cid):
    return [c for c in call(port, "listchannels") if c["channel_id"] == cid][0]


def pay(payer, payee, msat, cid):
    inv = call(payee, "invoice", msat)["invoice"]
    call(payer, "pay", inv, cid)


def run_suite(name, proposal, truc, ports, results):
    A, B = ports["alice"][1], ports["bob"][1]
    res = results[name] = {"proposal": proposal, "truc": truc}
    bob = call(B, "getinfo")["node_id"]
    if not call(A, "getinfo")["peers"]:
        call(A, "connect", "127.0.0.1", ports["bob"][0])

    # 1. Open channel (1,000,000 sat)
    op = call(A, "open", bob, 1_000_000)
    cid = op["channel_id"]
    res["channel_id"] = cid
    res["open_txid"] = op["funding_txid"]
    print(f"[{name}] open {op['funding_txid']} ({cid[:10]})", flush=True)
    wait(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", f"{name} open NORMAL")

    pay(A, B, 200_000_000, cid)
    pay(B, A, 50_000_000, cid)

    # 2. Splice-in (+500,000 sat, gen 0 -> 1)
    si = call(A, "splice", cid, 500_000, "pqc")
    res["splice_in"] = si
    print(f"[{name}] splice-in: {si['splice_txid']} ({si['vsize']} vB, fee={si['fee_sat']} sat)", flush=True)
    wait(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", f"{name} splice-in NORMAL")

    pay(A, B, 250_000_000, cid)
    pay(B, A, 100_000_000, cid)

    # 3. Splice-out (-300,000 sat, gen 1 -> 2)
    so = call(A, "splice", cid, -300_000, "pqc")
    res["splice_out"] = so
    print(f"[{name}] splice-out: {so['splice_txid']} ({so['vsize']} vB, fee={so['fee_sat']} sat)", flush=True)
    wait(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", f"{name} splice-out NORMAL")

    # 3b. Dual-Leaf ECC 0xc4 splice-out (-100,000 sat, gen 2 -> 3)
    if proposal == "dual-leaf":
        pay(A, B, 50_000_000, cid)
        so_ecc = call(A, "splice", cid, -100_000, "ecc")
        res["splice_out_ecc"] = so_ecc
        print(f"[{name}] splice-out ECC 0xc4: {so_ecc['splice_txid']} ({so_ecc['vsize']} vB)", flush=True)
        wait(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", f"{name} ecc splice NORMAL")

    # 4. Post-splice payment + clean close
    pay(A, B, 50_000_000, cid)
    rpc_ro = BitcoinRPC(BDIR, "signet", RPCPORT, "zeus")
    confirmed = lambda txid: _try(lambda: rpc_ro.getrawtransaction(txid, True).get("confirmations", 0) > 0)  # noqa: E731
    if truc:
        fc = call(A, "forceclose", cid, "stateless")
        res["close"] = fc
        print(f"[{name}] post-splice TRUC stateless close: {fc['txid']} ({fc['vsize']} vB) + CPFP {fc['cpfp_txid']} ({fc['cpfp_vsize']} vB)", flush=True)
        wait(lambda: any(j["done"] and j["kind"] == "remote_to_us" for j in chan(B, cid)["jobs"]), f"{name} to_remote")
        wait(lambda: any(j["done"] and j["kind"] == "local_delayed" for j in chan(A, cid)["jobs"]), f"{name} to_local")
        rem_sw = [j for j in chan(B, cid)["jobs"] if j["kind"] == "remote_to_us"][0]["txid"]
        loc_sw = [j for j in chan(A, cid)["jobs"] if j["kind"] == "local_delayed"][0]["txid"]
        res["sweeps"] = {"to_remote": rem_sw, "to_local": loc_sw}
        wait(lambda: confirmed(rem_sw) and confirmed(loc_sw), f"{name} sweeps confirmed")
    else:
        cc = call(A, "close", cid, "pqc")
        res["close"] = cc
        print(f"[{name}] post-splice coop close: {cc['closing_txid']} ({cc['vsize']} vB)", flush=True)
        wait(lambda: confirmed(cc["closing_txid"]), f"{name} coop close confirmed")
    print(f"[{name}] DONE", flush=True)


def main():
    selected = [a for a in sys.argv[1:] if not a.startswith("-")] or list(SUITES)
    active = {k: SUITES[k] for k in selected}
    rpc = BitcoinRPC(BDIR, "signet", RPCPORT, "zeus")
    procs = []
    try:
        for name, (prop, truc, ports, _, _) in active.items():
            for who, (pport, cport) in ports.items():
                ndir = os.path.join(LNBASE, f"splice-{name}-{who}")
                os.makedirs(ndir, exist_ok=True)
                log = open(os.path.join(ndir, "stdout.log"), "w")
                wname = "zeus" if who == "alice" else "bob"
                cmd = [
                    sys.executable, "-m", "pqln.node", "--datadir", ndir, "--network", "signet",
                    "--proposal", prop, "--pq-wallet",
                    "--bitcoin-datadir", BDIR, "--rpcport", str(RPCPORT), "--wallet", wname,
                    "--peer-port", str(pport), "--control-port", str(cport),
                    "--feerate", str(FEERATE), "--delay", str(DELAY), "--poll", "5",
                ]
                if truc:
                    cmd.append("--truc")
                procs.append(subprocess.Popen(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT))

        for name, (_, _, ports, _, _) in active.items():
            for who, (_, cport) in ports.items():
                wait(lambda c=cport: _try(lambda: call(c, "getinfo")), f"{name}-{who} ready", timeout=60)
        print(f"all {len(procs)} nodes ready", flush=True)

        targets = []
        batch_outs = {}
        for name, (_, _, ports, n_a, n_b) in active.items():
            for who, n_utxo in (("alice", n_a), ("bob", n_b)):
                if n_utxo == 0:
                    continue
                cport = ports[who][1]
                info = call(cport, "pqaddress")
                need_sat = n_utxo * 2_000_000
                if info["balance_sat"] < need_sat - 100_000:
                    batch_outs[info["address"]] = f"{need_sat / 1e8:.8f}"
                targets.append((f"{name}-{who}", cport, need_sat - 100_000))

        if batch_outs:
            raw = rpc.createrawtransaction([], batch_outs)
            funded = rpc.fundrawtransaction(raw, {"fee_rate": FEERATE})
            signed = rpc.signrawtransactionwithwallet(funded["hex"])
            assert signed["complete"], signed
            ftxid = rpc.sendrawtransaction(signed["hex"])
            print(f"batch-funded {len(batch_outs)} P2MR wallets in tx {ftxid}", flush=True)

        for label, cport, need in targets:
            wait(lambda c=cport, n=need: call(c, "pqaddress")["balance_sat"] >= n, f"{label} P2MR confirmed")
        print("all P2MR wallets funded and confirmed!", flush=True)

        out_path = os.path.join(LNBASE, "splice-results.json")
        results = json.load(open(out_path)) if os.path.exists(out_path) else {}
        errors = []

        def worker(name, prop, truc, ports):
            try:
                run_suite(name, prop, truc, ports, results)
            except Exception:
                import traceback
                errors.append((name, traceback.format_exc()))

        threads = [threading.Thread(target=worker, args=(n, s[0], s[1], s[2])) for n, s in active.items()]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        with open(out_path, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nwrote {out_path}", flush=True)
        print(json.dumps(results, indent=2), flush=True)
        if errors:
            for name, tb in errors:
                print(f"ERROR in {name}:\n{tb}", flush=True)
            sys.exit(1)
        print("ALL LIVE SPLICE SUITES SUCCEEDED", flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=15)
            except Exception:
                p.kill()


if __name__ == "__main__":
    main()
