#!/usr/bin/env python3
"""Run all four advanced post-quantum channel suites LIVE on SHRINCSnet in parallel:

  1. musig2       (--proposal hashstone-musig2 --pq-wallet):
       coop close (520 vB), breach + penalty (569 vB),
       HTLC-success (503 vB) + sweep, HTLC-timeout (493 vB) + sweep
  2. dual-leaf-0x03 (--proposal dual-leaf-0x03 --pq-wallet):
       coop close (604 vB), breach + penalty (628 vB)
  3. dual-leaf-0x07 (--proposal dual-leaf-0x07 --pq-wallet):
       coop close (652 vB), breach + penalty (676 vB)
  4. truc         (--proposal hashcover --truc --pq-wallet):
       zero-fee v3 TRUC stateless 5,777 B SHRINCS force close (1,788 vB) + v3 P2A CPFP (315 vB)
       via submitpackage + both sweeps, plus HTLC-success (478 vB) + HTLC-timeout (468 vB)

All datadirs are persisted under /Users/satoshi/Repos/shrincsnet/ln/adv-* and all
results are written as JSON to /Users/satoshi/Repos/shrincsnet/ln/adv-results.json.

Usage: python3 tools/live_advanced.py"""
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
    "musig2": ("hashstone-musig2", False, {"alice": (39535, 39536), "bob": (39545, 39546)}, 4, 0),
    "dual-leaf-0x03": ("dual-leaf-0x03", False, {"alice": (39635, 39636), "bob": (39645, 39646)}, 2, 0),
    "dual-leaf-0x07": ("dual-leaf-0x07", False, {"alice": (39755, 39756), "bob": (39765, 39766)}, 2, 0),
    "truc": ("hashstone", True, {"alice": (39855, 39856), "bob": (39865, 39866)}, 5, 2),
}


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


def run_suite(name, ports, results):
    A, B = ports["alice"][1], ports["bob"][1]
    res = results[name] = {}
    bob = call(B, "getinfo")["node_id"]
    if not call(A, "getinfo")["peers"]:
        call(A, "connect", "127.0.0.1", ports["bob"][0])

    def open_ch(sat):
        r = call(A, "open", bob, sat)
        print(f"[{name}] open {r['funding_txid']} ({r['channel_id'][:10]})", flush=True)
        return r

    def wait_normal(chs):
        for label, c in chs:
            wait(lambda c=c: chan(A, c["channel_id"])["state"] == "NORMAL"
                 and chan(B, c["channel_id"])["state"] == "NORMAL", f"{name} {label} NORMAL")
        print(f"[{name}] all channels NORMAL", flush=True)

    if name == "musig2":
        c_coop = open_ch(2_000_000)
        c_br = open_ch(2_000_000)
        c_hs = open_ch(2_000_000)
        c_ht = open_ch(2_000_000)
        res["funding"] = {k: c["funding_txid"] for k, c in (("coop", c_coop), ("breach", c_br), ("htlc_success", c_hs), ("htlc_timeout", c_ht))}
        wait_normal([("coop", c_coop), ("breach", c_br), ("htlc_success", c_hs), ("htlc_timeout", c_ht)])

        # 1. Coop close (520 vB)
        pay(A, B, 400_000_000, c_coop["channel_id"])
        pay(B, A, 100_000_000, c_coop["channel_id"])
        cc = call(A, "close", c_coop["channel_id"], "pqc")
        res["coop_close"] = cc
        print(f"[{name}] coop close: {cc['closing_txid']} ({cc['vsize']} vB)", flush=True)

        # 2. Breach + penalty (520 vB / 569 vB)
        pay(A, B, 800_000_000, c_br["channel_id"])
        pay(B, A, 300_000_000, c_br["channel_id"])
        ch = call(B, "cheat", c_br["channel_id"], 2)
        wait(lambda: chan(A, c_br["channel_id"])["penalty_txid"], f"{name} penalty")
        res["breach"] = {"revoked_commit": ch["txid"], "penalty": chan(A, c_br["channel_id"])["penalty_txid"]}
        print(f"[{name}] breach: {ch['txid']} -> penalty {res['breach']['penalty']}", flush=True)

        # 3. Held HTLC -> HTLC-success (503 vB)
        inv_s = call(B, "invoice", 500_000_000, "hold")["invoice"]
        call(A, "payasync", inv_s, c_hs["channel_id"], 10)
        fc_s = call(B, "forceclose", c_hs["channel_id"])
        print(f"[{name}] HTLC-success commit: {fc_s['txid']} ({fc_s['vsize']} vB)", flush=True)

        # 4. Expired HTLC -> HTLC-timeout (493 vB)
        inv_t = call(B, "invoice", 500_000_000, "expire")["invoice"]
        pa_t = call(A, "payasync", inv_t, c_ht["channel_id"], 3)
        fc_t = call(A, "forceclose", c_ht["channel_id"])
        print(f"[{name}] HTLC-timeout commit: {fc_t['txid']} ({fc_t['vsize']} vB, cltv={pa_t['cltv_expiry']})", flush=True)

        # Wait for HTLC-success + sweep and HTLC-timeout + sweep.
        wait(lambda: any(j["done"] and j["kind"] == "htlc_tx" for j in chan(B, c_hs["channel_id"])["jobs"]), f"{name} htlc_success")
        hs_tx = [j for j in chan(B, c_hs["channel_id"])["jobs"] if j["kind"] == "htlc_tx"][0]["txid"]
        print(f"[{name}] HTLC-success tx: {hs_tx}", flush=True)
        wait(lambda: any(j["done"] and j["kind"] == "htlc_tx" for j in chan(A, c_ht["channel_id"])["jobs"]), f"{name} htlc_timeout")
        ht_tx = [j for j in chan(A, c_ht["channel_id"])["jobs"] if j["kind"] == "htlc_tx"][0]["txid"]
        print(f"[{name}] HTLC-timeout tx: {ht_tx}", flush=True)
        wait(lambda: any(j["done"] and j["kind"] == "htlc_out" for j in chan(B, c_hs["channel_id"])["jobs"]), f"{name} htlc_success sweep")
        hs_sw = [j for j in chan(B, c_hs["channel_id"])["jobs"] if j["kind"] == "htlc_out"][0]["txid"]
        wait(lambda: any(j["done"] and j["kind"] == "htlc_out" for j in chan(A, c_ht["channel_id"])["jobs"]), f"{name} htlc_timeout sweep")
        ht_sw = [j for j in chan(A, c_ht["channel_id"])["jobs"] if j["kind"] == "htlc_out"][0]["txid"]
        res["htlc_success"] = {"commit": fc_s["txid"], "htlc_tx": hs_tx, "sweep": hs_sw}
        res["htlc_timeout"] = {"commit": fc_t["txid"], "cltv": pa_t["cltv_expiry"], "htlc_tx": ht_tx, "sweep": ht_sw}
        print(f"[{name}] HTLC sweeps done: success={hs_sw}, timeout={ht_sw}", flush=True)

    elif name in ("dual-leaf-0x03", "dual-leaf-0x07"):
        c_coop = open_ch(2_000_000)
        c_br = open_ch(2_000_000)
        res["funding"] = {"coop": c_coop["funding_txid"], "breach": c_br["funding_txid"]}
        wait_normal([("coop", c_coop), ("breach", c_br)])

        pay(A, B, 400_000_000, c_coop["channel_id"])
        pay(B, A, 100_000_000, c_coop["channel_id"])
        cc = call(A, "close", c_coop["channel_id"], "pqc")
        res["coop_close"] = cc
        print(f"[{name}] coop close: {cc['closing_txid']} ({cc['vsize']} vB)", flush=True)

        pay(A, B, 800_000_000, c_br["channel_id"])
        pay(B, A, 300_000_000, c_br["channel_id"])
        ch = call(B, "cheat", c_br["channel_id"], 2)
        wait(lambda: chan(A, c_br["channel_id"])["penalty_txid"], f"{name} penalty")
        res["breach"] = {"revoked_commit": ch["txid"], "penalty": chan(A, c_br["channel_id"])["penalty_txid"]}
        print(f"[{name}] breach: {ch['txid']} -> penalty {res['breach']['penalty']}", flush=True)

    elif name == "truc":
        c_fc = open_ch(2_000_000)
        c_hs = open_ch(2_000_000)
        c_ht = open_ch(2_000_000)
        res["funding"] = {"stateless_fc": c_fc["funding_txid"], "htlc_success": c_hs["funding_txid"], "htlc_timeout": c_ht["funding_txid"]}
        wait_normal([("stateless_fc", c_fc), ("htlc_success", c_hs), ("htlc_timeout", c_ht)])

        # 1. Zero-fee TRUC v3 stateless 5,777 B SHRINCS force close + v3 P2A CPFP via submitpackage!
        pay(A, B, 500_000_000, c_fc["channel_id"])
        fc = call(A, "forceclose", c_fc["channel_id"], "stateless")
        print(f"[{name}] STATELESS TRUC force close: {fc['txid']} ({fc['vsize']} vB) + CPFP {fc['cpfp_txid']} ({fc['cpfp_vsize']} vB)", flush=True)

        # 2. TRUC HTLC-success (478 vB)
        inv_s = call(B, "invoice", 500_000_000, "hold")["invoice"]
        call(A, "payasync", inv_s, c_hs["channel_id"], 10)
        fc_s = call(B, "forceclose", c_hs["channel_id"])
        print(f"[{name}] HTLC-success TRUC commit: {fc_s['txid']} ({fc_s['vsize']} vB) + CPFP {fc_s['cpfp_txid']}", flush=True)

        # 3. TRUC HTLC-timeout (468 vB)
        inv_t = call(B, "invoice", 500_000_000, "expire")["invoice"]
        pa_t = call(A, "payasync", inv_t, c_ht["channel_id"], 3)
        fc_t = call(A, "forceclose", c_ht["channel_id"])
        print(f"[{name}] HTLC-timeout TRUC commit: {fc_t['txid']} ({fc_t['vsize']} vB, cltv={pa_t['cltv_expiry']}) + CPFP {fc_t['cpfp_txid']}", flush=True)

        # Wait for sweeps + HTLC txs.
        wait(lambda: any(j["done"] and j["kind"] == "remote_to_us" for j in chan(B, c_fc["channel_id"])["jobs"]), f"{name} to_remote")
        rem_sw = [j for j in chan(B, c_fc["channel_id"])["jobs"] if j["kind"] == "remote_to_us"][0]["txid"]
        wait(lambda: any(j["done"] and j["kind"] == "local_delayed" for j in chan(A, c_fc["channel_id"])["jobs"]), f"{name} to_local")
        loc_sw = [j for j in chan(A, c_fc["channel_id"])["jobs"] if j["kind"] == "local_delayed"][0]["txid"]
        res["stateless_fc"] = {"commit": fc["txid"], "cpfp": fc["cpfp_txid"], "to_remote": rem_sw, "to_local": loc_sw}
        print(f"[{name}] stateless TRUC sweeps: to_remote={rem_sw}, to_local={loc_sw}", flush=True)

        wait(lambda: any(j["done"] and j["kind"] == "htlc_tx" for j in chan(B, c_hs["channel_id"])["jobs"]), f"{name} htlc_success")
        hs_tx = [j for j in chan(B, c_hs["channel_id"])["jobs"] if j["kind"] == "htlc_tx"][0]["txid"]
        wait(lambda: any(j["done"] and j["kind"] == "htlc_tx" for j in chan(A, c_ht["channel_id"])["jobs"]), f"{name} htlc_timeout")
        ht_tx = [j for j in chan(A, c_ht["channel_id"])["jobs"] if j["kind"] == "htlc_tx"][0]["txid"]
        wait(lambda: any(j["done"] and j["kind"] == "htlc_out" for j in chan(B, c_hs["channel_id"])["jobs"]), f"{name} htlc_success sweep")
        hs_sw = [j for j in chan(B, c_hs["channel_id"])["jobs"] if j["kind"] == "htlc_out"][0]["txid"]
        wait(lambda: any(j["done"] and j["kind"] == "htlc_out" for j in chan(A, c_ht["channel_id"])["jobs"]), f"{name} htlc_timeout sweep")
        ht_sw = [j for j in chan(A, c_ht["channel_id"])["jobs"] if j["kind"] == "htlc_out"][0]["txid"]
        res["htlc_success"] = {"commit": fc_s["txid"], "cpfp": fc_s["cpfp_txid"], "htlc_tx": hs_tx, "sweep": hs_sw}
        res["htlc_timeout"] = {"commit": fc_t["txid"], "cpfp": fc_t["cpfp_txid"], "cltv": pa_t["cltv_expiry"], "htlc_tx": ht_tx, "sweep": ht_sw}
        print(f"[{name}] HTLCs done: success={hs_tx}->{hs_sw}, timeout={ht_tx}->{ht_sw}", flush=True)

    print(f"[{name}] DONE", flush=True)


def main():
    selected = [a for a in sys.argv[1:] if not a.startswith("-")] or list(SUITES)
    active = {k: SUITES[k] for k in selected}
    rpc = BitcoinRPC(BDIR, "signet", RPCPORT, "zeus")
    procs = []
    try:
        # Start pqln.node processes for selected suites.
        for name, (prop, truc, ports, _, _) in active.items():
            for who, (pport, cport) in ports.items():
                ndir = os.path.join(LNBASE, f"adv-{name}-{who}")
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

        # Wait for all control ports to respond.
        for name, (_, _, ports, _, _) in active.items():
            for who, (_, cport) in ports.items():
                wait(lambda c=cport: _try(lambda: call(c, "getinfo")), f"{name}-{who} ready", timeout=60)
        print(f"all {len(procs)} nodes ready", flush=True)

        # Fund every P2MR wallet that needs UTXOs.
        targets = []
        for name, (_, _, ports, n_a, n_b) in active.items():
            for who, n_utxo in (("alice", n_a), ("bob", n_b)):
                if n_utxo == 0:
                    continue
                cport = ports[who][1]
                info = call(cport, "pqaddress")
                need_sat = n_utxo * 4_000_000
                if info["balance_sat"] < need_sat - 100_000:
                    wait(lambda: rpc.getbalances()["mine"]["trusted"] >= 0.05 * n_utxo, "zeus balance")
                    for _ in range(n_utxo):
                        txid = rpc.sendtoaddress(info["address"], "0.04")
                        print(f"funded {name}-{who} ({info['address'][:14]}...): 0.04 sBTC {txid}", flush=True)
                targets.append((f"{name}-{who}", cport, need_sat - 100_000))

        # Wait for 1 confirmation on all P2MR wallet fundings.
        for label, cport, need in targets:
            wait(lambda c=cport, n=need: call(c, "pqaddress")["balance_sat"] >= n, f"{label} P2MR confirmed")
        print("all P2MR wallets funded and confirmed!", flush=True)

        # Run selected suites in parallel threads.
        out_path = os.path.join(LNBASE, "adv-results.json")
        results = json.load(open(out_path)) if os.path.exists(out_path) else {}
        errors = []

        def worker(name, ports):
            try:
                run_suite(name, ports, results)
            except Exception as e:
                import traceback
                errors.append((name, traceback.format_exc()))

        threads = [threading.Thread(target=worker, args=(n, s[2])) for n, s in active.items()]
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
        print("ALL LIVE SUITES SUCCEEDED", flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=15)
            except Exception:
                p.kill()


def _try(f):
    try:
        return f()
    except Exception:
        return None


if __name__ == "__main__":
    main()
