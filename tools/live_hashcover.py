#!/usr/bin/env python3
"""On SHRINCSnet: open four Hashcover (0xc0 OP_CHECKSIG*) channels from
alice-hc's single-leaf 0xc0 P2MR wallet:

  1. 0.10 sBTC channel: pay both ways off-chain, leave open.
  2. 0.02 sBTC channel: pay both ways, cooperative close (single-leaf 0xc0).
  3. 0.02 sBTC channel: pay, alice force closes, bob sweeps to_remote and
     alice sweeps to_local after CSV delay (6 blocks).
  4. 0.02 sBTC channel: pay both ways, bob broadcasts revoked commitment 2,
     alice sweeps with the 2-input 0xc0 penalty transaction.

Usage: tools/live_hashcover.py [--wait-csv]
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqln.cli import call  # noqa: E402

A, B = 39836, 39846


def chan(port, cid):
    return [c for c in call(port, "listchannels") if c["channel_id"] == cid][0]


def wait(pred, what, timeout=3600):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return
        time.sleep(10)
    raise SystemExit(f"timeout: {what}")


def pay(payer, payee, msat, cid):
    inv = call(payee, "invoice", msat)["invoice"]
    call(payer, "pay", inv, cid)


def main():
    wait_csv = "--wait-csv" in sys.argv
    if not call(A, "getinfo")["peers"]:
        call(A, "connect", "127.0.0.1", 39845)
    bob = call(B, "getinfo")["node_id"]

    # Wait until all 4 funding UTXOs (0.30 sBTC total) are confirmed in alice-hc's P2MR wallet.
    wait(lambda: call(A, "pqaddress")["balance_sat"] >= 29_900_000, "alice-hc P2MR wallet funded")
    print(f"alice-hc P2MR balance: {call(A, 'pqaddress')['balance_sat']} sat", flush=True)

    open_ch = call(A, "open", bob, 10_000_000)
    coop_ch = call(A, "open", bob, 2_000_000)
    fc_ch = call(A, "open", bob, 2_000_000)
    br_ch = call(A, "open", bob, 2_000_000)

    print(f"open channel funding:       {open_ch['funding_txid']}:{open_ch['funding_vout']} ({open_ch['channel_id'][:12]})", flush=True)
    print(f"coop-close channel funding: {coop_ch['funding_txid']}:{coop_ch['funding_vout']} ({coop_ch['channel_id'][:12]})", flush=True)
    print(f"force-close channel funding:{fc_ch['funding_txid']}:{fc_ch['funding_vout']} ({fc_ch['channel_id'][:12]})", flush=True)
    print(f"breach channel funding:     {br_ch['funding_txid']}:{br_ch['funding_vout']} ({br_ch['channel_id'][:12]})", flush=True)

    for label, c in (("open", open_ch), ("coop", coop_ch), ("force-close", fc_ch), ("breach", br_ch)):
        wait(lambda c=c: chan(A, c["channel_id"])["state"] == "NORMAL"
             and chan(B, c["channel_id"])["state"] == "NORMAL", f"{label} NORMAL")
    print("all 4 Hashcover channels NORMAL", flush=True)

    # 1. Live open channel: pay both ways off-chain and leave open.
    pay(A, B, 200_000_000, open_ch["channel_id"])
    pay(B, A, 50_000_000, open_ch["channel_id"])
    print(f"open channel off-chain payments done (n={chan(A, open_ch['channel_id'])['local_n']})", flush=True)

    # 2. Cooperative close through single-leaf 0xc0 funding output.
    pay(A, B, 400_000_000, coop_ch["channel_id"])
    pay(B, A, 100_000_000, coop_ch["channel_id"])
    cc = call(A, "close", coop_ch["channel_id"], "pqc")
    print(f"cooperative close: {cc['closing_txid']} ({cc['vsize']} vB)", flush=True)

    # 3. Force close by Alice.
    pay(A, B, 500_000_000, fc_ch["channel_id"])
    fc = call(A, "forceclose", fc_ch["channel_id"])
    print(f"alice force close (commitment {fc['n']}): {fc['txid']} ({fc['vsize']} vB)", flush=True)

    # 4. Breach by Bob (broadcasts revoked commitment 2), penalty by Alice.
    pay(A, B, 800_000_000, br_ch["channel_id"])   # bob commitment 2: bob has 800k
    pay(B, A, 300_000_000, br_ch["channel_id"])   # bob commitment 4: bob has 500k; 2 is revoked
    br = call(B, "cheat", br_ch["channel_id"], 2)
    print(f"bob broadcast REVOKED commitment 2: {br['txid']} ({br['vsize']} vB)", flush=True)
    wait(lambda: chan(A, br_ch["channel_id"])["penalty_txid"], "alice penalty")
    print(f"alice penalty: {chan(A, br_ch['channel_id'])['penalty_txid']}", flush=True)

    # Wait for Bob's to_remote sweep (after force-close commitment confirms).
    wait(lambda: any(j["done"] and j["kind"] == "remote_to_us" for j in chan(B, fc_ch["channel_id"])["jobs"]), "bob to_remote sweep")
    rj = [j for j in chan(B, fc_ch["channel_id"])["jobs"] if j["kind"] == "remote_to_us"][0]
    print(f"bob to_remote sweep: {rj['txid']}", flush=True)

    if wait_csv:
        wait(lambda: any(j["done"] and j["kind"] == "local_delayed" for j in chan(A, fc_ch["channel_id"])["jobs"]), "alice to_local CSV sweep")
        lj = [j for j in chan(A, fc_ch["channel_id"])["jobs"] if j["kind"] == "local_delayed"][0]
        print(f"alice to_local CSV sweep: {lj['txid']}", flush=True)

    print("DONE", flush=True)


if __name__ == "__main__":
    main()
