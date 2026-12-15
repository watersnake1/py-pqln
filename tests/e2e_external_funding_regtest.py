#!/usr/bin/env python3
"""End-to-end regtest test of single-transaction (external) channel funding: openext / fundext.

The opener's node negotiates the channel and publishes the funding address (openext). An outside
wallet builds an unsigned transaction paying it (here: bitcoind's wallet), the nodes exchange
commitment signatures for its txid (fundext), and only then is it signed and broadcast. The
channel's close_to script receives the cooperative close output.

Also checks the refusals: a wrong amount, a non-witness input (txid would change when signed),
an unknown channel id. Each refused channel ends ABANDONED and nothing is signed.

Usage: tests/e2e_external_funding_regtest.py [--keep]   (bitcoind from $PQLN_BITCOIN_DEV/build/bin)"""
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
RPCPORT, P2PPORT = 29643, 29644
NODES = {"alice": (29935, 29936), "bob": (29945, 29946)}  # peer port, control port


def _try(f):
    try:
        return f()
    except Exception:
        return None


def wait_for(pred, what, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


def expect_error(f, text):
    try:
        f()
    except RuntimeError as e:
        assert text in str(e), (text, str(e))
        return str(e)
    raise AssertionError(f"expected an error containing {text!r}")


def main():
    keep = "--keep" in sys.argv
    tmp = tempfile.mkdtemp(prefix="pqln-extfund-e2e-")
    print(f"datadir {tmp}")
    bdir = os.path.join(tmp, "bitcoind")
    os.makedirs(bdir)
    with open(os.path.join(bdir, "bitcoin.conf"), "w") as f:
        f.write(f"regtest=1\ntxindex=1\nfallbackfee=0.0001\n[regtest]\n"
                f"testactivationheight=p2mr@1\ntestactivationheight=hashcover@1\n"
                f"rpcport={RPCPORT}\nport={P2PPORT}\nlisten=0\n")
    procs = [subprocess.Popen([os.path.join(BIN, "bitcoind"), f"-datadir={bdir}"], stdout=subprocess.DEVNULL)]
    ok = False
    try:
        rpc = BitcoinRPC(bdir, "regtest", RPCPORT)
        wait_for(lambda: os.path.exists(os.path.join(bdir, "regtest", ".cookie")), "cookie", 30)
        wait_for(lambda: _try(rpc.getblockcount) is not None, "rpc", 30)
        for w in ("miner", "funder", "legacy", "alice", "bob"):
            rpc.createwallet(w)
        miner = BitcoinRPC(bdir, "regtest", RPCPORT, "miner")
        funder = BitcoinRPC(bdir, "regtest", RPCPORT, "funder")  # the outside wallet
        maddr = miner.getnewaddress()
        miner.generatetoaddress(110, maddr)
        miner.sendtoaddress(funder.getnewaddress("", "bech32m"), 5)
        legacy_addr = BitcoinRPC(bdir, "regtest", RPCPORT, "legacy").getnewaddress("", "legacy")
        legacy_txid = miner.sendtoaddress(legacy_addr, 1)
        mine = lambda k=1: miner.generatetoaddress(k, maddr)  # noqa: E731
        mine(1)

        ctl = {}
        for name, (pport, cport) in NODES.items():
            log = open(os.path.join(tmp, f"{name}.out"), "w")
            procs.append(subprocess.Popen(
                [sys.executable, "-m", "pqln.node", "--datadir", os.path.join(tmp, name), "--network", "regtest",
                 "--proposal", "hashcover", "--bitcoin-datadir", bdir, "--rpcport", str(RPCPORT), "--wallet", name,
                 "--peer-port", str(pport), "--control-port", str(cport), "--delay", "6", "--poll", "0.5"],
                cwd=ROOT, stdout=log, stderr=subprocess.STDOUT))
            ctl[name] = cport
        A = lambda m, *p: call(ctl["alice"], m, *p)  # noqa: E731
        B = lambda m, *p: call(ctl["bob"], m, *p)  # noqa: E731
        wait_for(lambda: _try(lambda: A("getinfo")) and _try(lambda: B("getinfo")), "nodes", 30)
        bob_id = B("getinfo")["node_id"]
        A("connect", "127.0.0.1", NODES["bob"][0])

        def chan(ctl_fn, cid):
            return [c for c in ctl_fn("listchannels") if c["channel_id"] == cid][0]

        def unsigned_paying(address, sat):
            raw = funder.createrawtransaction([], [{address: f"{sat / 1e8:.8f}"}])
            return funder.fundrawtransaction(raw, {"fee_rate": 2})["hex"]

        # ---- 1: open funded by an outside wallet, pay, cooperative close to close_to
        print("scenario 1: openext -> outside wallet builds the funding tx -> fundext -> sign, broadcast")
        close_to_addr = miner.getnewaddress("", "bech32m")
        close_to = miner.getaddressinfo(close_to_addr)["scriptPubKey"]
        req = A("openext", bob_id, 1_000_000, close_to)
        cid = req["channel_id"]
        assert req["funding_sat"] == 1_000_000 and req["funding_address"].startswith("bcrt1z"), req
        assert chan(A, cid)["state"] == "OPENING"
        unsigned = unsigned_paying(req["funding_address"], 1_000_000)
        txid = funder.decoderawtransaction(unsigned)["txid"]
        res = A("fundext", cid, unsigned)
        assert res["funding_txid"] == txid, (res, txid)
        assert chan(A, cid)["state"] == chan(B, cid)["state"] == "AWAITING_FUNDING"
        assert rpc.getrawmempool() == [], "the node must not broadcast an external funding tx"
        signed = funder.signrawtransactionwithwallet(unsigned)
        assert signed["complete"] and funder.decoderawtransaction(signed["hex"])["txid"] == txid
        funder.sendrawtransaction(signed["hex"])
        print(f"  funding {txid}:{res['funding_vout']} built and broadcast by the outside wallet")
        mine(1)
        wait_for(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", "NORMAL")
        assert chan(A, cid)["funding_source"] == "external"
        inv = B("invoice", 200_000_000)["invoice"]
        A("pay", inv)
        print("  paid 200000 sat")
        close = A("close", cid, "pqc")
        mine(1)
        wait_for(lambda: chan(A, cid)["state"] == "CLOSED" and chan(B, cid)["state"] == "CLOSED", "CLOSED")
        outs = rpc.getrawtransaction(close["closing_txid"], True)["vout"]
        mine_out = [o for o in outs if o["scriptPubKey"]["hex"] == close_to]
        assert len(mine_out) == 1 and round(mine_out[0]["value"] * 1e8) > 790_000, outs
        print(f"  closed in {close['closing_txid']}: alice's {round(mine_out[0]['value'] * 1e8)} sat paid to close_to")

        # ---- 2: refusals; each channel is abandoned and nothing is signed
        print("scenario 2: refusals")
        req = A("openext", bob_id, 500_000)
        expect_error(lambda: A("fundext", req["channel_id"], unsigned_paying(req["funding_address"], 499_999)),
                     "must pay exactly 500000")
        assert chan(A, req["channel_id"])["state"] == "ABANDONED"
        print("  wrong amount refused")
        req = A("openext", bob_id, 500_000)
        legacy_vout = [o["n"] for o in rpc.getrawtransaction(legacy_txid, True)["vout"]
                       if o["scriptPubKey"].get("address") == legacy_addr][0]
        bad = rpc.createrawtransaction([{"txid": legacy_txid, "vout": legacy_vout}],
                                       [{req["funding_address"]: "0.00500000"}, {maddr: "0.99000000"}])
        expect_error(lambda: A("fundext", req["channel_id"], bad), "witness outputs")
        assert chan(A, req["channel_id"])["state"] == "ABANDONED"
        print("  non-witness (legacy) input refused")
        expect_error(lambda: A("fundext", "00" * 32, unsigned), "no channel waiting")
        expect_error(lambda: A("openext", bob_id, 500_000, "6a00"), "witness-program")
        print("  unknown channel and bad close_to refused")
        assert rpc.getrawmempool() == []
        print("PASS")
        ok = True
    finally:
        for p in procs[1:]:
            p.terminate()
        try:
            BitcoinRPC(bdir, "regtest", RPCPORT).stop()
        except Exception:
            procs[0].terminate()
        procs[0].wait(30)
        if ok and not keep:
            shutil.rmtree(tmp, ignore_errors=True)
        elif not ok:
            print(f"logs kept in {tmp}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
