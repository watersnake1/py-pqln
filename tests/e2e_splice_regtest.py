#!/usr/bin/env python3
"""End-to-end regtest suite executing splice-in and splice-out across every pqln
Hashstone signature variation (all with --pq-wallet and per-splice funding key rotation):

  1. hashstone        (0xc2 bare 48 B SHRINCS, single-leaf ctrl=0xc3)
  2. hashstone-hybrid (0xc2 secp256k1 + SHRINCS script hybrid)
  3. hashstone-musig2 (0xc2 BIP 327 MuSig2 + SHRINCS hybrid)
  4. hashstone-truc   (0xc2 SHRINCS + zero-fee TRUC v3 P2A commitments, ending with
                       a stateless 5,777 B force close + v3 CPFP on the spliced output)

(The previous chain's Dual-Leaf variants are retired.)

Usage: python3 tests/e2e_splice_regtest.py [--keep] [mode ...]"""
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
RPCPORT, P2PPORT = 29753, 29754
DELAY = 6

# Expected witness item lengths (excluding script and control block) and control block length.
FUNDING_WIT_SPEC = {
    ("dual-leaf", "pqc"): ([661, 661], 33),
    ("dual-leaf", "ecc"): ([133, 133], 33),
    ("dual-leaf-0x03", "pqc"): ([793, 793], 33),
    ("dual-leaf-0x07", "pqc"): ([857, 857], 33),
    ("hashstone", "pqc"): ([660, 660], 1),
    ("hashstone-hybrid", "pqc"): ([660, 660, 64, 64], 1),
    ("hashstone-musig2", "pqc"): ([660, 660, 64], 1),
}

WALLET_WIT_SPEC = {
    "dual-leaf": ([661], 33),
    "dual-leaf-0x03": ([793], 33),
    "dual-leaf-0x07": ([857], 33),
    "hashstone": ([660], 1),
    "hashstone-hybrid": ([660, 64], 1),
    "hashstone-musig2": ([660, 64], 1),
}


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


def check_witness(tx_json, vin_idx, expected_sig_lens, expected_ctrl_len):
    wit = tx_json["vin"][vin_idx]["txinwitness"]
    lens = [len(w) // 2 for w in wit]
    assert lens[:-2] == expected_sig_lens, f"vin[{vin_idx}] sig lens {lens[:-2]}, expected {expected_sig_lens}"
    assert lens[-1] == expected_ctrl_len, f"vin[{vin_idx}] ctrl len {lens[-1]}, expected {expected_ctrl_len}"


def run_suite(name, proposal, truc, ports, bdir, rpc, miner, maddr, tmp, summary_rows):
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

        paddr_a = A("pqaddress")["address"]
        paddr_b = B("pqaddress")["address"]
        for _ in range(4):
            miner.sendtoaddress(paddr_a, 1)
        if truc:
            for _ in range(2):
                miner.sendtoaddress(paddr_b, 1)
        mine(1)
        wait_for(lambda: A("pqaddress")["balance_sat"] >= 400_000_000, "alice P2MR funded")
        if truc:
            wait_for(lambda: B("pqaddress")["balance_sat"] >= 200_000_000, "bob P2MR funded")
        A("connect", "127.0.0.1", ports["bob"][0])

        def chan(fn, cid):
            return [c for c in fn("listchannels") if c["channel_id"] == cid][0]

        def pay(payer, payee, msat, cid):
            inv = payee("invoice", msat)["invoice"]
            payer("pay", inv, cid)

        # 1. Open channel (1,000,000 sat) and make initial payment so both sides hold balance.
        op = A("open", bob_id, 1_000_000)
        cid = op["channel_id"]
        spk0 = tx_of(op["funding_txid"])["vout"][op["funding_vout"]]["scriptPubKey"]["hex"]
        mine(1)
        wait_for(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", "initial NORMAL")
        pay(A, B, 200_000_000, cid)
        pay(B, A, 50_000_000, cid)
        ca_pre = chan(A, cid)
        assert ca_pre["local_msat"] == 850_000_000 and ca_pre["remote_msat"] == 150_000_000
        assert ca_pre["shrincs_counters"]["funding"] >= 3, ca_pre["shrincs_counters"]
        print(f"  open: {op['funding_txid']} (gen=0, funding_ctr={ca_pre['shrincs_counters']['funding']})", flush=True)

        # 2. Splice-in (+500,000 sat from Alice's P2MR wallet, rotating funding keys to gen 1).
        si = A("splice", cid, 500_000, "pqc")
        assert si["kind"] == "splice-in" and si["funding_gen"] == 1
        si_tx = tx_of(si["splice_txid"])
        assert len(si_tx["vin"]) == 2 and len(si_tx["vout"]) == 2
        check_witness(si_tx, 0, *FUNDING_WIT_SPEC[(proposal, "pqc")])
        check_witness(si_tx, 1, *WALLET_WIT_SPEC[proposal])
        spk1 = si_tx["vout"][0]["scriptPubKey"]["hex"]
        assert spk1 != spk0, "funding scriptPubKey should rotate on splice-in"
        mine(1)
        assert confirmed(si["splice_txid"])
        wait_for(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", "post-splice-in NORMAL")
        ca1, cb1 = chan(A, cid), chan(B, cid)
        assert ca1["funding"] == f"{si['splice_txid']}:0" and cb1["funding"] == f"{si['splice_txid']}:0"
        assert ca1["capacity_sat"] == 1_500_000 and cb1["capacity_sat"] == 1_500_000
        assert ca1["local_msat"] == 1_350_000_000 and ca1["remote_msat"] == 150_000_000
        assert ca1["funding_gen"] == 1 and cb1["funding_gen"] == 1
        assert ca1["shrincs_counters"]["funding"] == 1 and cb1["shrincs_counters"]["funding"] == 1
        print(f"  splice-in (+500k): {si['splice_txid']} ({si['vsize']} vB, fee={si['fee_sat']} sat, gen=1, funding_ctr=1)", flush=True)

        # 3. Payment over spliced-in funding output.
        pay(A, B, 250_000_000, cid)
        pay(B, A, 100_000_000, cid)
        ca1b = chan(A, cid)
        assert ca1b["local_msat"] == 1_200_000_000 and ca1b["remote_msat"] == 300_000_000
        assert ca1b["shrincs_counters"]["funding"] >= 3

        # 4. Splice-out (-300,000 sat to Alice's P2MR wallet, rotating funding keys to gen 2).
        so = A("splice", cid, -300_000, "pqc")
        assert so["kind"] == "splice-out" and so["funding_gen"] == 2
        so_tx = tx_of(so["splice_txid"])
        assert len(so_tx["vin"]) == 1 and len(so_tx["vout"]) == 2
        check_witness(so_tx, 0, *FUNDING_WIT_SPEC[(proposal, "pqc")])
        spk2 = so_tx["vout"][0]["scriptPubKey"]["hex"]
        assert spk2 != spk1 and spk2 != spk0, "funding scriptPubKey should rotate on splice-out"
        assert round(so_tx["vout"][1]["value"] * 1e8) == 300_000
        mine(1)
        assert confirmed(so["splice_txid"])
        wait_for(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", "post-splice-out NORMAL")
        ca2, cb2 = chan(A, cid), chan(B, cid)
        expected_cap2 = 1_500_000 - 300_000 - so["fee_sat"]
        assert ca2["funding"] == f"{so['splice_txid']}:0" and cb2["funding"] == f"{so['splice_txid']}:0"
        assert ca2["capacity_sat"] == expected_cap2 and cb2["capacity_sat"] == expected_cap2
        assert ca2["local_msat"] == (1_200_000 - 300_000 - so["fee_sat"]) * 1000
        assert ca2["remote_msat"] == 300_000_000
        assert ca2["funding_gen"] == 2 and cb2["funding_gen"] == 2
        assert ca2["shrincs_counters"]["funding"] == 1 and cb2["shrincs_counters"]["funding"] == 1
        # Verify the 300,000 sat splice-out output landed unspent in Alice's P2MR wallet.
        out_utxo = rpc.gettxout(so["splice_txid"], 1, True)
        assert out_utxo is not None and round(out_utxo["value"] * 1e8) == 300_000
        assert out_utxo["scriptPubKey"]["address"] == paddr_a
        print(f"  splice-out (-300k): {so['splice_txid']} ({so['vsize']} vB, fee={so['fee_sat']} sat, gen=2, funding_ctr=1)", flush=True)

        # 4b. For dual-leaf, also test a cooperative ECC (0xc4 P-521) splice-out!
        ecc_so_vb = None
        if proposal == "dual-leaf":
            pay(A, B, 50_000_000, cid)
            so_ecc = A("splice", cid, -100_000, "ecc")
            assert so_ecc["kind"] == "splice-out" and so_ecc["leaf"] == "ecc" and so_ecc["funding_gen"] == 3
            so_ecc_tx = tx_of(so_ecc["splice_txid"])
            check_witness(so_ecc_tx, 0, *FUNDING_WIT_SPEC[("dual-leaf", "ecc")])
            mine(1)
            assert confirmed(so_ecc["splice_txid"])
            wait_for(lambda: chan(A, cid)["state"] == "NORMAL" and chan(B, cid)["state"] == "NORMAL", "post-ecc-splice NORMAL")
            assert chan(A, cid)["funding_gen"] == 3
            assert chan(A, cid)["shrincs_counters"]["funding"] == 1
            ecc_so_vb = so_ecc["vsize"]
            print(f"  splice-out ECC 0xc4 (-100k): {so_ecc['splice_txid']} ({so_ecc['vsize']} vB, fee={so_ecc['fee_sat']} sat, gen=3)", flush=True)

        # 5. Final payment over the post-splice-out channel, then close cleanly.
        pay(A, B, 50_000_000, cid)
        if truc:
            fc = A("forceclose", cid, "stateless")
            ftx = tx_of(fc["txid"])
            assert ftx["version"] == 3
            assert any(o["scriptPubKey"]["hex"] == PAY_TO_ANCHOR.hex() and o["value"] == 0 for o in ftx["vout"])
            assert any(len(w) // 2 == 5777 for w in ftx["vin"][0]["txinwitness"])
            mine(1)
            assert confirmed(fc["txid"]) and confirmed(fc["cpfp_txid"])
            wait_for(lambda: any(j["done"] and j["kind"] == "remote_to_us" for j in chan(B, cid)["jobs"]), "bob to_remote")
            bob_sw = [j for j in chan(B, cid)["jobs"] if j["kind"] == "remote_to_us"][0]["txid"]
            mine(DELAY)
            wait_for(lambda: any(j["done"] and j["kind"] == "local_delayed" for j in chan(A, cid)["jobs"]), "alice to_local")
            alice_sw = [j for j in chan(A, cid)["jobs"] if j["kind"] == "local_delayed"][0]["txid"]
            mine(1)
            assert confirmed(bob_sw) and confirmed(alice_sw)
            print(f"  post-splice TRUC stateless force close: {fc['txid']} ({fc['vsize']} vB) + CPFP ({fc['cpfp_vsize']} vB) + sweeps", flush=True)
            close_vb = f"{fc['vsize']}+{fc['cpfp_vsize']}"
        else:
            cc = A("close", cid, "pqc")
            mine(1)
            assert confirmed(cc["closing_txid"])
            print(f"  post-splice coop close: {cc['closing_txid']} ({cc['vsize']} vB)", flush=True)
            close_vb = str(cc["vsize"])

        summary_rows.append((name, si["vsize"], so["vsize"], ecc_so_vb, close_vb))
        print(f"PASS: {name}", flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=15)


def main():
    keep = "--keep" in sys.argv
    selected = [a for a in sys.argv[1:] if not a.startswith("-")]
    specs = {
        "hashstone": ("hashstone", False, {"alice": (31435, 31436), "bob": (31445, 31446)}),
        "hashstone-hybrid": ("hashstone-hybrid", False, {"alice": (31535, 31536), "bob": (31545, 31546)}),
        "hashstone-musig2": ("hashstone-musig2", False, {"alice": (31635, 31636), "bob": (31645, 31646)}),
        "hashstone-truc": ("hashstone", True, {"alice": (31735, 31736), "bob": (31745, 31746)}),
    }
    if not selected:
        selected = list(specs)

    tmp = tempfile.mkdtemp(prefix="pqln-splice-e2e-")
    print(f"datadir {tmp}", flush=True)
    bdir = os.path.join(tmp, "bitcoind")
    os.makedirs(bdir)
    with open(os.path.join(bdir, "bitcoin.conf"), "w") as f:
        f.write(f"regtest=1\ntxindex=1\nfallbackfee=0.0001\n[regtest]\n"
                f"testactivationheight=hashstone@1\n"
                f"rpcport={RPCPORT}\nport={P2PPORT}\nlisten=0\n")
    bitcoind = subprocess.Popen([os.path.join(BIN, "bitcoind"), f"-datadir={bdir}"], stdout=subprocess.DEVNULL)
    ok = False
    summary_rows = []
    try:
        rpc = BitcoinRPC(bdir, "regtest", RPCPORT)
        wait_for(lambda: os.path.exists(os.path.join(bdir, "regtest", ".cookie")), "cookie", 30)
        wait_for(lambda: _try(rpc.getblockcount) is not None, "rpc", 30)
        for w in ("miner", "alice", "bob"):
            rpc.createwallet(w)
        miner = BitcoinRPC(bdir, "regtest", RPCPORT, "miner")
        maddr = miner.getnewaddress()
        miner.generatetoaddress(120, maddr)

        for key in selected:
            prop, truc, ports = specs[key]
            run_suite(key, prop, truc, ports, bdir, rpc, miner, maddr, tmp, summary_rows)

        print("\n=== Measured Splice Vsizes (Regtest, Depth-8 SHRINCS, --pq-wallet) ===")
        print(f"{'Variation':<18} {'Splice-In':>10} {'Splice-Out':>11} {'ECC 0xc4':>10} {'Final Close':>12}")
        for name, si_vb, so_vb, ecc_vb, cl_vb in summary_rows:
            print(f"{name:<18} {si_vb:>7} vB {so_vb:>8} vB {(f'{ecc_vb} vB' if ecc_vb else '-'):>10} {cl_vb:>12}")
        ok = True
        print("\nALL SPLICE SUITES PASS", flush=True)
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
