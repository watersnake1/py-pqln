# py-pqln

A prototype post-quantum Lightning channel using **SHRINCS** (stateful hash-based signatures) over
**Pay-to-Merkle-Root** (P2MR, witness v2) outputs, on [SHRINCSnet](https://shrincsnet.com) and on
local regtest.

> **SHRINCSnet relaunched on 2026-12-23 to run [Hashstone](https://hashstone.org/)** (BIP 360 P2MR +
> bip-tapscript-c2): leaf version `0xc2` is BIP 342 tapscript whose `OP_CHECKSIG*` take 32-byte
> secp256k1, 48-byte SHRINCS (key_version `0x03`, context `bitcoin/tapscript`) or 66-byte P-521 keys.
> The previous chain's Dual-Leaf P2MR (`0xc2` typed keys + `0xc4`) and Hashcover (`0xc0`
> `OP_CHECKSHRINCS*`) rules are gone. This fork runs on Hashstone: the Hashcover scripts moved to
> `0xc2` leaves and `OP_CHECKSIG*`, and the old proposals are refused (a `0xc4` leaf is now an
> undefined leaf version, spendable by anyone who knows it). P2MR helpers are in
> [pqln/p2mr.py](pqln/p2mr.py), since the node's test framework no longer has them.
>
> **[docs/hashstone.md](docs/hashstone.md)**: every change this fork makes, and how to set up a node that a
> peer on another machine can open a channel with (networking, what to exchange, commands).

- **Hashstone** (`--proposal hashstone`, the default): P2MR leaf version `0xc2`, bare 48-byte SHRINCS
  keys with `OP_CHECKSIG` / `OP_CHECKSIGVERIFY`, `SIGHASH_DEFAULT`, single-leaf control blocks `0xc3`,
  scripts in [pqln/scripts_hashstone.py](pqln/scripts_hashstone.py).
- **Hashstone SHRINCS + secp256k1 hybrids** (`--proposal hashstone-hybrid`, `hashstone-musig2`):
  Same `0xc2` single-leaf trees requiring both a BIP 340 secp256k1 signature (32-byte key) and a
  SHRINCS signature (48-byte key) on every spend, with optional BIP 327 MuSig2 aggregation on
  2-of-2 spends ([pqln/scripts_hashstone_hybrid.py](pqln/scripts_hashstone_hybrid.py),
  [pqln/scripts_hashstone_musig2.py](pqln/scripts_hashstone_musig2.py),
  [pqln/musig2.py](pqln/musig2.py)).
- **Zero-fee TRUC (v3) commitments with P2A anchors** (`--truc`, composable with any proposal):
  0-sat fee v3 commitments carrying a 0-sat Pay-to-Anchor (`51024e73`) output, CPFP-bumped via
  `submitpackage` so variable-size signatures (including the 5,777 B stateless SHRINCS fallback)
  need no upfront fee over-budgeting.

Poon-Dryja channels with BOLT 2 style messages and BOLT 3 style transactions, adapted for SHRINCS
and P2MR. Does not interoperate with BOLT implementations. Test coins only; do not use with real
funds.

## Requirements

- [shrincsnet/bitcoin-dev](https://github.com/shrincsnet/bitcoin-dev) branch
  `hashstone-pr7-signet` (commit `8067cc7`, the Hashstone node SHRINCSnet runs), built with the wallet,
  or its prebuilt binaries. Set `PQLN_BITCOIN_DEV` to the checkout (default `~/Repos/shrincsnet/bitcoin-dev`).
- Python 3.11+ (standard library only; imports the SHRINCS/P-521/secp256k1 signers and BIP 341
  signature messages from `bitcoin-dev`'s functional test framework).

## Test

Each proposal has its own regtest end-to-end test script (~90-110 s each, running cooperative
close, force close + sweeps, revoked commitment + penalty, and held HTLC + HTLC-success):

```sh
# Hashstone P2MR (0xc2 OP_CHECKSIG with 48-byte SHRINCS keys, single-leaf funding / to_remote / wallet)
python3 tests/e2e_hashstone_regtest.py
python3 tests/e2e_hashstone_regtest.py --pq-wallet

# Hashstone SHRINCS + secp256k1 script hybrid (0xc2, both sigs on every spend)
python3 tests/e2e_hashstone_hybrid_regtest.py
python3 tests/e2e_hashstone_hybrid_regtest.py --pq-wallet

# Advanced suite: MuSig2+SHRINCS, TRUC v3 + P2A stateless fallback, HTLC-timeout
python3 tests/e2e_advanced_regtest.py

# Splice-in and splice-out for hashstone, hashstone-hybrid, hashstone-musig2 and hashstone + TRUC v3
python3 tests/e2e_splice_regtest.py

# The basic suite (default proposal) on a node without txindex
PQLN_NO_TXINDEX=1 python3 tests/e2e_regtest.py --pq-wallet
```

The results/ and docs/ pages and `tools/compare_proposals.py` describe the previous chain's
proposals (Dual-Leaf, Hashcover) and their measured sizes; Hashstone's `hashstone*` sizes equal
Hashcover's (same scripts, same signatures).

With `--pq-wallet`, channels are funded from the node's P2MR wallet and all closes and sweeps pay
back to P2MR, with zero secp256k1 signatures anywhere.

## Run on SHRINCSnet

```sh
python3 -m pqln.node --datadir ln/alice --network signet --proposal hashstone --pq-wallet \
    --bitcoin-datadir <bitcoind datadir> --rpcport 38332 \
    --peer-port 39735 --control-port 39736 --feerate 3
python3 -m pqln.cli --control 39736 connect 127.0.0.1 39745
python3 -m pqln.cli --control 39736 open <peer node_id> 10000000
python3 -m pqln.cli --control 39746 invoice 100000000        # msat
python3 -m pqln.cli --control 39736 pay <invoice> [channel_id]
python3 -m pqln.cli --control 39736 splice <channel_id> 500000 pqc    # splice-in (+sat) or splice-out (-sat)
python3 -m pqln.cli --control 39736 close <channel_id> pqc   # or forceclose
```

Use `--proposal` with `hashstone`, `hashstone-hybrid`, or `hashstone-musig2`, and add `--truc` for
zero-fee v3 commitments with P2A anchors. The bitcoind RPC cookie of a custom signet is found in
`<datadir>/signet_<magic>/` (SHRINCSnet: `signet_792cf696`). Channel files of the retired proposals
are skipped at start.

## Pruned Nodes, No Wallet, Seed Over a Pipe

- **No txindex needed.** A confirmed transaction the node watches (funding, commitments, sweep parents) is
  found by looking through the recent blocks (up to 2016 back, never below `pruneheight`), each block once
  per transaction; its block hash is remembered in `DATADIR/tx_blocks.json` and passed to
  `getrawtransaction`. A pruned bitcoind (`prune=550`) works. Test: `PQLN_NO_TXINDEX=1 python3 tests/e2e_regtest.py --pq-wallet`.
- **No bitcoind wallet with `--pq-wallet`.** `--wallet` is only needed for classical (bitcoind wallet) funding.
- **`--seed-fd N`** reads the node seed (64 hex) from an inherited file descriptor instead of `DATADIR/seed`,
  so a parent process can keep it encrypted and the seed is never written to disk.
- **`--peer-host HOST`** is where the node accepts peers: `127.0.0.1` (default, this machine only) or
  `0.0.0.0` (every interface, for peers on other machines). The control port always stays on
  `127.0.0.1`: it has no authentication. Peer connections are not encrypted or authenticated either.
- **Sealed key files.** `keys/*.json` no longer hold SHRINCS secret keys in the clear: the cached key is
  XORed with a pad derived from the key's seed (which derives from the node seed) and checked on load.
  Older files are sealed the first time they are loaded.

## Single-Transaction (External) Funding

A channel can be funded directly by a wallet outside the node: the funding transaction spends
the outside wallet's coins straight into the channel output, with no intermediate payment to the
node's own wallet. Like LND's PSBT funding flow, commitments are signed before the funding
transaction is:

```sh
python3 -m pqln.cli --control 39736 openext <peer node_id> <funding_sat> [close_to_spk_hex]
# -> {channel_id, funding_address, funding_spk, funding_sat, timeout_s}; nothing is signed yet
# build an UNSIGNED transaction paying exactly funding_sat to funding_address (witness inputs only)
python3 -m pqln.cli --control 39736 fundext <channel_id> <unsigned_tx_hex>
# -> {funding_txid, funding_vout}: both commitments are signed for that txid
# now sign the funding transaction in the outside wallet and broadcast it; the node watches for it
```

- `fundext` must arrive within `timeout_s` (540 s; the peer waits 600 s for `funding_created`).
- The transaction must pay `funding_sat` to the funding output exactly once and spend only witness
  outputs (segwit, Taproot, P2MR), so signing cannot change its txid. A refused transaction leaves
  the channel `ABANDONED`; nothing was signed.
- The node never broadcasts an external funding transaction.
- Optional `close_to`: a witness scriptPubKey (hex) that this channel's cooperative close, sweeps
  and splice-outs pay instead of the node's wallet, so coins can return to the funding wallet.
- Test: `python3 tests/e2e_external_funding_regtest.py` (also covers the two methods below).

Where coins go when a channel ends, and getting coins out of the node's own P2MR wallet:

```sh
python3 -m pqln.cli --control 39736 setcloseto <channel_id> [spk_hex]
# this side's share of a later close (cooperative or forced) and its sweeps pay spk_hex;
# no spk_hex: back to the node's wallet. Refused once the channel is SHUTDOWN/CLOSING/CLOSED.
python3 -m pqln.cli --control 39736 withdraw <spk_hex> [<sat>|all] [feerate]
# pay from the node's P2MR wallet: an amount (change stays) or every confirmed coin (no change)
```

## Measured Sizes (All Verified Live on SHRINCSnet, Depth-8 SHRINCS)

| Transaction | Dual-Leaf `0x01` | Dual-Leaf `0x03` | Dual-Leaf `0x07` | Hashcover `0xc0` | HC + secp256k1 | HC + MuSig2 |
|---|---:|---:|---:|---:|---:|---:|
| Funding (1 P2MR in, 2 out) | 326 vB | 375 vB | 399 vB | 317 vB | 342 vB | 342 vB |
| Splice-in (2 P2MR in, 2 out) | 733 vB | 882 vB | 955 vB | 716 vB | 790 vB | 765 vB |
| Commitment / coop / splice-out | 504 vB | 604 vB | 652 vB | 495 vB | 545 vB | 520 vB |
| HTLC-success | 479 vB | 579 vB | 627 vB | 478 vB | 528 vB | 503 vB |
| HTLC-timeout | - | - | - | 468 vB | - | 493 vB |
| `to_local` CSV sweep | 283 vB | 333 vB | 357 vB | 283 vB | 308 vB | 308 vB |
| `to_remote` sweep | 283 vB | 332 vB | 356 vB | 274 vB | 299 vB | 299 vB |
| Penalty (2 inputs) | 528 vB | 628 vB | 676 vB | 519 vB | 569 vB | 569 vB |

*(Zero-fee TRUC v3 commitments add +13 vB for the 0-sat P2A anchor, e.g. `508 vB` stateful or
`1,788 vB` with a 5,777 B stateless SHRINCS fallback, bumped by a `315 vB` v3 P2A CPFP child.)*

## Live SHRINCSnet Results

Full transaction logs, heights, sizes, and explorer links live in [results/](results/README.md):

| Run | Proposal / Mode | Highlights | Full Log |
|---|---|---|---|
| 2026-12-09 | Dual-Leaf `0x01` (`0xc2`/`0xc4`) | Open PQ channel (`34ac3169...`), force close + CSV-6 sweep (`283 vB`), PQ breach penalty (`528 vB`) | [results/2026-12-09-dual-leaf-p2mr.md](results/2026-12-09-dual-leaf-p2mr.md) |
| 2026-12-12 | Hashcover (`0xc0`) | Open PQ channel (`cf70a68b...`), single-leaf coop close (`495 vB`), force close + sweeps (`274`/`283 vB`), penalty (`519 vB`) | [results/2026-12-12-hashcover.md](results/2026-12-12-hashcover.md) |
| 2026-12-12 | Hashcover Hybrid (`0xc0` + secp256k1) | Open hybrid channel (`87c3d55f...`), coop close (`545 vB`), force close + sweeps (`299`/`308 vB`), penalty (`569 vB`) | [results/2026-12-12-hashcover-hybrid.md](results/2026-12-12-hashcover-hybrid.md) |
| 2026-12-12 | Hashcover MuSig2 (`0xc0` + BIP 327) | Coop close (`520 vB`), penalty (`569 vB`), live **HTLC-success** (`503 vB`) + **HTLC-timeout** (`493 vB`) | [results/2026-12-12-hashcover-musig2.md](results/2026-12-12-hashcover-musig2.md) |
| 2026-12-12 | Dual-Leaf Chained Hybrids (`0x03` & `0x07`) | Live `0x03` (`604 vB` coop, `628 vB` penalty) and `0x07` (`652 vB` coop, `676 vB` penalty) | [results/2026-12-12-dual-leaf-hybrids.md](results/2026-12-12-dual-leaf-hybrids.md) |
| 2026-12-12 | TRUC v3 + P2A + Stateless 5,777 B SHRINCS | Zero-fee v3 stateless commitment (`1,788 vB`) + v3 P2A CPFP (`315 vB`), plus TRUC HTLC-success (`478 vB`) & HTLC-timeout (`468 vB`) | [results/2026-12-12-truc-p2a-stateless.md](results/2026-12-12-truc-p2a-stateless.md) |
| 2026-12-14 | Channel Splicing (All Proposals + ECC + TRUC) | Live splice-in (`716`-`955 vB`) & splice-out (`495`-`652 vB`, `248 vB` `0xc4` ECC) with funding key rotation across all 6 proposals + post-splice stateless TRUC v3 close | [results/2026-12-14-splicing.md](results/2026-12-14-splicing.md) |

## Documentation

- [docs/design.md](docs/design.md): channel outputs, scripts, funding, revocation, SHRINCS state, and fees
- [docs/proposals-and-curves.md](docs/proposals-and-curves.md): side-by-side proposal and curve comparison matrices (Dual-Leaf P2MR, Hashcover P2MR, Hashcover Taproot, hybrids, MuSig2, BOLT 3)
- [docs/signature-sizes.md](docs/signature-sizes.md): raw signature sizes, SHRINCS length formula and tree shapes, witness discount, BOLT HTLC limits, and consensus/relay bounds
- [docs/hybrid-keys.md](docs/hybrid-keys.md): Dual-Leaf P2MR chained hybrids (`0x03`, `0x07`) and Hashcover script hybrids
- [results/README.md](results/README.md): index of live SHRINCSnet experiment runs

## Not Done

- Single-address P2MR wallet (`--pq-wallet`), confirmed coins only, no standalone send command.
- No `channel_reestablish`; serialized updates only (crossing proposals fail the round).
- Plain TCP JSON transport (needs a PQ KEM such as ML-KEM to replace BOLT 8 ECDH).
- No gossip, routing, BOLT 11 invoices, `update_fee`, dust exposure limits, or reserve.
- Unreviewed reference cryptography from `bitcoin-dev`'s test framework.

## License

MIT. See [LICENSE](LICENSE).
