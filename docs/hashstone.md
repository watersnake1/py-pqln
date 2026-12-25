# py-pqln on Hashstone, and connecting to a peer on another machine

This fork ([watersnake1/py-pqln](https://github.com/watersnake1/py-pqln)) runs py-pqln on SHRINCSnet's
current chain. On 2026-12-23 SHRINCSnet relaunched from genesis to run
[Hashstone](https://hashstone.org/). Upstream [ZeusLN/py-pqln](https://github.com/ZeusLN/py-pqln) (last
commit `9547430`, 2026-12-14) was written for the previous chain and cannot open channels there.

This page has three parts:

1. what changed on SHRINCSnet;
2. what this fork changes relative to upstream, and why;
3. how to set up a node that a peer on another machine can open a channel with.

Test coins only. The consensus code and this channel code are unreviewed.

---

## 1. What changed on SHRINCSnet

| | Previous chain (retired) | Hashstone chain (since 2026-12-23) |
|---|---|---|
| Signet challenge | `512103e3156319…51ae` | `512103ccf12d97810579693a7dc0b44666bd89cb6b04a7f08a01cf10bceb2388d94c9a51ae` |
| Network magic / chain dir | `2dae4e98` / `signet/` | `792cf696` / `signet_792cf696/` |
| Node | `52785a9` and older | [`hashstone-pr7-signet`](https://github.com/shrincsnet/bitcoin-dev/tree/hashstone-pr7-signet) `8067cc7` (bitcoin-hashstone/bitcoin#7) |
| SHRINCS keys | typed `0x01 ‖ key` (49 B) in `0xc2` "PQC" leaves; `OP_CHECKSHRINCS*` in `0xc0` (Hashcover) | bare 48 B keys checked by `OP_CHECKSIG*` in `0xc2` leaves (bip-tapscript-c2) |
| Signature message | key_version = key type byte | BIP 342's, leaf version `0xc2`, key_version `0x03`, context `bitcoin/tapscript` |
| `0xc4` leaves | P-521 ECC leaf | undefined leaf version: **anyone who knows the leaf can spend it** |

In a `0xc2` leaf, `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` choose the scheme by the length
of the key:

- 32 B: secp256k1;
- 48 B: SHRINCS;
- 66 B: P-521.

Any other length is an unknown key type, which **any** non-empty signature satisfies. Stack elements may
be up to 6,000 B (5,778 B standard), so a stateless SHRINCS signature (5,777 B plus hash type) fits.

Nothing carries over between the chains: coins, channels and txids of the old chain are gone.

---

## 2. Changes in this fork

The fork is upstream `9547430` plus five commits:

| Commit | What |
|---|---|
| `a6a62c4` | `openext` / `fundext`: a channel funded by **one** transaction built outside the node, e.g. by a wallet |
| `3256b77` | `setcloseto` (where a close and its sweeps pay) and `withdraw` (pay out of the node's P2MR wallet) |
| `d837c88` | pruned bitcoind without txindex, no bitcoind wallet with `--pq-wallet`, `--seed-fd`, sealed key files |
| `3cde13d` | `--peer-host`: accept peers on an address other than 127.0.0.1 (the control port stays local) |
| `c5b86b8` | the Hashstone port |

### 2.1 The Hashstone port (`c5b86b8`)

**Proposals.** Three proposals remain, all in `0xc2` leaves:

| `--proposal` | Scripts | 2-of-2 witness | Notes |
|---|---|---|---|
| `hashstone` (default) | `pqln/scripts_hashstone.py` | two 660 B SHRINCS signatures | SHRINCS only; single-leaf funding and to_remote outputs (control block `0xc3`) |
| `hashstone-hybrid` | `pqln/scripts_hashstone_hybrid.py` | 2 × SHRINCS + 2 × BIP 340 | every spend also needs secp256k1 signatures (32 B keys) |
| `hashstone-musig2` | `pqln/scripts_hashstone_musig2.py` | 2 × SHRINCS + 1 MuSig2 | the secp256k1 side aggregated with BIP 327 |

These are the Hashcover scripts moved to Hashstone:

- leaf version `0xc0` → `0xc2`;
- `OP_CHECKSHRINCS` → `OP_CHECKSIG`, `OP_CHECKSHRINCSVERIFY` → `OP_CHECKSIGVERIFY`;
- SHRINCS signatures keep SIGHASH_DEFAULT (660 B with the balanced depth-8 tree) and the context
  `bitcoin/tapscript`, with key_version `0x03`;
- secp256k1 signatures use key_version `0x00`.

Transaction sizes equal Hashcover's (495 vB cooperative close, 519 vB penalty, 478 vB HTLC-success).

**Retired proposals are refused.**

- `dual-leaf*` and `hashcover*`: Dual-Leaf outputs would be unsafe under Hashstone, because its typed keys
  become unknown key types and its `0xc4` leaf becomes anyone-can-spend.
- The node refuses these names on the command line (`--proposal`) and in `open_channel` messages.
- Channel files of retired proposals are skipped at start, with a warning.
- A channel file without a `proposal` field is treated as the old default (Dual-Leaf) and skipped.
- The Dual-Leaf code is still there, but no path reaches it (`channel.check_proposal`).

**P2MR helpers moved into the fork.** The node's new test framework no longer has
`test_framework/p2mr.py`, so `pqln/p2mr.py` builds P2MR outputs itself:

- `OP_2 <root>`, with BIP 341 TapLeaf/TapBranch hashes and no internal key;
- control blocks (`leaf version | 1`, then the path);
- the signature message, `TaprootSignatureHash` with `leaf_ver` and `key_version`.

`pqln/fw.py` imports the signers from the new framework. `p521` moved to `test_framework/p521.py`
with a new API. `P521Key` uses it and computes its public key only on first use, since only the retired
proposals need P-521.

**RPC cookie of a custom signet.** Bitcoin Core 30+ keeps a signet with a custom challenge in
`<datadir>/signet_<magic>/`. `chain.BitcoinRPC` finds the newest `signet_*/.cookie` when
`signet/.cookie` is missing.

**Keys and state.**

- Channel keys derive from the node seed and the channel index, as before. A new channel gets a new index,
  so counters of keys used on the old chain are never reused.
- The node's P2MR wallet key is per proposal (`keys/wallet-shrincs-hashstone.json`), so `hashstone` gets a
  fresh key.

**Tests.**

- Regtest uses `testactivationheight=hashstone@1`.
- `e2e_hashcover*` became `e2e_hashstone*`.
- The Dual-Leaf modes were dropped from the advanced and splice suites.
- Every suite passes against the `8067cc7` bitcoind: `e2e_hashstone_regtest.py --pq-wallet`,
  `e2e_hashstone_hybrid_regtest.py`, `e2e_advanced_regtest.py` (musig2, truc),
  `e2e_external_funding_regtest.py`, `e2e_splice_regtest.py`, and
  `PQLN_NO_TXINDEX=1 e2e_regtest.py --pq-wallet`.

### 2.2 Light setups (`d837c88`)

- **No txindex.** A transaction the node watches is found by scanning recent blocks (up to 2,016 back,
  never below `pruneheight`). Its block hash is cached in `DATADIR/tx_blocks.json` and passed to
  `getrawtransaction`. A pruned node (`prune=550`) works.
- **No bitcoind wallet with `--pq-wallet`.** `--wallet` is only needed for classical funding.
- **`--seed-fd N`** reads the node seed from an inherited pipe, so it is never written to `DATADIR/seed`.
- **Sealed key files.** SHRINCS secret keys in `DATADIR/keys/*.json` are XOR-sealed with a pad derived
  from the node seed, so the files alone reveal nothing. Older files are sealed on load.

### 2.3 Accepting outside peers (`3cde13d`)

`--peer-host HOST` (default `127.0.0.1`) sets where the node accepts peers:

- use `0.0.0.0` for every interface, or one address, e.g. a Tailscale `100.x` IP;
- `getinfo` reports `peer_host`;
- the **control port always stays on 127.0.0.1**, because it has no authentication and can spend the
  node's funds.

### 2.4 External funding, close destinations, withdrawals (`a6a62c4`, `3256b77`)

- `openext <peer> <sat> [close_to_spk]` negotiates a channel and returns its funding output.
- `fundext <channel_id> <unsigned_tx_hex>` takes the unsigned funding transaction (witness inputs only,
  so its txid is final). The nodes then exchange commitment signatures for that txid. Only after that does
  the caller sign and broadcast it. Coins can never be stranded in a channel that cannot be closed.
- `setcloseto <channel_id> [spk]` redirects this side's close and sweeps.
- `withdraw <spk> [sat|all] [feerate]` pays out of the node's P2MR wallet.

### 2.5 What did not change

- The channel protocol: messages and the open/commit/revoke/close flows.
- The durable SHRINCS counters: written and fsynced before each signature.
- The revocation design: a hashlock plus a static revocation key, because SHRINCS keys cannot be tweaked.
- The limits in the main README: no gossip, no automatic reconnection, no BOLT 11, no encrypted transport.

**Compatibility.** Two nodes can open a channel only if both run Hashstone-capable code (this fork at
`c5b86b8` or later) with the same `--proposal` and the same `--truc` setting. An upstream node offers
`dual-leaf` or `hashcover`, and this fork refuses it.

---

## 3. Setting up a node a peer on another machine can reach

### 3.1 The SHRINCSnet node

Download the prebuilt binaries from <https://shrincsnet.com/#downloads> and check them against
<https://shrincsnet.com/downloads/SHA256SUMS>. For Linux x86_64:

```sh
curl -LO https://shrincsnet.com/downloads/shrincsnet-bitcoin-8067cc7-x86_64-linux-gnu.tar.gz
echo "e32a50513f66981da054e7bec8685b3fece7106ed9775b9c3bab8b2be78c5a18  shrincsnet-bitcoin-8067cc7-x86_64-linux-gnu.tar.gz" | sha256sum -c
tar xzf shrincsnet-bitcoin-8067cc7-x86_64-linux-gnu.tar.gz
B=$PWD/shrincsnet-bitcoin-8067cc7-x86_64-linux-gnu
$B/bin/bitcoind -conf=$B/bitcoin.conf -daemon     # the bundled conf has the Hashstone parameters
$B/bin/bitcoin-cli -conf=$B/bitcoin.conf getblockchaininfo   # wait for blocks == headers
```

`txindex=1` (as in the bundled conf) or a pruned node (`prune=550`, no txindex) both work. The chain is in
`~/.bitcoin/signet_792cf696/`.

### 3.2 py-pqln and the test framework

py-pqln imports the signers from the node's functional test framework. It reads them from
`$PQLN_BITCOIN_DEV/test/functional`, and its regtest tests run `$PQLN_BITCOIN_DEV/build/bin/bitcoind`.
With the prebuilt binaries, a sparse checkout is enough:

```sh
git clone https://github.com/watersnake1/py-pqln && cd py-pqln
git clone -q --depth 1 --filter=blob:none --sparse -b hashstone-pr7-signet https://github.com/shrincsnet/bitcoin-dev ../bitcoin-dev
git -C ../bitcoin-dev sparse-checkout set test/functional/test_framework
mkdir -p ../bitcoin-dev/build && ln -s $B/bin ../bitcoin-dev/build/bin   # only for the regtest tests
export PQLN_BITCOIN_DEV=$PWD/../bitcoin-dev
```

In [shrincs-transactions](https://github.com/watersnake1/shrincs-transactions), `./pqln` builds this
layout itself (`.pqln/bitcoin-dev`, from the vendored framework and the bundled binaries).

### 3.3 Start the node

```sh
python3 -m pqln.node --datadir ln/alice --network signet \
    --bitcoin-datadir ~/.bitcoin --rpcport 38332 \
    --peer-port 39735 --peer-host 0.0.0.0 --control-port 39736 \
    --pq-wallet --proposal hashstone --feerate 2
```

- `DATADIR/seed` is created on the first start. With `DATADIR/keys/`, it is the node: back it up, and never
  copy an older `keys/` back over a newer one, because SHRINCS counters must not go back.
- Fund the node's P2MR wallet: `python3 -m pqln.cli --control 39736 pqaddress`, then send coins there,
  for example from <https://faucet.shrincsnet.com>. Coins count after one confirmation.

### 3.4 Make the peer port reachable

The peer needs to open a TCP connection to your peer port, 39735 here. Work from the inside out:

1. **The node listens beyond localhost.** `--peer-host 0.0.0.0` (or your Tailscale IP). Check it:
   `ss -ltn | grep 39735` should show `0.0.0.0:39735`, and `127.0.0.1:39736` for the control port.
2. **WSL2 only.** WSL2 has its own NAT. Choose one:
   - **Mirrored networking (Windows 11).** In `%UserProfile%\.wslconfig` put `[wsl2]` and
     `networkingMode=mirrored`, run `wsl --shutdown`, then allow the port through the Hyper-V firewall
     in an admin PowerShell:
     `New-NetFirewallHyperVRule -Name pqln -DisplayName "pqln 39735" -Direction Inbound -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Protocol TCP -LocalPorts 39735`
   - **Port proxy.** In an admin PowerShell:
     `netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=39735 connectaddress=<WSL IP> connectport=39735`.
     Get `<WSL IP>` with `hostname -I` in WSL. It can change after `wsl --shutdown`; re-run the command.
3. **The host firewall.**
   - Windows: `New-NetFirewallRule -DisplayName "pqln 39735" -Direction Inbound -Protocol TCP -LocalPort 39735 -Action Allow`.
   - Linux with ufw: `sudo ufw allow 39735/tcp`.
4. **The router.** Give the computer a fixed LAN address (a DHCP reservation) and forward TCP 39735 to it.
   - **CGNAT** makes this impossible. Signs of it: the router's WAN address is in `100.64.0.0/10` or a
     private range, or differs from what <https://ifconfig.me> shows. Many mobile and fixed-wireless ISPs
     use it; for example, T-Mobile Home Internet gateways hand out `192.168.12.x`.
5. **VPN.** A consumer VPN on the computer sends your replies out through the tunnel, so connections to
   your home IP fail. Turn it off for this, or exclude the node from it, unless the VPN forwards a port to
   you. In that case give the peer the VPN's IP and forwarded port.
6. **Test from outside**, e.g. from a phone hotspot: `nc -vz <public IP> 39735`.

**Without port forwarding** (CGNAT, a VPN you keep on, or no router access):

- **Tailscale.** Install it where the node runs, including inside WSL (`curl -fsSL https://tailscale.com/install.sh | sh; sudo tailscale up`).
  Share the machine with the peer's tailnet, start the node with `--peer-host 0.0.0.0` (or the `100.x` IP),
  and give the peer the `100.x` address. Only that peer can reach the port.
- **A relay you control.** An SSH reverse tunnel to a small server with `GatewayPorts yes`:
  `ssh -N -R 0.0.0.0:39735:127.0.0.1:39735 you@relay`, then give the peer `relay:39735`.
- **Connect outward instead.** If the peer's node is reachable, connect to it. The channel works the same
  whichever side connected.

### 3.5 What to exchange, and opening the channel

Give the peer (`python3 -m pqln.cli --control 39736 getinfo` shows most of it):

| | Example |
|---|---|
| node_id and address | `cb9eadca…2550@203.0.113.5:39735`, i.e. `NODE_ID@HOST:PORT` |
| network | SHRINCSnet (Hashstone, challenge `…03ccf1…`), node `8067cc7` |
| software | py-pqln with Hashstone support (this fork, `c5b86b8` or later) |
| proposal / TRUC | e.g. `hashstone` / off. Both must match. |
| channel size | at least 20,000 sats; the opener funds it |

Then, on the peer's machine:

```sh
python3 -m pqln.cli --control <their control port> connect 203.0.113.5 39735   # returns your node_id
python3 -m pqln.cli --control <their control port> open <your node_id> 500000     # from their P2MR wallet
python3 -m pqln.cli --control <their control port> listchannels                   # NORMAL after 1 confirmation
```

Pay and get paid:

- `invoice <msat>` returns `pqln:<node_id>:<msat>:<payment_hash>`;
- `pay <invoice> [channel_id]` pays it;
- `close <channel_id>` closes cooperatively, and `forceclose <channel_id>` force closes.

**After a restart, connect again.** Nodes do not reconnect by themselves, and a channel needs its peer
connected to update or close cooperatively. A force close does not need the peer.

### 3.6 With shrincs-transactions (`./pqln` and `stx dash`)

The wrapper in shrincs-transactions adds what the bare node lacks for outside peers. It keeps saved peers
in `ln/NAME/pqln-peers.json`:

```sh
./pqln start alice --peer-host 0.0.0.0              # kept in ln/alice/pqln-ports.json
./pqln info alice                                   # node_id, NODE_ID@<your public address>:PORT, proposal, TRUC
./pqln connect alice NODE_ID@HOST:PORT              # connects (refuses a different node at that address), saves it
./pqln peers alice [--forget NODE_ID]               # saved and connected peers
./pqln open alice NODE_ID@HOST:PORT 500000          # funded in one transaction from the stx P2MR wallet
```

- Saved peers are reconnected when the node starts, and before an open or close that needs them.
- In `./stx dash`:
  - `e` connects to an outside peer;
  - `o` opens a channel: choose a local node or a saved peer, or type `NODE_ID@HOST:PORT`;
  - the menu (`m`) has **Lightning node info**, which shows what to give a peer, and **Accept Lightning
    peers from other machines**, which restarts the node with another `--peer-host` and keeps its channels.
- In the installed app, that choice is stored as `SHRINCSNET_LN_PEER_HOST`.

### 3.7 Security notes

- **The peer transport is plain TCP, not encrypted or authenticated.** Anyone who can reach the peer port
  can talk to the node, for example to propose channels. Prefer Tailscale, or limit the firewall rule to
  the peer's address.
- **Never expose the control port** (39736 here). It controls the node and its funds.
- Keep the node online while channels are open. It must answer a revoked commitment within the
  `to_self_delay` (6 blocks by default, about 15 minutes on SHRINCSnet).
- Test coins only.
