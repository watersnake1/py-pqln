"""A bitcoind JSON-RPC client with cookie authentication."""
import base64
import glob
import json
import os
import urllib.error
import urllib.request


class RPCError(Exception):
    def __init__(self, error):
        super().__init__(f"{error.get('code')}: {error.get('message')}")
        self.code = error.get("code")


class BitcoinRPC:
    def __init__(self, datadir, chain, port, wallet=None, host="127.0.0.1"):
        sub = {"main": "", "signet": "signet", "regtest": "regtest", "test": "testnet3"}[chain]
        self.datadir, self.chain = datadir, chain
        self.cookie_path = os.path.join(datadir, sub, ".cookie")
        self.url = f"http://{host}:{port}/" + (f"wallet/{wallet}" if wallet else "")  # no wallet: node RPCs only
        self.base_url = f"http://{host}:{port}/"
        self._id = 0

    def _cookie(self):
        """The cookie file. A custom signet lives in signet_<magic>/ since Bitcoin Core 30 (SHRINCSnet:
        signet_792cf696); bitcoind rewrites its cookie at each start, so the newest one is the running node's."""
        if self.chain != "signet" or os.path.exists(self.cookie_path):
            return self.cookie_path
        found = [p for p in [self.cookie_path] + glob.glob(os.path.join(self.datadir, "signet_*", ".cookie"))
                 if os.path.exists(p)]
        return max(found, key=os.path.getmtime) if found else self.cookie_path

    def _auth(self):
        with open(self._cookie()) as f:
            return "Basic " + base64.b64encode(f.read().strip().encode()).decode()

    def call(self, method, *params, wallet=True):
        self._id += 1
        body = json.dumps({"jsonrpc": "1.0", "id": self._id, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url if wallet else self.base_url, data=body,
                                     headers={"Authorization": self._auth(), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                res = json.load(r)
        except urllib.error.HTTPError as e:
            res = json.load(e)
        if res.get("error"):
            raise RPCError(res["error"])
        return res["result"]

    def __getattr__(self, method):
        return lambda *params: self.call(method, *params)
