#!/usr/bin/env python3
"""Real regtest orchestration for Bitcoin Agents.

Starts bitcoind on regtest, starts two real LND nodes built from the
fork, funds the payer, opens a real channel to the merchant, confirms
it, then runs the Go harness that pays every Lightning based protocol
over that channel through the router. Stops everything it started.
Regtest data stays under regtest/data for inspection. No mainnet, no
real funds, no secrets printed.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
import ssl

BASE = os.path.expanduser("~/workspace/bitcoinagents")
DATA = os.path.join(BASE, "regtest", "data")
BITCOIND = os.path.expanduser(
    "~/workspace/ant_desktop_113_test/bitcoin-31.1/bin/bitcoind")
BITCOIN_CLI = os.path.expanduser(
    "~/workspace/ant_desktop_113_test/bitcoin-31.1/bin/bitcoin-cli")
LND = os.path.join(BASE, "bin", "lnd")
LNCLI = os.path.join(BASE, "bin", "lncli")
GO = os.path.expanduser("~/workspace/toolchain/go/bin/go")

BTC_RPC_PORT = 18443
BTC_P2P_PORT = 18444
ALICE = {"name": "alice", "p2p": 9735, "rpc": 10009, "rest": 8080}
BOB = {"name": "bob", "p2p": 9736, "rpc": 10010, "rest": 8081}

procs = []


def log(msg):
    print(msg, flush=True)


def run(cmd, **kw):
    out = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if out.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {out.stderr[:2000]}")
    return out.stdout.strip()


def bcli(*args):
    return run([BITCOIN_CLI, "-regtest", f"-datadir={DATA}/bitcoin",
                f"-rpcport={BTC_RPC_PORT}", *args])


def lncli(node, *args):
    return run([LNCLI, "--network=regtest",
                f"--lnddir={DATA}/{node['name']}",
                f"--rpcserver=127.0.0.1:{node['rpc']}", *args])


def lncli_json(node, *args):
    return json.loads(lncli(node, *args))


def wait_for(desc, fn, timeout=180):
    start = time.time()
    last = None
    while time.time() - start < timeout:
        try:
            val = fn()
            if val:
                log(f"ready: {desc}")
                return val
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(2)
    raise RuntimeError(f"timeout waiting for {desc}: {last}")


def start_bitcoind():
    os.makedirs(f"{DATA}/bitcoin", exist_ok=True)
    conf = f"""{DATA}/bitcoin/bitcoin.conf"""
    with open(conf, "w") as fh:
        fh.write(f"""regtest=1
server=1
txindex=1
fallbackfee=0.0001
rpcuser=bitcoinagents
rpcpassword=bitcoinagents-regtest-only
[regtest]
rpcport={BTC_RPC_PORT}
port={BTC_P2P_PORT}
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
zmqpubrawblock=tcp://127.0.0.1:28332
zmqpubrawtx=tcp://127.0.0.1:28333
""")
    proc = subprocess.Popen(
        [BITCOIND, f"-datadir={DATA}/bitcoin"],
        stdout=open(f"{DATA}/bitcoind.log", "w"),
        stderr=subprocess.STDOUT)
    procs.append(proc)
    wait_for("bitcoind rpc", lambda: bcli("getblockchaininfo"))
    try:
        bcli("createwallet", "miner")
    except RuntimeError:
        pass
    addr = bcli("-rpcwallet=miner", "getnewaddress")
    bcli("-rpcwallet=miner", "generatetoaddress", "101", addr)
    info = json.loads(bcli("getblockchaininfo"))
    log(f"bitcoind regtest height {info['blocks']}")
    return addr


def start_lnd(node):
    lnddir = f"{DATA}/{node['name']}"
    os.makedirs(lnddir, exist_ok=True)
    args = [
        LND,
        f"--lnddir={lnddir}",
        "--bitcoin.active", "--bitcoin.regtest",
        "--bitcoin.node=bitcoind",
        f"--bitcoind.rpchost=127.0.0.1:{BTC_RPC_PORT}",
        "--bitcoind.rpcuser=bitcoinagents",
        "--bitcoind.rpcpass=bitcoinagents-regtest-only",
        "--bitcoind.zmqpubrawblock=tcp://127.0.0.1:28332",
        "--bitcoind.zmqpubrawtx=tcp://127.0.0.1:28333",
        f"--listen=127.0.0.1:{node['p2p']}",
        f"--rpclisten=127.0.0.1:{node['rpc']}",
        f"--restlisten=127.0.0.1:{node['rest']}",
        "--noseedbackup",
        "--protocol.bolt12-offers",
        "--db.use-native-sql",
        "--db.backend=sqlite",
        "--protocol.onion-msg-relay-all",
        "--accept-keysend",
        "--debuglevel=info",
    ]
    proc = subprocess.Popen(
        args,
        stdout=open(f"{DATA}/{node['name']}.log", "w"),
        stderr=subprocess.STDOUT)
    procs.append(proc)
    node["proc"] = proc

    def synced():
        info = lncli_json(node, "getinfo")
        return info if info.get("synced_to_chain") else None
    info = wait_for(f"{node['name']} synced", synced)
    log(f"{node['name']} pubkey {info['identity_pubkey'][:16]} height {info['block_height']}")
    return info


def mine(n=6):
    addr = bcli("-rpcwallet=miner", "getnewaddress")
    bcli("-rpcwallet=miner", "generatetoaddress", str(n), addr)


def main():
    if os.path.exists(DATA):
        shutil.rmtree(DATA)
    os.makedirs(DATA)
    try:
        start_bitcoind()
        alice_info = start_lnd(ALICE)
        bob_info = start_lnd(BOB)

        # Fund alice from the miner wallet.
        alice_addr = lncli_json(ALICE, "newaddress", "p2wkh")["address"]
        txid = bcli("-rpcwallet=miner", "sendtoaddress", alice_addr, "2.0")
        log(f"funded alice tx {txid[:16]}")
        mine(6)
        wait_for("alice wallet balance", lambda:
                 lncli_json(ALICE, "walletbalance")["confirmed_balance"] != "0")
        bal = lncli_json(ALICE, "walletbalance")
        log(f"alice confirmed balance {bal['confirmed_balance']} sats")

        # Connect and open a real channel alice to bob.
        bob_pub = bob_info["identity_pubkey"]
        lncli(ALICE, "connect", f"{bob_pub}@127.0.0.1:{BOB['p2p']}")
        def try_open():
            return lncli_json(ALICE, "openchannel", "--node_key", bob_pub,
                              "--local_amt", "1000000", "--push_amt", "100000",
                              "--sat_per_vbyte", "2")
        out = wait_for("channel open accepted", try_open, timeout=240)
        log(f"channel funding tx {out['funding_txid'][:16]}")
        mine(6)

        def channel_active():
            chans = lncli_json(ALICE, "listchannels")["channels"]
            return chans if chans and chans[0]["active"] else None
        chans = wait_for("channel active", channel_active)
        ch = chans[0]
        log(f"channel active capacity {ch['capacity']} local {ch['local_balance']} remote {ch['remote_balance']}")

        # Build and run the Go harness against both nodes.
        env = dict(os.environ)
        env["PATH"] = os.path.expanduser("~/workspace/toolchain/go/bin") + ":" + env["PATH"]
        env["ALICE_REST"] = f"https://127.0.0.1:{ALICE['rest']}"
        env["BOB_REST"] = f"https://127.0.0.1:{BOB['rest']}"
        env["ALICE_MACAROON"] = f"{DATA}/alice/data/chain/bitcoin/regtest/admin.macaroon"
        env["BOB_MACAROON"] = f"{DATA}/bob/data/chain/bitcoin/regtest/admin.macaroon"
        env["PROOF_OUT"] = os.path.join(BASE, "regtest", "harness_proof.json")
        env["BOLT12_OFFER_FILE"] = os.path.join(BASE, "regtest", "bolt12_offer.txt")
        harness = subprocess.run(
            [GO, "run", "./realregtest"],
            cwd=os.path.join(BASE, "agentpay"), env=env,
            capture_output=True, text=True, timeout=600)
        sys.stderr.write(harness.stderr)
        if harness.returncode != 0:
            raise RuntimeError("harness failed")
        log("harness passed")

        # BOLT12 external payer, if the binary was built.
        payer = os.path.join(BASE, "bin", "bolt12payer")
        offer_file = env["BOLT12_OFFER_FILE"]
        if os.path.exists(payer) and os.path.exists(offer_file):
            penv = dict(env)
            penv["BOLT12_PROOF_OUT"] = os.path.join(BASE, "regtest", "bolt12_proof.json")
            penv["ALICE_RPC"] = f"127.0.0.1:{ALICE['rpc']}"
            res = subprocess.run([payer], env=penv, capture_output=True,
                                 text=True, timeout=300)
            sys.stderr.write(res.stderr)
            sys.stdout.write(res.stdout)
            log(f"bolt12 payer exit {res.returncode}")
        else:
            log("bolt12 payer binary or offer missing, recorded as blocked")

        # Final channel state from both sides.
        for node in (ALICE, BOB):
            chans = lncli_json(node, "listchannels")["channels"]
            if chans:
                c = chans[0]
                log(f"{node['name']} final channel local {c['local_balance']} remote {c['remote_balance']} total sent {c.get('total_satoshis_sent')} received {c.get('total_satoshis_received')}")
        info = json.loads(bcli("getblockchaininfo"))
        log(f"final regtest height {info['blocks']}")
    finally:
        # Stop LND nodes, then bitcoind. Leave data in place.
        for node in (ALICE, BOB):
            try:
                lncli(node, "stop")
                log(f"stopped {node['name']}")
            except Exception as e:  # noqa: BLE001
                log(f"stop {node['name']}: {e}")
        time.sleep(3)
        try:
            bcli("stop")
            log("stopped bitcoind")
        except Exception as e:  # noqa: BLE001
            log(f"stop bitcoind: {e}")
        time.sleep(2)
        for proc in procs:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
        time.sleep(2)
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
        log("cleanup done, data at regtest/data")


if __name__ == "__main__":
    main()
