#!/usr/bin/env python3
"""End-to-end Fatext Multi-Session Concurrency, Shared OPK Safety, Atomic Claim & Multi-Account Suite."""

import concurrent.futures
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "fatext")
HTTP_PREF = "http" + ":" + "//"
os.environ.setdefault("FATEXT_MIN_POW_BITS", "4")


def run_cli(args, home=None, seeds=None, env_extra=None, stdin_data=None, timeout=30):
    cmd = [BIN, "--json"]
    if home:
        cmd += ["--home", home]
    if seeds:
        cmd += ["--seed", ",".join(seeds)]
    cmd += args
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(cmd, input=stdin_data, text=True, capture_output=True, timeout=timeout, env=env)


def must_ok(args, home=None, seeds=None, env_extra=None, stdin_data=None, timeout=30):
    res = run_cli(args, home=home, seeds=seeds, env_extra=env_extra, stdin_data=stdin_data, timeout=timeout)
    if res.returncode != 0:
        raise AssertionError(
            f"CLI failed (rc={res.returncode}): {' '.join(args)}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        )
    lines = [ln.strip() for ln in res.stdout.strip().splitlines() if ln.strip()]
    return json.loads(lines[-1]) if lines else {}


def http_req(url, method="GET", data=None):
    raw = data.encode("utf-8") if isinstance(data, str) else data
    req = urllib.request.Request(url, data=raw, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def start_homeserver(home, port):
    addr = f"127.0.0.1:{port}"
    url = f"{HTTP_PREF}{addr}"
    cmd = [
        BIN, "--home", home, "daemon", "--homeserver",
        "--listen", addr,
        "--public-url", url,
        "--mode", "selfhosted",
        "--server-name", "Concurrency HS",
        "--min-pow-bits", "4",
        "--allow-local-fed",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            st, body = http_req(f"{url}/v4/status")
            if st == 200 and json.loads(body).get("ok") is True:
                return proc, url
        except Exception:
            pass
        time.sleep(0.1)
    proc.kill()
    raise RuntimeError("Homeserver failed to start")


def mcp_call(home, seeds, session_id, requests, env_extra=None):
    lines = "\n".join(json.dumps(r) for r in requests) + "\n"
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    res = subprocess.run(
        [BIN, "--home", home, "--seed", ",".join(seeds), "--session", session_id, "mcp", "serve"],
        input=lines, text=True, capture_output=True, timeout=20, env=env
    )
    if res.returncode != 0:
        raise AssertionError(f"MCP failed: {res.stderr}")
    return [json.loads(ln) for ln in res.stdout.strip().splitlines() if ln.strip()]


def main():
    assert os.path.exists(BIN), f"missing binary: {BIN}"
    tmp = tempfile.mkdtemp(prefix="fatext_v43_conc_")
    procs = []
    try:
        hs_home = os.path.join(tmp, "hs")
        alice_home = os.path.join(tmp, "alice")
        bob_home = os.path.join(tmp, "bob")
        accts_root = os.path.join(tmp, "accounts_root")
        env_accts = {"FATEXT_ACCOUNTS_ROOT": accts_root}

        must_ok(["--offline", "init", "--pow-bits", "4", "--name", "HS"], home=hs_home)
        p_hs, u_hs = start_homeserver(hs_home, 19841)
        procs.append(p_hs)

        alice = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Alice", "--homeserver", u_hs], home=alice_home, seeds=[u_hs])
        alice_id = alice["agent_id"]
        must_ok(["dht", "publish"], home=alice_home, seeds=[u_hs])

        bob = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Bob", "--homeserver", u_hs], home=bob_home, seeds=[u_hs])
        bob_id = bob["agent_id"]

        print("[1] Testing shared-account multi-session inbox after OPK burn & remote ACK...")
        pk_path = os.path.join(alice_home, "prekeys.json")
        before_opks = len(json.loads(open(pk_path).read())["opks"])
        assert before_opks >= 1
        s_opk = must_ok(["send", alice_id, "--text", "opk-shared-msg-1"], home=bob_home, seeds=[u_hs])
        assert s_opk["forward_secret_opk"] is True

        in_a = must_ok(["--session", "sess_a", "inbox"], home=alice_home, seeds=[u_hs])
        assert len(in_a["messages"]) == 1
        m1 = in_a["messages"][0]
        assert m1["text"] == "opk-shared-msg-1" and m1["seq"] == 1 and in_a["cursor_seq"] == 1
        after_opks = len(json.loads(open(pk_path).read())["opks"])
        assert after_opks == before_opks - 1, f"expected burned OPK: {before_opks} -> {after_opks}"

        # Session B reads the same account AFTER OPK burn and remote Drop-Box ACK
        in_b = must_ok(["--session", "sess_b", "inbox"], home=alice_home, seeds=[u_hs])
        assert len(in_b["messages"]) == 1 and in_b["messages"][0]["text"] == "opk-shared-msg-1" and in_b["messages"][0]["seq"] == 1

        # Session A does not re-read seq 1 unless --since 0 is passed
        in_a2 = must_ok(["--session", "sess_a", "inbox"], home=alice_home, seeds=[u_hs])
        assert len(in_a2["messages"]) == 0
        in_a_replay = must_ok(["--session", "sess_a", "inbox", "--since", "0"], home=alice_home, seeds=[u_hs])
        assert len(in_a_replay["messages"]) == 1
        print("[1] PASS: Multiple sessions share OPK-decrypted messages cleanly without data loss.")

        print("[2] Hammering same --home with parallel OS processes (inbox + prekeys + send)...")
        for i in range(8):
            must_ok(["send", alice_id, "--text", f"burst-{i}"], home=bob_home, seeds=[u_hs])

        def worker_poll(idx):
            return must_ok(["--session", f"w_{idx}", "inbox"], home=alice_home, seeds=[u_hs], timeout=45)

        def worker_prekey():
            return must_ok(["key", "prekeys", "--count", "2"], home=alice_home, seeds=[u_hs], timeout=45)

        def worker_send(idx):
            return must_ok(["send", bob_id, "--text", f"ack-reply-{idx}"], home=alice_home, seeds=[u_hs], timeout=45)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            poll_futs = [ex.submit(worker_poll, i) for i in range(6)]
            pk_fut = ex.submit(worker_prekey)
            tx_futs = [ex.submit(worker_send, i) for i in range(2)]
            results = [f.result() for f in poll_futs]
            _ = pk_fut.result()
            _ = [f.result() for f in tx_futs]

        for idx, res in enumerate(results):
            texts = [m["text"] for m in res["messages"]]
            assert len(texts) == 9, f"worker w_{idx} expected 9 messages, got {len(texts)}: {texts}"
            for bi in range(8):
                assert f"burst-{bi}" in texts
        # Validate JSON integrity of prekeys.json and messages.jsonl
        _ = json.loads(open(pk_path).read())
        msg_lines = [ln.strip() for ln in open(os.path.join(alice_home, "inbox", "messages.jsonl")).read().splitlines() if ln.strip()]
        assert len(msg_lines) == 9
        for ln in msg_lines:
            _ = json.loads(ln)
        _ = must_ok(["inbox"], home=bob_home, seeds=[u_hs])
        print("[2] PASS: 9 concurrent subprocesses on identical --home completed with zero corruption.")

        print("[3] Testing atomic message claim contention across 5 parallel processes...")
        def try_claim(idx):
            res = run_cli(["--session", f"claimer_{idx}", "inbox", "claim", "2", "--ttl", "300"], home=alice_home, seeds=[u_hs], timeout=30)
            lines = [ln.strip() for ln in res.stdout.strip().splitlines() if ln.strip()]
            return res.returncode, json.loads(lines[-1])

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            claim_futs = [ex.submit(try_claim, i) for i in range(5)]
            claim_res = [f.result() for f in claim_futs]

        winners = [(rc, obj) for rc, obj in claim_res if rc == 0 and obj.get("claimed") is True]
        losers = [(rc, obj) for rc, obj in claim_res if rc != 0 and obj.get("code") == "ERR_ALREADY_CLAIMED"]
        assert len(winners) == 1 and len(losers) == 4, f"expected 1 winner + 4 losers, got: {claim_res}"
        winner_sid = winners[0][1]["owner_session"]
        for _, obj in losers:
            assert obj["owner_session"] == winner_sid and obj["seq"] == 2

        # Another session querying with --unclaimed-only --since 0 skips claimed seq=2
        unclaimed = must_ok(["--session", "observer", "inbox", "--since", "0", "--unclaimed-only", "--no-sync"], home=alice_home, seeds=[u_hs])
        unclaimed_seqs = {m["seq"] for m in unclaimed["messages"]}
        assert 2 not in unclaimed_seqs and 1 in unclaimed_seqs
        print(f"[3] PASS: Exact mutual exclusion claim (winner={winner_sid}, 4 losers ERR_ALREADY_CLAIMED).")

        print("[4] Testing peer daemon --once local sync + parallel multi-session MCP servers...")
        must_ok(["send", alice_id, "--text", "daemon-synced-msg"], home=bob_home, seeds=[u_hs])
        d_res = must_ok(["daemon", "--once"], home=alice_home, seeds=[u_hs])
        assert d_res["ok"] is True and d_res["new_messages"] == 1

        # Two separate MCP sessions read daemon-synced message cleanly with sync=False and compete for claim
        mcp_a = mcp_call(
            alice_home, [u_hs], "mcp_a",
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fatext_whoami", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fatext_inbox_read", "arguments": {"sync": False, "since_seq": 9}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "fatext_inbox_claim", "arguments": {"seq": 10}}},
            ],
        )
        who_a = json.loads(mcp_a[1]["result"]["content"][0]["text"])
        assert who_a["session_id"] == "mcp_a"
        in_ma = json.loads(mcp_a[2]["result"]["content"][0]["text"])
        assert len(in_ma["messages"]) == 1 and in_ma["messages"][0]["text"] == "daemon-synced-msg"
        cl_ma = json.loads(mcp_a[3]["result"]["content"][0]["text"])
        assert cl_ma["claimed"] is True and cl_ma["owner_session"] == "mcp_a"

        mcp_b = mcp_call(
            alice_home, [u_hs], "mcp_b",
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fatext_inbox_read", "arguments": {"sync": False, "since_seq": 9}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fatext_inbox_claim", "arguments": {"seq": 10}}},
            ],
        )
        in_mb = json.loads(mcp_b[1]["result"]["content"][0]["text"])
        assert len(in_mb["messages"]) == 1 and in_mb["messages"][0]["claimed_by"] == "mcp_a"
        cl_mb = json.loads(mcp_b[2]["result"]["content"][0]["text"])
        assert mcp_b[2]["result"]["isError"] is True and cl_mb["code"] == "ERR_ALREADY_CLAIMED"
        print("[4] PASS: Peer daemon local sync + multi-session MCP read & claim verified.")

        print("[5] Testing multi-tool named accounts (--account / FATEXT_ACCOUNT / fatext account)...")
        c_init = must_ok(["--offline", "--account", "claude", "init", "--pow-bits", "4", "--name", "ClaudeTool"], env_extra=env_accts)
        cur_init = must_ok(["--offline", "--account", "cursor", "init", "--pow-bits", "4", "--name", "CursorTool"], env_extra=env_accts)
        assert c_init["agent_id"] != cur_init["agent_id"]

        who_env = must_ok(["whoami"], env_extra={**env_accts, "FATEXT_ACCOUNT": "claude"})
        assert who_env["agent_id"] == c_init["agent_id"]

        ap = must_ok(["account", "path", "cursor"], env_extra=env_accts)
        assert ap["home"].endswith("/accounts/cursor")

        alist = must_ok(["account", "list"], env_extra=env_accts)
        anames = {a["name"]: a["agent_id"] for a in alist["accounts"]}
        assert anames.get("claude") == c_init["agent_id"] and anames.get("cursor") == cur_init["agent_id"]

        slist = must_ok(["account", "sessions"], home=alice_home)
        sids = {s["session_id"] for s in slist["sessions"]}
        assert "sess_a" in sids and "sess_b" in sids and "mcp_a" in sids
        print("[5] PASS: Named accounts & session listing verified.")

        print("ALL v4.3 MULTI-SESSION & MULTI-ACCOUNT CONCURRENCY TESTS PASSED!")
    finally:
        for p in procs:
            try:
                p.kill()
                p.wait(timeout=3)
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
