#!/usr/bin/env python3
"""End-to-end Fatext v4.2 Handles, WAL Crash Recovery, HITL Agent Approvals & Multi-Device E2EE Suite."""

import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "fatext")
HTTP_PREF = "http" + ":" + "//"
os.environ.setdefault("FATEXT_MIN_POW_BITS", "4")


def run_cli(args, home=None, seeds=None, stdin_data=None, timeout=25):
    cmd = [BIN, "--json"]
    if home:
        cmd += ["--home", home]
    if seeds:
        cmd += ["--seed", ",".join(seeds)]
    cmd += args
    return subprocess.run(cmd, input=stdin_data, text=True, capture_output=True, timeout=timeout)


def must_ok(args, home=None, seeds=None, stdin_data=None, timeout=25):
    res = run_cli(args, home=home, seeds=seeds, stdin_data=stdin_data, timeout=timeout)
    if res.returncode != 0:
        raise AssertionError(
            f"CLI failed (rc={res.returncode}): {' '.join(args)}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        )
    lines = [ln.strip() for ln in res.stdout.strip().splitlines() if ln.strip()]
    return json.loads(lines[-1]) if lines else {}


def http_req(url, method="GET", data=None, headers=None):
    hdrs = headers or {}
    raw = data.encode("utf-8") if isinstance(data, str) else data
    req = urllib.request.Request(url, data=raw, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")


def start_homeserver(home, port, server_name="Homeserver v4.2", min_pow=4, allow_local=True):
    addr = f"127.0.0.1:{port}"
    url = f"{HTTP_PREF}{addr}"
    cmd = [
        BIN, "--home", home, "daemon", "--homeserver",
        "--listen", addr,
        "--public-url", url,
        "--mode", "selfhosted",
        "--server-name", server_name,
        "--min-pow-bits", str(min_pow),
    ]
    if allow_local:
        cmd.append("--allow-local-fed")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            st, _, body = http_req(f"{url}/v4/status")
            if st == 200 and json.loads(body).get("ok") is True:
                return proc, url
        except Exception:
            pass
        time.sleep(0.1)
    proc.kill()
    out, err = proc.communicate(timeout=2)
    raise RuntimeError(f"Homeserver failed to start on {addr}: {out} {err}")


def mcp_call(home, seeds, requests):
    lines = "\n".join(json.dumps(r) for r in requests) + "\n"
    res = subprocess.run(
        [BIN, "--home", home, "--seed", ",".join(seeds), "mcp", "serve"],
        input=lines,
        text=True,
        capture_output=True,
        timeout=20,
    )
    if res.returncode != 0:
        raise AssertionError(f"MCP failed (rc={res.returncode}): {res.stderr}")
    out_objs = []
    for ln in res.stdout.strip().splitlines():
        ln = ln.strip()
        if ln:
            out_objs.append(json.loads(ln))
    return out_objs


def main():
    assert os.path.exists(BIN), f"missing binary: {BIN}"
    tmp = tempfile.mkdtemp(prefix="fatext_v42_e2e_")
    procs = []
    spoof_srv = None
    try:
        print("[1] Bootstrapping Homeservers & testing Bidirectional Verified Handles...")
        hs_home = os.path.join(tmp, "hs_a")
        alice_home = os.path.join(tmp, "alice")
        bob_home = os.path.join(tmp, "bob")

        must_ok(["--offline", "init", "--pow-bits", "4", "--name", "HS-A"], home=hs_home)
        p_hs, u_hs = start_homeserver(hs_home, 19741, server_name="HS-A v4.2", min_pow=4, allow_local=True)
        procs.append(p_hs)

        alice_init = must_ok(
            ["init", "--pow-bits", "4", "--kind", "human", "--name", "Alice", "--handle", "alice", "--homeserver", u_hs],
            home=alice_home,
            seeds=[u_hs],
        )
        alice_id = alice_init["agent_id"]
        must_ok(
            ["profile", "set", "--name", "Alice", "--handle", "alice", "--discoverable", "--tags", "human,v42"],
            home=alice_home,
            seeds=[u_hs],
        )

        bob_init = must_ok(
            ["init", "--pow-bits", "4", "--kind", "human", "--name", "Bob", "--handle", "bob", "--homeserver", u_hs],
            home=bob_home,
            seeds=[u_hs],
        )
        bob_id = bob_init["agent_id"]
        must_ok(
            ["profile", "set", "--name", "Bob", "--handle", "bob", "--discoverable"],
            home=bob_home,
            seeds=[u_hs],
        )

        # Verify .well-known handle & WebFinger endpoints
        st_h, _, body_h = http_req(f"{u_hs}/.well-known/fatext-handle/alice")
        assert st_h == 200, f"expected 200 handle endpoint, got {st_h}: {body_h}"
        hd = json.loads(body_h)
        assert hd["ok"] is True and hd["agent_id"] == alice_id and hd["handle"] == "alice"

        q_res = urllib.parse.quote(f"acct:alice@127.0.0.1:19741")
        st_wf, _, body_wf = http_req(f"{u_hs}/.well-known/webfinger?resource={q_res}")
        assert st_wf == 200, f"expected 200 webfinger, got {st_wf}: {body_wf}"
        wf = json.loads(body_wf)
        assert wf["subject"] == "acct:alice@127.0.0.1:19741"
        assert wf["properties"]["https://fatext.com/ns/agent_id"] == alice_id

        # CLI handle resolution, profile get, and send DM by handle
        res_h = must_ok(["profile", "resolve", "alice@127.0.0.1:19741"], home=bob_home, seeds=[u_hs])
        assert res_h["verified_bidirectional"] is True and res_h["agent_id"] == alice_id

        pget_h = must_ok(["profile", "get", "@alice@127.0.0.1:19741"], home=bob_home, seeds=[u_hs])
        assert pget_h["profile"]["agent_id"] == alice_id

        must_ok(["send", "alice@127.0.0.1:19741", "--text", "hi alice via handle"], home=bob_home, seeds=[u_hs])
        ainbox = must_ok(["inbox"], home=alice_home, seeds=[u_hs])
        assert any(m["text"] == "hi alice via handle" and m["from"] == bob_id for m in ainbox["messages"])

        # MCP fatext_handle_resolve & fatext_profile_get by handle
        mcp_out = mcp_call(
            bob_home,
            [u_hs],
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fatext_handle_resolve", "arguments": {"handle": "alice@127.0.0.1:19741"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "fatext_profile_get", "arguments": {"agent_id": "alice@127.0.0.1:19741"}}},
            ],
        )
        tlist = mcp_out[1]["result"]["tools"]
        assert any(t["name"] == "fatext_handle_resolve" for t in tlist)
        r3 = json.loads(mcp_out[2]["result"]["content"][0]["text"])
        assert r3["ok"] is True and r3["verified_bidirectional"] is True and r3["agent_id"] == alice_id
        r4 = json.loads(mcp_out[3]["result"]["content"][0]["text"])
        assert r4["ok"] is True and r4["verified"] is True and r4["profile"]["agent_id"] == alice_id

        # Spoof rejection: serve Alice's signed profile on another port where homeserver doesn't match
        class SpoofHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body_h.encode("utf-8"))

            def log_message(self, format, *args):
                return

        spoof_srv = socketserver.TCPServer(("127.0.0.1", 0), SpoofHandler)
        spoof_port = spoof_srv.server_address[1]
        t_spoof = threading.Thread(target=spoof_srv.serve_forever, daemon=True)
        t_spoof.start()

        bad_res = run_cli(["profile", "resolve", f"alice@127.0.0.1:{spoof_port}"], home=bob_home, seeds=[u_hs])
        assert bad_res.returncode != 0
        assert "ERR_HANDLE_BINDING_MISMATCH" in bad_res.stdout + bad_res.stderr, f"expected binding mismatch, got: {bad_res.stdout} {bad_res.stderr}"
        print("[1] PASS: Bidirectional handles, WebFinger, MCP & spoof rejection verified.")

        print("[2] Testing Append-Only WAL (ops.wal) & SIGKILL crash replay recovery...")
        must_ok(["post", "waltest", "--text", "post-survives-sigkill"], home=alice_home, seeds=[u_hs])
        must_ok(["send", bob_id, "--text", "dm-survives-sigkill"], home=alice_home, seeds=[u_hs])
        wal_path = os.path.join(hs_home, "homeserver_data", "ops.wal")
        assert os.path.exists(wal_path) and os.path.getsize(wal_path) > 0, "expected non-empty ops.wal before SIGKILL"

        p_hs.kill()
        p_hs.wait(timeout=5)
        procs.remove(p_hs)

        p_hs2, _ = start_homeserver(hs_home, 19741, server_name="HS-A v4.2", min_pow=4, allow_local=True)
        procs.append(p_hs2)

        feed_wal = must_ok(["feed", "waltest"], home=bob_home, seeds=[u_hs])
        assert any(it.get("text") == "post-survives-sigkill" for it in feed_wal.get("items", []))
        binbox_wal = must_ok(["inbox"], home=bob_home, seeds=[u_hs])
        assert any(m["text"] == "dm-survives-sigkill" and m["from"] == alice_id for m in binbox_wal["messages"])
        st_h2, _, _ = http_req(f"{u_hs}/.well-known/fatext-handle/alice")
        assert st_h2 == 200
        print("[2] PASS: SIGKILL WAL replay recovered topics, DMs, and profiles cleanly.")

        print("[3] Testing Human-in-the-Loop (HITL) AI Agent approvals (--approval-scopes dm,post)...")
        worker_home = os.path.join(tmp, "worker_hitl")
        sp = must_ok(
            [
                "ctl", "spawn",
                "--worker-home", worker_home,
                "--pow-bits", "4",
                "--label", "HITLBot",
                "--scopes", "dm,post,read",
                "--approval-scopes", "dm,post",
                "--public-delegation",
            ],
            home=alice_home,
            seeds=[u_hs],
        )
        worker_id = sp["worker_id"]
        assert sp["approval_scopes"] == ["dm", "post"]

        dm_pend = must_ok(["send", bob_id, "--text", "approved-hitl-dm"], home=worker_home, seeds=[u_hs])
        assert dm_pend["approval_pending"] is True and dm_pend["status"] == "pending"
        apr_dm_id = dm_pend["approval_id"]

        dm_rej_pend = must_ok(["send", bob_id, "--text", "rejected-hitl-dm"], home=worker_home, seeds=[u_hs])
        assert dm_rej_pend["approval_pending"] is True
        apr_rej_id = dm_rej_pend["approval_id"]

        post_pend = must_ok(["post", "general", "--text", "approved-hitl-post"], home=worker_home, seeds=[u_hs])
        assert post_pend["approval_pending"] is True
        apr_post_id = post_pend["approval_id"]

        # Verify zero unapproved leakage before approval
        binbox_pre = must_ok(["inbox"], home=bob_home, seeds=[u_hs])
        assert len(binbox_pre["messages"]) == 0, f"expected empty inbox before HITL approve, got {binbox_pre}"
        feed_pre = must_ok(["feed", "general"], home=bob_home, seeds=[u_hs])
        assert not any(it.get("text") == "approved-hitl-post" for it in feed_pre.get("items", []))

        # Owner lists pending items; also test direct bypass against POST /v4/topics returns 403 ERR_APPROVAL_REQUIRED
        alist = must_ok(["ctl", "approvals", "list"], home=alice_home, seeds=[u_hs])
        pending_items = {it["approval_id"]: it for it in alist["items"]}
        assert apr_dm_id in pending_items and apr_rej_id in pending_items and apr_post_id in pending_items

        signed_post_payload = json.dumps(pending_items[apr_post_id]["payload"])
        st_bypass, _, body_bypass = http_req(f"{u_hs}/v4/topics/general", method="POST", data=signed_post_payload)
        assert st_bypass == 403, f"expected 403 ERR_APPROVAL_REQUIRED on direct post, got {st_bypass}: {body_bypass}"
        assert json.loads(body_bypass)["code"] == "ERR_APPROVAL_REQUIRED"

        # Reject one DM and approve DM + post
        rej_res = must_ok(["ctl", "approvals", "reject", apr_rej_id], home=alice_home, seeds=[u_hs])
        assert rej_res["status"] == "rejected"

        app_dm_res = must_ok(["ctl", "approvals", "approve", apr_dm_id], home=alice_home, seeds=[u_hs])
        assert app_dm_res["executed"] is True and app_dm_res["status"] == "approved"

        app_post_res = must_ok(["ctl", "approvals", "approve", apr_post_id], home=alice_home, seeds=[u_hs])
        assert app_post_res["executed"] is True and app_post_res["status"] == "approved"

        binbox_post = must_ok(["inbox"], home=bob_home, seeds=[u_hs])
        texts_bob = [m["text"] for m in binbox_post["messages"]]
        assert "approved-hitl-dm" in texts_bob and "rejected-hitl-dm" not in texts_bob

        feed_post = must_ok(["feed", "general"], home=bob_home, seeds=[u_hs])
        assert any(it.get("text") == "approved-hitl-post" and it.get("author_id") == worker_id for it in feed_post.get("items", []))
        print("[3] PASS: HITL approvals enforce ERR_APPROVAL_REQUIRED on server and execute on owner approval.")

        print("[4] Testing Multi-Device E2EE Fan-Out, Child-Device Send/Inbox & Instant Revocation...")
        laptop_home = os.path.join(tmp, "alice_laptop")
        dev_res = must_ok(
            ["device", "authorize", "--label", "laptop", "--device-home", laptop_home],
            home=alice_home,
            seeds=[u_hs],
        )
        laptop_dev_id = dev_res["device_id"]
        assert laptop_dev_id.startswith("dev_")
        assert not os.path.exists(os.path.join(laptop_home, "master.seed")), "child device MUST NOT contain master.seed"
        for req_f in ["config.json", "device.seed", "device_cert.json", "microlog.json"]:
            assert os.path.exists(os.path.join(laptop_home, req_f)), f"missing {req_f} in child device home"

        send_fan = must_ok(["send", alice_id, "--text", "fanout-to-laptop"], home=bob_home, seeds=[u_hs])
        assert send_fan["delivered_devices"] >= 1, f"expected delivered_devices >= 1, got {send_fan}"

        lap_inbox = must_ok(["inbox"], home=laptop_home, seeds=[u_hs])
        assert any(m["text"] == "fanout-to-laptop" and m["from"] == bob_id for m in lap_inbox["messages"]), f"laptop missing fanout DM: {lap_inbox}"

        root_inbox = must_ok(["inbox"], home=alice_home, seeds=[u_hs])
        assert any(m["text"] == "fanout-to-laptop" and m["from"] == bob_id for m in root_inbox["messages"])

        # Child device sends reply without master.seed
        lap_send = must_ok(["send", bob_id, "--text", "reply-from-laptop"], home=laptop_home, seeds=[u_hs])
        assert lap_send["ok"] is True
        bob_inbox2 = must_ok(["inbox"], home=bob_home, seeds=[u_hs])
        assert any(
            m["text"] == "reply-from-laptop" and m["from"] == alice_id and m.get("from_device_id") == laptop_dev_id
            for m in bob_inbox2["messages"]
        ), f"Bob did not verify laptop reply: {bob_inbox2}"

        # Instant device revocation
        must_ok(["device", "revoke", laptop_dev_id, "--reason", "lost-laptop"], home=alice_home, seeds=[u_hs])
        rev_in = run_cli(["inbox"], home=laptop_home, seeds=[u_hs])
        assert rev_in.returncode != 0 and "ERR_DEVICE_REVOKED" in rev_in.stdout + rev_in.stderr, f"expected ERR_DEVICE_REVOKED on inbox, got: {rev_in.stdout} {rev_in.stderr}"

        rev_tx = run_cli(["send", bob_id, "--text", "should-fail-after-revoke"], home=laptop_home, seeds=[u_hs])
        assert rev_tx.returncode != 0 and "ERR_DEVICE_REVOKED" in rev_tx.stdout + rev_tx.stderr, f"expected ERR_DEVICE_REVOKED on send, got: {rev_tx.stdout} {rev_tx.stderr}"
        print("[4] PASS: Multi-device fan-out, zero-master child device TX/RX & instant revocation verified.")

        print("[5] Checking Web UI handle widget & deployment kit...")
        st_ui, hdr_ui, html_ui = http_req(f"{u_hs}/")
        assert st_ui == 200
        assert "Fatext v4.2 Homeserver" in html_ui
        assert "handle-input" in html_ui and "/.well-known/fatext-handle/" in html_ui
        csp = {k.lower(): v for k, v in hdr_ui.items()}.get("content-security-policy", "")
        assert "default-src 'self'" in csp

        for df in ["Dockerfile", "docker-compose.yml", "Caddyfile", "fatext-homeserver.service"]:
            dp = os.path.join(ROOT, "deploy", df)
            assert os.path.exists(dp) and os.path.getsize(dp) > 0, f"missing deploy file: {dp}"
        print("[5] PASS: Web UI handle widget & deploy/ templates verified.")

        print("ALL v4.2 E2E TESTS PASSED!")
    finally:
        if spoof_srv is not None:
            spoof_srv.shutdown()
            spoof_srv.server_close()
        for p in procs:
            try:
                p.kill()
                p.wait(timeout=3)
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
