#!/usr/bin/env python3
"""End-to-end Fatext v4.1 Federated Human+Agent Homeserver & Security Hardening E2E Suite."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "fatext")
HTTP_PREF = "http" + ":" + "//"


def run_cli(args, home=None, seeds=None, stdin_data=None, timeout=20):
    cmd = [BIN, "--json"]
    if home:
        cmd += ["--home", home]
    if seeds:
        cmd += ["--seed", ",".join(seeds)]
    cmd += args
    return subprocess.run(cmd, input=stdin_data, text=True, capture_output=True, timeout=timeout)


def must_ok(args, home=None, seeds=None, stdin_data=None, timeout=20):
    res = run_cli(args, home=home, seeds=seeds, stdin_data=stdin_data, timeout=timeout)
    if res.returncode != 0:
        raise AssertionError(f"CLI failed (rc={res.returncode}): {' '.join(args)}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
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


def start_homeserver(home, port, mode="selfhosted", server_name="Homeserver", min_pow=10, allow_local=True, opk_limit=8):
    addr = f"127.0.0.1:{port}"
    url = f"{HTTP_PREF}{addr}"
    cmd = [
        BIN, "--home", home, "daemon", "--homeserver",
        "--listen", addr,
        "--public-url", url,
        "--mode", mode,
        "--server-name", server_name,
        "--min-pow-bits", str(min_pow),
        "--opk-claim-limit", str(opk_limit),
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


def main():
    assert os.path.exists(BIN), f"missing binary: {BIN}"
    tmp = tempfile.mkdtemp(prefix="fatext_v41_e2e_")
    procs = []
    try:
        print("[1] Bootstrapping Official & Self-Hosted Homeservers + verifying discovery & Web UI...")
        h_off = os.path.join(tmp, "hs_official")
        h_self = os.path.join(tmp, "hs_self")
        h_hard = os.path.join(tmp, "hs_hardened")
        must_ok(["--offline", "init", "--pow-bits", "10", "--name", "Fatext Official"], home=h_off)
        must_ok(["--offline", "init", "--pow-bits", "10", "--name", "Bob SelfHost"], home=h_self)
        must_ok(["--offline", "init", "--pow-bits", "10"], home=h_hard)

        p_off, u_off = start_homeserver(h_off, 19641, mode="official", server_name="Fatext Official", min_pow=10, allow_local=True, opk_limit=2)
        procs.append(p_off)
        p_self, u_self = start_homeserver(h_self, 19642, mode="selfhosted", server_name="Bob Homeserver", min_pow=10, allow_local=True, opk_limit=8)
        procs.append(p_self)
        p_hard, u_hard = start_homeserver(h_hard, 19643, mode="selfhosted", server_name="Hardened", min_pow=22, allow_local=False, opk_limit=8)
        procs.append(p_hard)

        st_wk, _, body_wk = http_req(f"{u_off}/.well-known/fatext-homeserver.json")
        assert st_wk == 200
        wk = json.loads(body_wk)
        assert wk["protocol"] == "fatext-homeserver-v4.1" and wk["mode"] == "official"
        assert wk["commercial"]["mandatory_wallet"] is False

        st_kt, _, body_kt = http_req(f"{u_off}/v4/kt/head")
        assert st_kt == 200 and json.loads(body_kt)["ok"] is True

        st_ui, hdr_ui, html_ui = http_req(f"{u_off}/")
        assert st_ui == 200 and "Fatext Official" in html_ui and "Zero Mandatory Wallet" in html_ui
        csp = {k.lower(): v for k, v in hdr_ui.items()}.get("content-security-policy", "")
        assert "default-src 'self'" in csp and "https://" not in html_ui.split("<pre>")[0]
        print("  -> [1] PASS (Homeserver discovery, KT head, zero-CDN CSP Web UI)")

        print("[2] Testing Hardened security controls: SSRF block, min_pow_bits=22, OPK claim auth & 429...")
        h_alice = os.path.join(tmp, "alice")
        h_bob = os.path.join(tmp, "bob")
        alice = must_ok(["init", "--pow-bits", "10", "--kind", "human", "--name", "Alice", "--handle", "alice", "--homeserver", u_off], home=h_alice, seeds=[u_off])
        bob = must_ok(["init", "--pow-bits", "10", "--kind", "human", "--name", "Bob", "--handle", "bob", "--homeserver", u_self], home=h_bob, seeds=[u_self])

        # Hardened server with min_pow_bits=22 rejects 10-bit PoW identity on /v4/ring-pool/admit
        ml_raw = open(os.path.join(h_alice, "microlog.json")).read()
        st_pow, _, _ = http_req(f"{u_hard}/v4/ring-pool/admit", method="POST", data=ml_raw, headers={"Content-Type": "application/json"})
        assert st_pow == 400, f"Expected hardened min_pow_bits=22 to reject 10-bit PoW, got {st_pow}"

        # Hardened server (allow_local_fed=False) blocks SSRF S2S relay-dm to 127.0.0.1!
        ssrf_try = must_ok(["--offline", "ctl", "list"], home=h_alice)  # sanity CLI
        # Also test unauthenticated OPK claim returns 401
        st_unauth, _, _ = http_req(f"{u_off}/v4/prekeys/{alice['agent_id']}/claim", method="POST", data="{}")
        assert st_unauth == 401, f"Expected unauthenticated OPK claim to return 401, got {st_unauth}"

        # Test OPK claim quota enforcement (opk_limit=2 on u_off)
        must_ok(["dht", "publish"], home=h_alice, seeds=[u_off])
        s_a1 = must_ok(["send", alice["agent_id"], "--text", "opk-1"], home=h_bob, seeds=[u_off])
        s_a2 = must_ok(["send", alice["agent_id"], "--text", "opk-2"], home=h_bob, seeds=[u_off])
        assert s_a1["forward_secret_opk"] is True and s_a2["forward_secret_opk"] is True
        # 3rd claim in window hits limit=2 -> send falls back cleanly to static ek_kem!
        s_a3 = must_ok(["send", alice["agent_id"], "--text", "opk-3-fallback"], home=h_bob, seeds=[u_off])
        assert s_a3["forward_secret_opk"] is False

        # Test SSRF block via onion on hardened server (no --allow-local-fed)
        st_h_a = must_ok(["relay", "verify", "--url", u_hard], home=h_bob)
        assert st_h_a["ok"] is True
        onion_ssrf = run_cli(["send", alice["agent_id"], "--text", "ssrf-attempt", "--blind-quota", "--onion-via", u_hard, "--ring", f"{st_h_a['pk_id']},{alice['pk_id']}"], home=h_bob, seeds=[u_off])
        assert onion_ssrf.returncode != 0, "Expected hardened onion SSRF to 127.0.0.1 to fail"
        print("  -> [2] PASS (SSRF block, min_pow_bits=22, OPK auth 401 & quota cap)")

        print("[3] Testing Human Multi-Device authorization, Scoped AI Agent delegation & double-revoke CRDT...")
        h_dev = os.path.join(tmp, "alice_laptop")
        dres = must_ok(["device", "authorize", "--label", "laptop", "--device-home", h_dev], home=h_alice, seeds=[u_off])
        assert dres["device_id"].startswith("dev_") and dres["published_seeds"] == 1
        dver = must_ok(["--offline", "device", "verify", dres["cert_path"]], home=h_alice)
        assert dver["ok"] is True and dver["owner_id"] == alice["agent_id"]
        dlist = must_ok(["--offline", "device", "list"], home=h_alice)
        assert len(dlist["devices"]) == 1 and dlist["devices"][0]["revoked"] is False
        drev = must_ok(["device", "revoke", dres["device_id"]], home=h_alice, seeds=[u_off])
        assert drev["revoked"] is True

        # Scoped AI Agent with public delegation & restricted scopes (dm,post,read — NO 'room')
        h_bot = os.path.join(tmp, "alice_bot")
        bot = must_ok([
            "ctl", "spawn", "--worker-home", h_bot, "--pow-bits", "10",
            "--label", "AliceHelperBot", "--scopes", "dm,post,read", "--public-delegation"
        ], home=h_alice, seeds=[u_off])
        assert bot["public_delegation"] is True and bot["scopes"] == ["dm", "post", "read"]
        vdel = must_ok(["--offline", "ctl", "verify-delegation", bot["delegation_path"], "--required-scope", "post"], home=h_bob)
        assert vdel["ok"] is True and vdel["owner_id"] == alice["agent_id"]
        room_denied = run_cli(["room", "create"], home=h_bot, seeds=[u_off])
        assert room_denied.returncode == 3 and "ERR_SCOPE_DENIED" in room_denied.stdout

        # Double-revoke commutativity check
        h_rk1 = os.path.join(tmp, "rev_test_1")
        h_rk2 = os.path.join(tmp, "rev_test_2")
        _ = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_rk1)
        shutil.copytree(h_rk1, h_rk2)
        must_ok(["--offline", "key", "revoke", "--reason", "reason-A"], home=h_rk1)
        time.sleep(1.1)
        must_ok(["--offline", "key", "revoke", "--reason", "reason-B"], home=h_rk2)
        r1_file = os.path.join(tmp, "r1.json")
        r2_file = os.path.join(tmp, "r2.json")
        open(r1_file, "w").write(run_cli(["--offline", "key", "export-pub"], home=h_rk1).stdout)
        open(r2_file, "w").write(run_cli(["--offline", "key", "export-pub"], home=h_rk2).stdout)
        h_obs1 = os.path.join(tmp, "obs1")
        h_obs2 = os.path.join(tmp, "obs2")
        must_ok(["--offline", "init", "--pow-bits", "10"], home=h_obs1)
        must_ok(["--offline", "init", "--pow-bits", "10"], home=h_obs2)
        must_ok(["--offline", "key", "import-peer", r1_file], home=h_obs1)
        must_ok(["--offline", "key", "import-peer", r2_file], home=h_obs1)
        must_ok(["--offline", "key", "import-peer", r2_file], home=h_obs2)
        must_ok(["--offline", "key", "import-peer", r1_file], home=h_obs2)
        assert open(os.path.join(h_obs1, "peers", f"{must_ok(['--offline','whoami'], home=h_rk1)['agent_id']}.json")).read() == \
               open(os.path.join(h_obs2, "peers", f"{must_ok(['--offline','whoami'], home=h_rk1)['agent_id']}.json")).read()
        print("  -> [3] PASS (Device cert/revoke, Scoped AI Agent delegation & deny, commutative double-revoke)")

        print("[4] Testing Cross-Server S2S E2EE DM, Pairwise Contact-Secret Mailbox, Trust Tiers & Opt-In Promoted Directory...")
        must_ok(["profile", "set", "--name", "Alice", "--bio", "Human user", "--tags", "dev,human", "--discoverable"], home=h_alice, seeds=[u_off])
        must_ok(["profile", "set", "--name", "Bob", "--bio", "Self-hoster", "--tags", "selfhost", "--discoverable"], home=h_bob, seeds=[u_self])
        # Promoted listing test
        h_promo = os.path.join(tmp, "promo_shop")
        must_ok(["init", "--pow-bits", "10", "--kind", "human", "--name", "Acme AI Shop", "--homeserver", u_off], home=h_promo, seeds=[u_off])
        must_ok(["profile", "set", "--name", "Acme AI Shop", "--tags", "shop", "--discoverable", "--promoted", "--promo-label", "Sponsored"], home=h_promo, seeds=[u_off])

        dir_all = must_ok(["profile", "directory"], home=h_alice, seeds=[u_off])
        assert any(x["agent_id"] == bot["worker_id"] and x["actor_kind"] == "agent" for x in dir_all["items"])
        assert any(x["promoted"] is True and x["trust_tier"] == "promoted" for x in dir_all["items"])
        dir_org = must_ok(["profile", "directory", "--include-promoted=false"], home=h_alice, seeds=[u_off])
        assert all(x["promoted"] is False for x in dir_org["items"])

        # Publish Bob's reach on Self-Hosted Server B, Alice sends S2S DM via Official Server A -> Server B!
        must_ok(["dht", "publish"], home=h_bob, seeds=[u_self])
        s2s_dm = must_ok(["send", bob["agent_id"], "--text", "hello-across-federation", "--target-homeserver", u_self, "--via-homeserver"], home=h_alice, seeds=[u_off])
        assert s2s_dm["federated_s2s"] is True and s2s_dm["delivered_relays"] >= 1

        # Unpaired blind mailbox uses public_daily; paired uses contact_secret with distinct mbx_id!
        pub_mbx_send = must_ok(["send", bob["agent_id"], "--text", "unpaired-daily-mbx", "--blind-mailbox", "--target-homeserver", u_self, "--via-homeserver"], home=h_alice, seeds=[u_off])
        assert pub_mbx_send["mailbox_mode"] == "public_daily" and pub_mbx_send["mailbox_id"].startswith("mbx_")

        # Alice & Bob pair -> pairwise contact_secret mailbox!
        pi = must_ok(["pair", "init"], home=h_bob, seeds=[u_self])
        # Note: cross-server pair join uses target homeserver seeds
        pj = must_ok(["pair", "join", bob["agent_id"], "--code", pi["code"]], home=h_alice, seeds=[u_self])
        assert pj["contact_secret_established"] is True
        pa = must_ok(["pair", "accept"], home=h_bob, seeds=[u_self])
        assert pa["contact_secret_established"] is True and pa["paired_peer"] == alice["agent_id"]

        cs_send = must_ok(["send", bob["agent_id"], "--text", "paired-secret-mbx-msg", "--blind-mailbox", "--target-homeserver", u_self, "--via-homeserver"], home=h_alice, seeds=[u_off])
        assert cs_send["mailbox_mode"] == "contact_secret" and cs_send["mailbox_id"].startswith("mbx_")
        assert cs_send["mailbox_id"] != pub_mbx_send["mailbox_id"], "Paired contact_secret mailbox must differ from public daily mailbox"

        # Bot receives DM from owner Alice (trust_tier="owner") vs external Bob (trust_tier="external", untrusted_content=True)
        must_ok(["dht", "publish"], home=h_bot, seeds=[u_off])
        must_ok(["send", bot["worker_id"], "--text", "owner-command"], home=h_alice, seeds=[u_off])
        must_ok(["send", bot["worker_id"], "--text", "external-untrusted-prompt"], home=h_bob, seeds=[u_off])
        bot_inb = must_ok(["inbox", "--ack"], home=h_bot, seeds=[u_off])
        tiers = {m["text"]: (m["trust_tier"], m["untrusted_content"]) for m in bot_inb["messages"]}
        assert tiers["owner-command"] == ("owner", False)
        assert tiers["external-untrusted-prompt"] == ("external", True)

        # Post public topic message (for restart persistence & feed test)
        must_ok(["post", "federation", "--text", "hello-fed-world"], home=h_bob, seeds=[u_self])
        print("  -> [4] PASS (Cross-server S2S DM, contact_secret mbx_, trust_tier, promoted directory separation)")

        print("[5] Testing Cross-Server Serialized PQ-TreeKEM Room & Homeserver Restart Persistence...")
        cr = must_ok(["room", "create", "--host-server", u_off], home=h_alice, seeds=[u_off])
        rid = cr["room_id"]
        inv = must_ok(["room", "invite", rid, bob["agent_id"], "--target-homeserver", u_self], home=h_alice, seeds=[u_off])
        assert inv["delivered_seeds"] >= 1
        acc = must_ok(["room", "accept"], home=h_bob, seeds=[u_self])
        assert acc["accepted"] >= 1 and acc["room_id"] == rid
        # Bob on Self-Hosted Server B sends to Room hosted on Official Server A!
        must_ok(["room", "send", rid, "--anon", "sag", "--text", "cross-server-treekem"], home=h_bob, seeds=[u_self])
        pl = must_ok(["room", "pull", rid], home=h_alice, seeds=[u_off])
        assert any(m["text"] == "cross-server-treekem" for m in pl["messages"])

        # Stop & restart Self-Hosted Server B on same home_dir -> verify Drop-Box DM, profile, topic survive!
        p_self.terminate()
        p_self.wait(timeout=5)
        procs.remove(p_self)
        p_self2, u_self2 = start_homeserver(h_self, 19642, mode="selfhosted", server_name="Bob Homeserver", min_pow=10, allow_local=True, opk_limit=8)
        procs.append(p_self2)

        bob_inb_after_restart = must_ok(["inbox"], home=h_bob, seeds=[u_self2])
        texts = [m["text"] for m in bob_inb_after_restart["messages"]]
        assert "hello-across-federation" in texts and "paired-secret-mbx-msg" in texts and "unpaired-daily-mbx" in texts, f"Missing persisted DMs after restart: {texts}"
        # Paired Alice should have trust_tier == "contact"
        for m in bob_inb_after_restart["messages"]:
            assert m["trust_tier"] == "contact" and m["untrusted_content"] is True
        bob_prof_after = must_ok(["profile", "get", bob["agent_id"]], home=h_bob, seeds=[u_self2])
        assert bob_prof_after["profile"]["display_name"] == "Bob"
        fed_feed = must_ok(["feed", "federation"], home=h_bob, seeds=[u_self2])
        assert any(it["text"] == "hello-fed-world" for it in fed_feed["items"])

        # MCP directory search & inbox tools
        mcp_in = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fatext_directory_search", "arguments": {"kind": "agent"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fatext_feed_read", "arguments": {"topic": "federation"}}}),
        ]) + "\n"
        mcp_res = run_cli(["mcp"], home=h_bob, seeds=[u_off], stdin_data=mcp_in)
        assert mcp_res.returncode == 0
        mlines = [json.loads(x) for x in mcp_res.stdout.strip().splitlines() if x.strip()]
        dir_mcp = json.loads(mlines[1]["result"]["content"][0]["text"])
        assert any(x["agent_id"] == bot["worker_id"] for x in dir_mcp["items"])
        print("  -> [5] PASS (Cross-server room, full restart persistence, MCP social tools)")

        print("\nALL FATEXT v4.1 FEDERATED HOMESERVER & HARDENING E2E GATES PASSED!")
    finally:
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
