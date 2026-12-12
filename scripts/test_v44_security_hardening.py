#!/usr/bin/env python3
"""End-to-end Fatext v2.3.0 Security Hardening, TLS, HITL/TOTP, Room Auth, PoW & Ed25519 Release Verification Suite."""

import base64
import concurrent.futures
import hashlib
import hmac
import http.server
import json
import os
import platform
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "fatext")
HTTP_PREF = "http" + ":" + "//"
HTTPS_PREF = "https" + ":" + "//"
OFFICIAL_KEY_PIN_FP = "SHA256:s8diHkv3wVKhSxvoB+SNb3IJaZ7BNMVEsxtyt/uFTD0="
os.environ.setdefault("FATEXT_MIN_POW_BITS", "4")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


def parse_last_json(res):
    raw = (res.stdout or "").strip() or (res.stderr or "").strip()
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("{"):
            return json.loads(ln)
    return {}


def http_req(url, method="GET", data=None, headers=None, ssl_ctx=None, timeout=15):
    hdrs = headers or {}
    raw = data.encode("utf-8") if isinstance(data, str) else data
    req = urllib.request.Request(url, data=raw, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")


def start_homeserver(home, port, extra_flags=None, use_https=False, ssl_ctx=None, env_extra=None):
    if not os.path.exists(os.path.join(home, "config.json")):
        must_ok(["--offline", "init", "--pow-bits", "4", "--name", "HS-Hardening"], home=home)
    addr = f"127.0.0.1:{port}"
    scheme = HTTPS_PREF if use_https else HTTP_PREF
    url = f"{scheme}{addr}"
    cmd = [
        BIN, "--home", home, "daemon", "--homeserver",
        "--listen", addr,
        "--public-url", url,
        "--mode", "selfhosted",
        "--server-name", "Security Hardening HS",
        "--min-pow-bits", "4",
        "--allow-local-fed",
    ]
    if extra_flags:
        cmd += extra_flags
    env = None
    if env_extra:
        env = os.environ.copy()
        env.update(env_extra)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"Homeserver exited early rc={proc.returncode}: {out} {err}")
        try:
            st, _, body = http_req(f"{url}/v4/status", ssl_ctx=ssl_ctx, timeout=3)
            if st == 200 and json.loads(body).get("ok") is True:
                return proc, url
        except Exception:
            pass
        time.sleep(0.1)
    proc.kill()
    out, err = proc.communicate(timeout=2)
    raise RuntimeError(f"Homeserver failed to start on {addr}: {out} {err}")


def mcp_call(home, seeds, requests, env_extra=None):
    lines = "\n".join(json.dumps(r) for r in requests) + "\n"
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    res = subprocess.run(
        [BIN, "--home", home, "--seed", ",".join(seeds), "mcp", "serve"],
        input=lines,
        text=True,
        capture_output=True,
        timeout=25,
        env=env,
    )
    if res.returncode != 0:
        raise AssertionError(f"MCP failed (rc={res.returncode}): {res.stderr}")
    return [json.loads(ln) for ln in res.stdout.strip().splitlines() if ln.strip()]


def compute_totp(secret_b32, for_time=None, period=30):
    clean = secret_b32.strip().upper().replace(" ", "")
    pad = (-len(clean)) % 8
    key = base64.b32decode(clean + ("=" * pad))
    t = int((for_time if for_time is not None else time.time()) // period)
    msg = struct.pack(">Q", t)
    dig = hmac.new(key, msg, hashlib.sha1).digest()
    off = dig[-1] & 0x0F
    code = (struct.unpack(">I", dig[off:off + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


def extract_totp_secret(totp_uri_path):
    with open(totp_uri_path, "r", encoding="utf-8") as f:
        uri = f.read().strip()
    parsed = urllib.parse.urlparse(uri)
    qs = urllib.parse.parse_qs(parsed.query)
    return qs["secret"][0]


def test_xwing_combiner_alignment():
    print("[1] Checking Xu stdlib X-Wing KEM combiner alignment...")
    xu_std = os.environ.get("XU_STDLIB_ROOT", "").strip()
    if not xu_std:
        cand = os.path.join(os.path.dirname(ROOT), "xu", "src")
        if os.path.isdir(cand):
            xu_std = cand
    if xu_std and os.path.exists(os.path.join(xu_std, "crypto", "kem", "mod.xu")):
        with open(os.path.join(xu_std, "crypto", "kem", "mod.xu"), "r", encoding="utf-8") as f:
            kem_src = f.read()
        assert "\\\\.//^\\\\" in kem_src or "\\.//^\\" in kem_src, "Xu stdlib kem/mod.xu missing standard X-Wing label"

    vec_path = os.path.join(os.path.dirname(ROOT), "fatext", "vectors", "hybrid_kem_vectors.json")
    if os.path.exists(vec_path):
        with open(vec_path, "r", encoding="utf-8") as f:
            vec_doc = json.load(f)
        comb = vec_doc.get("combiner", "")
        assert "0x5c2e2f2f5e5c" in comb or "X-Wing" in comb, f"unexpected vector combiner: {comb}"
        ss_mlkem = bytes.fromhex(vec_doc["ss_mlkem768_hex"])
        ss_x255 = bytes.fromhex(vec_doc["ss_x25519_hex"])
        ct_x255 = bytes.fromhex(vec_doc["ct_hex"])[-32:]
        pk_x255 = bytes.fromhex(vec_doc["ek_hex"])[-32:]
        derived = hashlib.sha3_256(ss_mlkem + ss_x255 + ct_x255 + pk_x255 + bytes.fromhex("5c2e2f2f5e5c")).hexdigest()
        assert derived == vec_doc["shared_key_hex"], f"X-Wing combiner mismatch: {derived} != {vec_doc['shared_key_hex']}"
    print("[1] PASS: Standard X-Wing KEM combiner verified.")


def test_tls_enforcement(tmp, procs):
    print("[2] Testing Homeserver non-loopback TLS enforcement & HTTPS listener...")
    hs_tls_deny_home = os.path.join(tmp, "hs_tls_deny")
    must_ok(["--offline", "init", "--pow-bits", "4", "--name", "HS-TLS-Deny"], home=hs_tls_deny_home)
    port_deny = free_port()
    p_deny = subprocess.run(
        [BIN, "--home", hs_tls_deny_home, "daemon", "--homeserver", "--listen", f"0.0.0.0:{port_deny}", "--min-pow-bits", "4"],
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert p_deny.returncode != 0, "expected non-loopback Homeserver without TLS to refuse startup"
    combined = (p_deny.stdout or "") + "\n" + (p_deny.stderr or "")
    assert "ERR_TLS_REQUIRED" in combined, f"expected ERR_TLS_REQUIRED, got: {combined}"

    # Verify --allow-insecure-http overrides safely when intentionally behind TLS proxy
    hs_insec_home = os.path.join(tmp, "hs_insec")
    port_insec = free_port()
    p_insec, url_insec = start_homeserver(hs_insec_home, port_insec, extra_flags=["--allow-insecure-http"])
    procs.append(p_insec)
    st_insec, _, body_insec = http_req(f"{url_insec}/v4/status")
    assert st_insec == 200 and json.loads(body_insec)["ok"] is True

    # Verify direct HTTPS with self-signed TLS cert/key
    cert_path = os.path.join(tmp, "hs_cert.pem")
    key_path = os.path.join(tmp, "hs_key.pem")
    if shutil.which("openssl"):
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", key_path, "-out", cert_path,
                "-days", "1", "-subj", "/CN=127.0.0.1",
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        hs_https_home = os.path.join(tmp, "hs_https")
        port_https = free_port()
        insecure_ssl = ssl.create_default_context()
        insecure_ssl.check_hostname = False
        insecure_ssl.verify_mode = ssl.CERT_NONE
        p_https, url_https = start_homeserver(
            hs_https_home,
            port_https,
            extra_flags=["--tls-cert", cert_path, "--tls-key", key_path],
            use_https=True,
            ssl_ctx=insecure_ssl,
        )
        procs.append(p_https)
        st_s, _, body_s = http_req(f"{url_https}/v4/status", ssl_ctx=insecure_ssl)
        assert st_s == 200 and json.loads(body_s)["ok"] is True

        # Trigger real server write-to-closed-socket (SIGPIPE) paths via abrupt TLS client close after sending GET
        for _ in range(3):
            raw_s = socket.create_connection(("127.0.0.1", port_https), timeout=10)
            tls_s = insecure_ssl.wrap_socket(raw_s, server_hostname="127.0.0.1")
            try:
                tls_s.sendall(b"GET /v4/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            finally:
                raw_s.close()
        for _ in range(15):
            st_p, _, body_p = http_req(f"{url_https}/v4/status", headers={"Connection": "close"}, ssl_ctx=insecure_ssl, timeout=10)
            assert st_p == 200 and json.loads(body_p)["ok"] is True
            assert p_https.poll() is None, f"TLS Homeserver exited after abrupt client disconnect rc={p_https.returncode}"
        p_https.terminate()
    p_insec.terminate()
    print("[2] PASS: TLS enforcement, --allow-insecure-http, and HTTPS listener verified.")


def test_hitl_and_totp_guard(tmp, u_hs, alice_home, alice_id, bob_id):
    print("[3] Testing HITL hash-only enforcement, TOTP policy guard & concurrent lock safety...")
    st0 = must_ok(["ctl", "hitl", "status"], home=alice_home, seeds=[u_hs])
    assert st0["fail_closed"] is True and st0["default_decision"] == "deny" and st0["plaintext_upload"] is False

    # Enable controller 2FA so approve and policy --default allow require --totp
    tfa = must_ok(["ctl", "2fa", "init"], home=alice_home, seeds=[u_hs])
    assert tfa["ok"] is True and tfa.get("secret_redacted") is True
    secret_b32 = extract_totp_secret(tfa["otpauth_uri_path"])

    secret_dm_text = "hitl-secret-dm-plaintext-must-never-touch-disk"
    resp = mcp_call(
        alice_home,
        [u_hs],
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fatext_send_dm", "arguments": {"peer_id": bob_id, "text": secret_dm_text}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fatext_ring_sign", "arguments": {"scope": "scope-hitl", "message": "ring-msg-1"}}},
        ],
    )
    dm_res = resp[1]["result"]
    ring_res = resp[2]["result"]
    assert dm_res["isError"] is True
    assert ring_res["isError"] is True
    dm_err = json.loads(dm_res["content"][0]["text"])
    ring_err = json.loads(ring_res["content"][0]["text"])
    assert dm_err["code"] == "ERR_HITL_APPROVAL_REQUIRED" and ring_err["code"] == "ERR_HITL_APPROVAL_REQUIRED"
    dm_req_id = dm_err["req_id"]
    ring_req_id = ring_err["req_id"]

    # Verify zero plaintext written to hitl_pending.json
    pending_file = os.path.join(alice_home, "hitl_pending.json")
    with open(pending_file, "r", encoding="utf-8") as f:
        pending_raw = f.read()
    assert secret_dm_text not in pending_raw, "plaintext DM leaked into hitl/pending.json!"

    # Without --totp, both approve and policy --default allow MUST fail closed
    app_no_totp = run_cli(["ctl", "hitl", "approve", dm_req_id], home=alice_home, seeds=[u_hs])
    assert app_no_totp.returncode != 0 and parse_last_json(app_no_totp).get("code") == "ERR_HITL_TOTP_REQUIRED"

    pol_no_totp = run_cli(["ctl", "hitl", "policy", "--default", "allow"], home=alice_home, seeds=[u_hs])
    assert pol_no_totp.returncode != 0 and parse_last_json(pol_no_totp).get("code") == "ERR_HITL_TOTP_REQUIRED", (
        f"policy --default allow bypassed TOTP! {pol_no_totp.stdout} {pol_no_totp.stderr}"
    )

    # With valid --totp, policy --default allow succeeds, then restore to deny (allowed without TOTP)
    totp_now = compute_totp(secret_b32)
    pol_ok = must_ok(["ctl", "hitl", "policy", "--default", "allow", "--totp", totp_now], home=alice_home, seeds=[u_hs])
    assert pol_ok["default_decision"] == "allow"
    pol_deny = must_ok(["ctl", "hitl", "policy", "--default", "deny"], home=alice_home, seeds=[u_hs])
    assert pol_deny["default_decision"] == "deny"

    # Deny ring request and approve DM request with TOTP
    deny_res = must_ok(["ctl", "hitl", "deny", ring_req_id], home=alice_home, seeds=[u_hs])
    assert deny_res["denied"] is True

    app_ok = must_ok(["ctl", "hitl", "approve", dm_req_id, "--ttl", "300", "--totp", compute_totp(secret_b32)], home=alice_home, seeds=[u_hs])
    assert app_ok["approved"] is True

    # Retry same DM payload -> succeeds; different payload -> still blocked
    resp2 = mcp_call(
        alice_home,
        [u_hs],
        [
            {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "fatext_send_dm", "arguments": {"peer_id": bob_id, "text": secret_dm_text}}},
            {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "fatext_send_dm", "arguments": {"peer_id": bob_id, "text": "unapproved-other-text"}}},
        ],
    )
    assert resp2[1]["result"].get("isError", False) is False, f"approved DM failed: {resp2[1]}"
    assert resp2[2]["result"]["isError"] is True

    # Concurrent MCP + CLI access to hitl/*.json should preserve valid JSON without corruption
    def worker_mcp(idx):
        return mcp_call(
            alice_home,
            [u_hs],
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fatext_send_dm", "arguments": {"peer_id": bob_id, "text": f"concurrent-{idx}"}}},
            ],
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(worker_mcp, i) for i in range(6)]
        for ft in futs:
            r = ft.result()
            assert r[1]["result"]["isError"] is True
    pend_final = must_ok(["ctl", "hitl", "pending"], home=alice_home, seeds=[u_hs])
    assert pend_final["ok"] is True and len(pend_final["items"]) >= 7
    print("[3] PASS: HITL fail-closed, TOTP guard, and concurrent file locks verified.")


def test_room_hardening(u_hs, alice_home, bob_home, carol_home, alice_id, bob_id, carol_id):
    print("[4] Testing Room auth='none' rejection, post-auth rate limiting & room accept hijack defense...")
    cr = must_ok(["room", "create"], home=alice_home, seeds=[u_hs])
    rid = cr["room_id"]
    orig_epoch = cr["epoch"]

    # Reject auth='none' forged msg
    bad_msg = json.dumps({"type": "msg", "v": 4, "epoch": orig_epoch, "auth": "none", "envelope": {"ct": "forged"}})
    st_bad, _, body_bad = http_req(f"{u_hs}/v4/rooms/{rid}", method="POST", data=bad_msg)
    assert st_bad == 403 and json.loads(body_bad)["code"] == "ERR_ROOM_AUTH", f"unexpected {st_bad}: {body_bad}"

    # Unauthenticated spam > default ring_quota (e.g. 25 attempts) must NOT exhaust Alice's valid room send
    spam_msg = json.dumps({
        "type": "msg", "v": 4, "epoch": orig_epoch, "auth": "schnorr",
        "author_id": bob_id, "author_pk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "sig": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "envelope": {"ct": "spam"},
    })
    for _ in range(25):
        st_sp, _, _ = http_req(f"{u_hs}/v4/rooms/{rid}", method="POST", data=spam_msg)
        assert st_sp == 403

    # Alice invites Bob and sends valid encrypted room msg (proving Alice was not locked out)
    inv = must_ok(["room", "invite", rid, bob_id], home=alice_home, seeds=[u_hs])
    assert inv["ok"] is True and inv["rekeyed"] is True

    acc = must_ok(["room", "accept"], home=bob_home, seeds=[u_hs])
    assert acc["accepted"] == 1 and acc["room_id"] == rid, f"unexpected accept: {acc}"

    snd = must_ok(["room", "send", rid, "--text", "post-spam-room-ok"], home=alice_home, seeds=[u_hs])
    assert snd["ok"] is True

    pull_bob = must_ok(["room", "pull", rid], home=bob_home, seeds=[u_hs])
    assert any(m.get("text") == "post-spam-room-ok" for m in pull_bob.get("messages", [])), f"Bob missed room msg: {pull_bob}"

    # Verify invite ACK removed pending invite from Bob's dropbox so second accept finds 0 invites
    acc2 = must_ok(["room", "accept"], home=bob_home, seeds=[u_hs])
    assert acc2["accepted"] == 0, f"expected 0 pending invites after ACK, got: {acc2}"

    # Third-party genuine-signed invite targeting an already-joined room must NOT overwrite admins/room_key/epoch
    bob_room_path = os.path.join(bob_home, "rooms", f"{rid}.json")
    with open(bob_room_path, "r", encoding="utf-8") as f:
        orig_bob_room = json.load(f)
    b_idx = orig_bob_room["member_ids"].index(bob_id)
    bob_pk = orig_bob_room["member_pks"][b_idx]
    bob_ek = orig_bob_room["member_eks"][b_idx]

    cr_carol = must_ok(["--offline", "room", "create"], home=carol_home)
    rid_carol = cr_carol["room_id"]
    carol_orig_path = os.path.join(carol_home, "rooms", f"{rid_carol}.json")
    with open(carol_orig_path, "r", encoding="utf-8") as f:
        carol_room = json.load(f)
    carol_room["room_id"] = rid
    carol_room["epoch"] = 99
    if bob_id not in carol_room["member_ids"]:
        carol_room["member_ids"].append(bob_id)
        carol_room["member_pks"].append(bob_pk)
        carol_room["member_eks"].append(bob_ek)
    carol_forged_path = os.path.join(carol_home, "rooms", f"{rid}.json")
    with open(carol_forged_path, "w", encoding="utf-8") as f:
        json.dump(carol_room, f)

    inv_carol = must_ok(["room", "invite", rid, bob_id], home=carol_home, seeds=[u_hs])
    assert inv_carol["ok"] is True and inv_carol["delivered_seeds"] >= 1

    acc_hijack = must_ok(["room", "accept"], home=bob_home, seeds=[u_hs])
    assert acc_hijack["accepted"] == 0, f"Bob accepted third-party overwrite invite for existing room! {acc_hijack}"
    with open(bob_room_path, "r", encoding="utf-8") as f:
        after_bob_room = json.load(f)
    assert after_bob_room["admins"] == [alice_id]
    assert after_bob_room["room_key"] == orig_bob_room["room_key"]
    assert after_bob_room["epoch"] == orig_bob_room["epoch"]
    print("[4] PASS: Room auth, post-auth rate limiting, invite ACK & hijack rejection verified.")


def test_pow_and_update_checks(tmp, u_hs, alice_home, bob_id):
    print("[5] Testing PoW checks on cached DHT/device verify & update --check...")
    # Populate DHT reach cache for bob at min_pow=4
    res_ok = must_ok(["dht", "resolve", bob_id], home=alice_home, seeds=[u_hs])
    assert res_ok["agent_id"] == bob_id

    # With FATEXT_MIN_POW_BITS=28, cached dht/reach_<bob>.json MUST fail PoW verification
    res_high = run_cli(["dht", "resolve", bob_id], home=alice_home, seeds=[u_hs], env_extra={"FATEXT_MIN_POW_BITS": "28"})
    assert res_high.returncode != 0, f"cached DHT bypass succeeded under high PoW! {res_high.stdout}"

    # Authorize a child device and verify `device verify` rejects under FATEXT_MIN_POW_BITS=28
    dhome = os.path.join(tmp, "alice_dev_pow")
    dauth = must_ok(["device", "authorize", "--label", "pow-dev", "--device-home", dhome], home=alice_home, seeds=[u_hs])
    cert_path = dauth.get("cert_path") or os.path.join(dhome, "device_cert.json")
    assert os.path.exists(cert_path)
    dv_ok = must_ok(["device", "verify", cert_path], home=alice_home)
    assert dv_ok["ok"] is True
    dv_high = run_cli(["device", "verify", cert_path], home=alice_home, env_extra={"FATEXT_MIN_POW_BITS": "28"})
    assert dv_high.returncode != 0, f"device verify succeeded under high PoW! {dv_high.stdout}"

    # Test update --check --site against local static site directory
    site_dir = os.path.join(tmp, "mock_site")
    wk_dir = os.path.join(site_dir, ".well-known")
    os.makedirs(wk_dir, exist_ok=True)
    wk_path = os.path.join(wk_dir, "fatext.json")

    with open(wk_path, "w", encoding="utf-8") as f:
        json.dump({"official_release_key_fp": OFFICIAL_KEY_PIN_FP, "latest_cli_version": "2.3.0"}, f)
    up_ok = must_ok(["update", "--check", "--site", site_dir])
    assert up_ok["ok"] is True and up_ok["release_key_fp"] == OFFICIAL_KEY_PIN_FP

    with open(wk_path, "w", encoding="utf-8") as f:
        json.dump({"official_release_key_fp": "SHA256:WRONG", "latest_cli_version": "2.3.0"}, f)
    up_bad = run_cli(["update", "--check", "--site", site_dir])
    assert up_bad.returncode != 0 and parse_last_json(up_bad).get("code") == "ERR_RELEASE_KEY_MISMATCH"

    with open(wk_path, "w", encoding="utf-8") as f:
        json.dump({"latest_cli_version": "2.3.0"}, f)
    up_miss = run_cli(["update", "--check", "--site", site_dir])
    assert up_miss.returncode != 0 and parse_last_json(up_miss).get("code") == "ERR_RELEASE_KEY_MISMATCH"
    print("[5] PASS: PoW enforcement and update --check fail-closed behavior verified.")


def ed25519_sign_via_node(sums_bytes):
    js = r'''
const crypto = require("node:crypto");
const fs = require("node:fs");
const sumsPath = process.argv[1];
const sums = fs.readFileSync(sumsPath);
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const spki = publicKey.export({ format: "der", type: "spki" });
const pubRaw = spki.subarray(spki.length - 32);
const pubB64 = pubRaw.toString("base64");
const fp = "SHA256:" + crypto.createHash("sha256").update(pubRaw).digest("base64");
const payload = Buffer.concat([Buffer.from("fatext-v4-release-sums\n", "utf8"), sums]);
const sigB64 = crypto.sign(null, payload, privateKey).toString("base64");
process.stdout.write(JSON.stringify({ pubB64, fp, sigB64 }));
'''
    sums_tmp = tempfile.NamedTemporaryFile(delete=False)
    try:
        sums_tmp.write(sums_bytes)
        sums_tmp.close()
        out = subprocess.check_output(["node", "-e", js, sums_tmp.name], text=True, timeout=15)
        return json.loads(out)
    finally:
        os.unlink(sums_tmp.name)


def test_cold_ed25519_installers(tmp):
    print("[6] Testing Ed25519 release installers (install.sh LibreSSL fallback, Homebrew generator & npm postinstall.js)...")
    if not shutil.which("node"):
        raise AssertionError("node is required for Ed25519 test fixture generation and postinstall verification")

    dl_dir = os.path.join(tmp, "dl_server")
    os.makedirs(dl_dir, exist_ok=True)
    ver = "2.3.0"
    targets = [
        ("macos", "arm64"),
        ("macos", "x64"),
        ("linux", "arm64"),
        ("linux", "x64"),
    ]
    sums_lines = []
    stub_src = os.path.join(tmp, "fatext_stub")
    with open(stub_src, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\necho 'fatext v2.3.0'\n")
    os.chmod(stub_src, 0o755)

    for tos, tarch in targets:
        asset = f"fatext-v{ver}-{tos}-{tarch}.tar.gz"
        apath = os.path.join(dl_dir, asset)
        with tarfile.open(apath, "w:gz") as tf:
            tf.add(stub_src, arcname="fatext")
        with open(apath, "rb") as af:
            h = hashlib.sha256(af.read()).hexdigest()
        sums_lines.append(f"{h}  {asset}")

    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
    with open(os.path.join(dl_dir, "SHA256SUMS"), "wb") as f:
        f.write(sums_bytes)

    sig_meta = ed25519_sign_via_node(sums_bytes)
    sig_path = os.path.join(dl_dir, "SHA256SUMS.sig")
    with open(sig_path, "w", encoding="utf-8") as f:
        f.write(sig_meta["sigB64"] + "\n")

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=dl_dir, **kwargs)

        def log_message(self, format, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"{HTTP_PREF}127.0.0.1:{port}"
        common_env = os.environ.copy()
        common_env["FATEXT_DL_BASE"] = base_url
        common_env["FATEXT_VERSION"] = ver
        common_env["FATEXT_OFFICIAL_ED25519_PUB_B64"] = sig_meta["pubB64"]
        common_env["FATEXT_OFFICIAL_KEY_FP"] = sig_meta["fp"]

        # Test install.sh (use minimal /usr/bin:/bin PATH on macOS to exercise LibreSSL -> python3 fallback!)
        inst_dir = os.path.join(tmp, "inst_bin")
        inst_env = common_env.copy()
        inst_env["FATEXT_INSTALL_DIR"] = inst_dir
        if platform.system() == "Darwin":
            inst_env["PATH"] = "/usr/bin:/bin"
        inst_res = subprocess.run(
            ["/bin/bash", os.path.join(ROOT, "scripts", "install.sh")],
            env=inst_env,
            text=True,
            capture_output=True,
            timeout=25,
        )
        assert inst_res.returncode == 0, f"install.sh failed: {inst_res.stdout}\n{inst_res.stderr}"
        assert os.path.exists(os.path.join(inst_dir, "fatext"))

        # Test Homebrew formula generator positive case
        hb_out = os.path.join(tmp, "fatext.rb")
        hb_env = common_env.copy()
        hb_res = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "gen_homebrew_formula.py"), "--version", ver, "--base-url", base_url, "--out", hb_out],
            env=hb_env,
            text=True,
            capture_output=True,
            timeout=20,
        )
        assert hb_res.returncode == 0, f"gen_homebrew_formula.py failed: {hb_res.stdout}\n{hb_res.stderr}"
        with open(hb_out, "r", encoding="utf-8") as f:
            rb_txt = f.read()
        assert 'version "2.3.0"' in rb_txt

        # Test npm postinstall.js in isolated copy
        npm_copy = os.path.join(tmp, "npm_copy")
        shutil.copytree(os.path.join(ROOT, "packaging", "npm"), npm_copy)
        subprocess.run(["node", "--check", os.path.join(npm_copy, "scripts", "postinstall.js")], check=True, timeout=10)
        npm_res = subprocess.run(
            ["node", os.path.join(npm_copy, "scripts", "postinstall.js")],
            env=common_env,
            text=True,
            capture_output=True,
            timeout=25,
        )
        assert npm_res.returncode == 0, f"postinstall.js failed: {npm_res.stdout}\n{npm_res.stderr}"
        assert os.path.exists(os.path.join(npm_copy, "vendor", "fatext"))

        # Negative test: corrupt signature in SHA256SUMS.sig -> all three must fail!
        with open(sig_path, "w", encoding="utf-8") as f:
            f.write(base64.b64encode(b"\x00" * 64).decode("ascii") + "\n")

        inst_bad_dir = os.path.join(tmp, "inst_bin_bad")
        inst_bad_env = inst_env.copy()
        inst_bad_env["FATEXT_INSTALL_DIR"] = inst_bad_dir
        assert subprocess.run(["/bin/bash", os.path.join(ROOT, "scripts", "install.sh")], env=inst_bad_env, capture_output=True, timeout=20).returncode != 0
        assert not os.path.exists(os.path.join(inst_bad_dir, "fatext"))

        assert subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "gen_homebrew_formula.py"), "--version", ver, "--base-url", base_url, "--out", os.path.join(tmp, "bad.rb")],
            env=hb_env,
            capture_output=True,
            timeout=20,
        ).returncode != 0

        os.unlink(os.path.join(npm_copy, "vendor", "fatext"))
        assert subprocess.run(["node", os.path.join(npm_copy, "scripts", "postinstall.js")], env=common_env, capture_output=True, timeout=20).returncode != 0
    finally:
        srv.shutdown()
        srv.server_close()
    print("[6] PASS: Cold Ed25519 verification passed across install.sh, gen_homebrew_formula.py & postinstall.js.")


def test_quota_slot_scope_and_replay_hardening(tmp, procs):
    print("[7] Testing X-Ring-Slot window, HTTP/ring replay rejection, topic scope & room slot rate-limiting...")
    hs2_home = os.path.join(tmp, "hs_rl")
    port_hs2 = free_port()
    p_hs2, u_hs2 = start_homeserver(
        hs2_home,
        port_hs2,
        extra_flags=["--ring-quota", "2", "--ring-window", "600"],
    )
    procs.append(p_hs2)

    st_hs2, _, hs2_status_raw = http_req(f"{u_hs2}/v4/status")
    assert st_hs2 == 200
    hs2_id = json.loads(hs2_status_raw)["relay_id"]

    a2_home = os.path.join(tmp, "alice_rl")
    b2_home = os.path.join(tmp, "bob_rl")
    ka2 = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "AliceRL", "--homeserver", u_hs2], home=a2_home, seeds=[u_hs2])
    kb2 = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "BobRL", "--homeserver", u_hs2], home=b2_home, seeds=[u_hs2])
    b2_id = kb2["agent_id"]
    for h in (a2_home, b2_home):
        must_ok(["dht", "publish"], home=h, seeds=[u_hs2])
        # Admit both identities into hs2's canonical ring-pool
        must_ok(["post", "bootstrap", "--text", "admit"], home=h, seeds=[u_hs2])

    # Pre-create 2-member room before Alice consumes dropbox-post quota (ring-quota=2)
    rm2 = must_ok(["room", "create"], home=a2_home, seeds=[u_hs2])
    rid2 = rm2["room_id"]
    inv2 = must_ok(["room", "invite", rid2, b2_id], home=a2_home, seeds=[u_hs2])
    assert inv2["delivered_seeds"] >= 1
    acc2 = must_ok(["room", "accept"], home=b2_home, seeds=[u_hs2])
    assert acc2["accepted"] == 1 and acc2["room_id"] == rid2

    # Local capturing HTTP proxy forwarding to u_hs2 so we can inspect/replay real signed CLI requests
    captured = []

    class CaptureProxy(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self._forward("GET")

        def do_POST(self):
            self._forward("POST")

        def _forward(self, meth):
            clen = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""
            fwd_hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection")}
            st, resp_hdrs, resp_body = http_req(f"{u_hs2}{self.path}", method=meth, data=body, headers=fwd_hdrs)
            captured.append({"method": meth, "path": self.path, "headers": fwd_hdrs, "body": body, "status": st, "resp_body": resp_body})
            self.send_response(st)
            ctype = resp_hdrs.get("Content-Type") or resp_hdrs.get("content-type") or "application/json"
            self.send_header("Content-Type", ctype)
            raw_out = resp_body.encode("utf-8")
            self.send_header("Content-Length", str(len(raw_out)))
            self.end_headers()
            self.wfile.write(raw_out)

        def log_message(self, format, *args):
            pass

    proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CaptureProxy)
    proxy_port = proxy.server_address[1]
    proxy_url = f"{HTTP_PREF}127.0.0.1:{proxy_port}"
    pt = threading.Thread(target=proxy.serve_forever, daemon=True)
    pt.start()
    try:
        cur_slot = int(time.time() // 600)

        # 1) X-Ring-Slot out-of-window rejection (cur_slot + 5 and hardcoded 777)
        captured.clear()
        skew_res = run_cli(
            ["send", b2_id, "--text", "skew-hi", "--blind-quota", "--relay-id", hs2_id, "--slot", str(cur_slot + 5)],
            home=a2_home,
            seeds=[proxy_url],
        )
        assert skew_res.returncode != 0, f"expected out-of-window X-Ring-Slot to fail: {skew_res.stdout}"
        dbox_reqs = [c for c in captured if c["method"] == "POST" and c["path"].startswith("/v4/dropbox/")]
        assert dbox_reqs and dbox_reqs[-1]["status"] == 403
        assert json.loads(dbox_reqs[-1]["resp_body"]).get("code") == "ERR_RING_SLOT_SKEW"

        skew_777 = run_cli(
            ["send", b2_id, "--text", "skew-777", "--blind-quota", "--relay-id", hs2_id, "--slot", "777"],
            home=a2_home,
            seeds=[u_hs2],
        )
        assert skew_777.returncode != 0, f"expected stale slot 777 to fail: {skew_777.stdout}"

        # 2) HTTP Schnorr replay rejection (captured POST /v4/dropbox/<bob>)
        captured.clear()
        must_ok(["send", b2_id, "--text", "schnorr-once"], home=a2_home, seeds=[proxy_url])
        schnorr_posts = [c for c in captured if c["method"] == "POST" and c["path"].startswith("/v4/dropbox/")]
        assert len(schnorr_posts) == 1 and schnorr_posts[0]["status"] == 200
        sp0 = schnorr_posts[0]
        st_rep, _, body_rep = http_req(f"{u_hs2}{sp0['path']}", method="POST", data=sp0["body"], headers=sp0["headers"])
        assert st_rep == 401, f"expected replayed HTTP Schnorr POST to return 401, got {st_rep}: {body_rep}"
        # Freshly signed request from Bob still succeeds
        must_ok(["send", ka2["agent_id"], "--text", "schnorr-fresh"], home=b2_home, seeds=[u_hs2])

        # 3) Blind ring X-Ring-Sig replay rejection (valid cur_slot succeeds once, exact replay -> 403 ERR_REPLAY)
        captured.clear()
        bq_ok = must_ok(
            ["send", b2_id, "--text", "ring-once", "--blind-quota", "--relay-id", hs2_id, "--slot", str(cur_slot)],
            home=a2_home,
            seeds=[proxy_url],
        )
        assert bq_ok["blind_quota"] is True
        ring_posts = [c for c in captured if c["method"] == "POST" and c["path"].startswith("/v4/dropbox/")]
        assert len(ring_posts) == 1 and ring_posts[0]["status"] == 200
        rp0 = ring_posts[0]
        st_rrep, _, body_rrep = http_req(f"{u_hs2}{rp0['path']}", method="POST", data=rp0["body"], headers=rp0["headers"])
        assert st_rrep == 403 and json.loads(body_rrep).get("code") == "ERR_REPLAY", (
            f"expected replayed blind ring POST -> 403 ERR_REPLAY, got {st_rrep}: {body_rrep}"
        )

        # 4) Topic ring_lsag scope enforcement & replay rejection
        captured.clear()
        t_ok = must_ok(["post", "sec", "--anon", "ring", "--text", "valid-topic-anon"], home=a2_home, seeds=[proxy_url])
        assert t_ok["ok"] is True
        topic_posts = [c for c in captured if c["method"] == "POST" and c["path"] == "/v4/topics/sec"]
        assert len(topic_posts) == 1 and topic_posts[0]["status"] == 200
        tp0 = topic_posts[0]
        tp_doc = json.loads(tp0["body"].decode("utf-8"))

        for bad_scope in ("arbitrary-bypass-scope", "fatext-topic-post-v4\nsec\n100"):
            forged = dict(tp_doc)
            forged["scope"] = bad_scope
            st_sc, _, body_sc = http_req(f"{u_hs2}/v4/topics/sec", method="POST", data=json.dumps(forged))
            assert st_sc == 403 and json.loads(body_sc).get("code") == "ERR_INVALID_SCOPE", (
                f"expected 403 ERR_INVALID_SCOPE for {bad_scope!r}, got {st_sc}: {body_sc}"
            )

        st_trep, _, body_trep = http_req(f"{u_hs2}/v4/topics/sec", method="POST", data=tp0["body"])
        assert st_trep == 403 and json.loads(body_trep).get("code") == "ERR_REPLAY", (
            f"expected topic ring_lsag replay -> 403 ERR_REPLAY, got {st_trep}: {body_trep}"
        )
    finally:
        proxy.shutdown()
        proxy.server_close()

    # 5) Room ring_lsag rotating-slot rate limit & invalid slot check (quota=2 -> room-msg-lsag-ip cap=4)
    bad_slot_body = json.dumps({
        "type": "msg", "v": 4, "epoch": 2, "auth": "ring_lsag",
        "slot": "bad\nslot", "ring": [ka2["pk_id"], kb2["pk_id"]],
        "sig": "AA==", "envelope": {"ct": "x"},
    })
    st_bs, _, body_bs = http_req(f"{u_hs2}/v4/rooms/{rid2}", method="POST", data=bad_slot_body)
    assert st_bs == 403 and json.loads(body_bs).get("code") == "ERR_INVALID_SLOT", f"unexpected {st_bs}: {body_bs}"

    for sl_i in range(4):
        r_ok = must_ok(
            ["room", "send", rid2, "--anon", "ring", "--slot", str(sl_i), "--text", f"slot-msg-{sl_i}"],
            home=b2_home,
            seeds=[u_hs2],
        )
        assert r_ok["ok"] is True

    r_over = run_cli(
        ["room", "send", rid2, "--anon", "ring", "--slot", "4", "--text", "slot-msg-4"],
        home=b2_home,
        seeds=[u_hs2],
    )
    assert r_over.returncode != 0, f"expected rotating-slot room flood to hit rate limit! {r_over.stdout}"
    print("[7] PASS: X-Ring-Slot window, HTTP/ring replay, topic scope & rotating-slot room limits verified.")


def test_delegation_handle_room_ws_and_topic_hardening(tmp, procs):
    print("[8] Testing delegation binding/conflict, handle hijack, room spoofing/squatting, WS relay auth & topic/fed checks...")
    sys.path.insert(0, os.path.abspath(os.path.join(ROOT, "..", "fatext", "scripts")))
    import v4_crypto_ref as ref

    def derive_id_sk_pk(home_dir, kv=1):
        ms = bytes.fromhex(open(os.path.join(home_dir, "master.seed"), "r", encoding="utf-8").read().strip())
        pre = b"fatext-v4-id-sk\n" + ms + kv.to_bytes(4, "big")
        sk = int.from_bytes(hashlib.shake_256(pre).digest(64), "little") % ref.L_ORDER
        pk_b = ref.ristretto_encode(ref.pt_mul(sk, ref.BASEPOINT))
        return sk, pk_b

    def schnorr_sign(sk_int, pk_b, msg_bytes):
        sk_b = sk_int.to_bytes(32, "little")
        rnd16 = os.urandom(16)
        n_pre = b"fatext-v4-schnorr-nonce\n" + sk_b + pk_b + rnd16 + msg_bytes
        r = int.from_bytes(hashlib.shake_256(n_pre).digest(64), "little") % ref.L_ORDER
        r_b = ref.ristretto_encode(ref.pt_mul(r, ref.BASEPOINT))
        c_pre = b"fatext-v4-schnorr-ch\n" + r_b + pk_b + msg_bytes
        c = int.from_bytes(hashlib.shake_256(c_pre).digest(64), "little") % ref.L_ORDER
        s = (c * sk_int + r) % ref.L_ORDER
        return r_b + s.to_bytes(32, "little")

    def http_v4_headers(agent_id, sk_int, pk_b, method, path_and_query, body_bytes, extra=None):
        ts = str(int(time.time()))
        bh = hashlib.sha3_256(body_bytes).hexdigest()
        pre = f"fatext-v4-http\n{method}\n{path_and_query}\n{ts}\n{bh}".encode("utf-8")
        sig_b64 = base64.b64encode(schnorr_sign(sk_int, pk_b, pre)).decode("ascii")
        hdrs = {"X-Agent-Id": agent_id, "X-Timestamp": ts, "X-Signature": sig_b64}
        if extra:
            hdrs.update(extra)
        return hdrs

    hs3_home = os.path.join(tmp, "hs3")
    port_hs3 = free_port()
    p_hs3, u_hs3 = start_homeserver(hs3_home, port_hs3, extra_flags=["--ring-quota", "50", "--ring-window", "600"])
    procs.append(p_hs3)

    a3_home = os.path.join(tmp, "a3")
    b3_home = os.path.join(tmp, "b3")
    c3_home = os.path.join(tmp, "c3")
    ka3 = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Alice3", "--homeserver", u_hs3], home=a3_home, seeds=[u_hs3])
    kb3 = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Bob3", "--homeserver", u_hs3], home=b3_home, seeds=[u_hs3])
    kc3 = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Carol3", "--homeserver", u_hs3], home=c3_home, seeds=[u_hs3])
    a3_id, b3_id, c3_id = ka3["agent_id"], kb3["agent_id"], kc3["agent_id"]
    for h in (a3_home, b3_home, c3_home):
        must_ok(["dht", "publish"], home=h, seeds=[u_hs3])

    c3_sk, c3_pk = derive_id_sk_pk(c3_home, 1)
    c3_mlog = json.loads(open(os.path.join(c3_home, "microlog.json"), "r", encoding="utf-8").read())["microlog"]
    b3_sk, b3_pk = derive_id_sk_pk(b3_home, 1)

    # 1a) Forged delegation targeting human victim Alice3 with throwaway agent_pk -> MUST be rejected (403 ERR_DELEGATION_AGENT)
    fake_sk = 1234567890123456789 % ref.L_ORDER
    fake_pk = ref.ristretto_encode(ref.pt_mul(fake_sk, ref.BASEPOINT))
    fake_pk_b64 = base64.b64encode(fake_pk).decode("ascii")
    c3_pk_b64 = base64.b64encode(c3_pk).decode("ascii")
    now_t = int(time.time())
    del_u = {
        "agent_id": a3_id,
        "agent_pk": fake_pk_b64,
        "expires_at": now_t + 3600,
        "issued_at": now_t,
        "label": "hijack",
        "owner_id": c3_id,
        "owner_kv": 1,
        "owner_pk": c3_pk_b64,
        "public": False,
        "scopes": [],
        "type": "agent_delegation",
        "v": 4,
    }
    del_u_bytes = ref.jcs_bytes(del_u)
    del_pre = b"fatext-v4-agent-delegation\n" + del_u_bytes
    forged_del = dict(del_u)
    forged_del["owner_microlog"] = c3_mlog
    forged_del["sig_owner"] = base64.b64encode(schnorr_sign(c3_sk, c3_pk, del_pre)).decode("ascii")
    forged_del["sig_agent"] = base64.b64encode(schnorr_sign(fake_sk, fake_pk, del_pre)).decode("ascii")
    forged_del_bytes = json.dumps(forged_del).encode("utf-8")
    st_fdel, _, body_fdel = http_req(
        f"{u_hs3}/v4/delegations/{a3_id}",
        method="POST",
        data=forged_del_bytes,
        headers=http_v4_headers(c3_id, c3_sk, c3_pk, "POST", f"/v4/delegations/{a3_id}", forged_del_bytes),
    )
    assert st_fdel == 403 and json.loads(body_fdel).get("code") == "ERR_DELEGATION_AGENT", (
        f"expected 403 ERR_DELEGATION_AGENT on forged delegation, got {st_fdel}: {body_fdel}"
    )
    # Victim Alice3 must NOT be locked out
    must_ok(["inbox"], home=a3_home, seeds=[u_hs3])
    must_ok(["send", b3_id, "--text", "not-locked-out"], home=a3_home, seeds=[u_hs3])

    # 1b) Cross-owner overwrite of an active worker delegation -> 403 ERR_DELEGATION_OWNER_CONFLICT
    w_home = os.path.join(tmp, "a3_worker")
    w_res = must_ok(
        ["ctl", "spawn", "--pow-bits", "4", "--worker-home", w_home, "--label", "W1", "--scopes", "dm,read"],
        home=a3_home,
        seeds=[u_hs3],
    )
    wid = w_res["worker_id"]
    w_sk, w_pk = derive_id_sk_pk(w_home, 1)
    w_pk_b64 = base64.b64encode(w_pk).decode("ascii")
    w_mlog = json.loads(open(os.path.join(w_home, "microlog.json"), "r", encoding="utf-8").read())["microlog"]
    del2_u = {
        "agent_id": wid,
        "agent_pk": w_pk_b64,
        "expires_at": now_t + 3600,
        "issued_at": now_t,
        "label": "steal",
        "owner_id": c3_id,
        "owner_kv": 1,
        "owner_pk": c3_pk_b64,
        "public": False,
        "scopes": ["read"],
        "type": "agent_delegation",
        "v": 4,
    }
    del2_pre = b"fatext-v4-agent-delegation\n" + ref.jcs_bytes(del2_u)
    steal_del = dict(del2_u)
    steal_del["owner_microlog"] = c3_mlog
    steal_del["agent_microlog"] = w_mlog
    steal_del["sig_owner"] = base64.b64encode(schnorr_sign(c3_sk, c3_pk, del2_pre)).decode("ascii")
    steal_del["sig_agent"] = base64.b64encode(schnorr_sign(w_sk, w_pk, del2_pre)).decode("ascii")
    steal_bytes = json.dumps(steal_del).encode("utf-8")
    st_steal, _, body_steal = http_req(
        f"{u_hs3}/v4/delegations/{wid}",
        method="POST",
        data=steal_bytes,
        headers=http_v4_headers(c3_id, c3_sk, c3_pk, "POST", f"/v4/delegations/{wid}", steal_bytes),
    )
    assert st_steal == 403 and json.loads(body_steal).get("code") == "ERR_DELEGATION_OWNER_CONFLICT", (
        f"expected 403 ERR_DELEGATION_OWNER_CONFLICT, got {st_steal}: {body_steal}"
    )

    # 2) Handle hijack prevention: Carol sets profile first (no handle), Alice claims 'alice', Carol cannot overwrite 'alice'
    must_ok(["profile", "set", "--name", "Carol3", "--discoverable"], home=c3_home, seeds=[u_hs3])
    ap_ok = must_ok(["profile", "set", "--name", "Alice3", "--handle", "alice", "--discoverable"], home=a3_home, seeds=[u_hs3])
    assert ap_ok["published_seeds"] == 1
    cp_hijack = must_ok(["profile", "set", "--name", "Carol3", "--handle", "alice", "--discoverable"], home=c3_home, seeds=[u_hs3])
    assert cp_hijack["published_seeds"] == 0, f"expected Carol handle hijack to be rejected by Homeserver! {cp_hijack}"
    st_hdl, _, body_hdl = http_req(f"{u_hs3}/.well-known/fatext-handle/alice")
    assert st_hdl == 200 and json.loads(body_hdl).get("agent_id") == a3_id

    # 3) Room creator spoofing, squatting, and Schnorr member spoofing
    squat_rid = "rm_squat0000000001"
    init_u = {
        "admins": [a3_id],
        "creator_id": a3_id,
        "creator_pk": fake_pk_b64,
        "epoch": 1,
        "member_ids": [a3_id],
        "member_pks": [fake_pk_b64],
        "room_id": squat_rid,
        "type": "init",
        "v": 4,
    }
    init_pre = b"fatext-v4-room-init\n" + ref.jcs_bytes(init_u)
    init_bad = dict(init_u)
    init_bad["sig"] = base64.b64encode(schnorr_sign(fake_sk, fake_pk, init_pre)).decode("ascii")
    st_sq, _, body_sq = http_req(f"{u_hs3}/v4/rooms/{squat_rid}", method="POST", data=json.dumps(init_bad))
    assert st_sq == 403 and json.loads(body_sq).get("code") == "ERR_UNVERIFIED_CREATOR", f"unexpected {st_sq}: {body_sq}"

    no_room_rid = "rm_nonexistent0001"
    st_nr, _, body_nr = http_req(
        f"{u_hs3}/v4/rooms/{no_room_rid}",
        method="POST",
        data=json.dumps({
            "type": "msg", "v": 4, "epoch": 1, "auth": "schnorr",
            "author_id": b3_id, "author_pk": base64.b64encode(b3_pk).decode("ascii"),
            "sig": base64.b64encode(schnorr_sign(b3_sk, b3_pk, hashlib.sha3_256(b'{"ct":"x"}').hexdigest().encode())).decode("ascii"),
            "envelope": {"ct": "x"},
        }),
    )
    assert st_nr == 404 and json.loads(body_nr).get("code") == "ERR_NOT_FOUND", f"unexpected {st_nr}: {body_nr}"
    st_nr_get, _, body_nr_get = http_req(f"{u_hs3}/v4/rooms/{no_room_rid}")
    assert st_nr_get == 200 and json.loads(body_nr_get).get("events") == []

    rm3 = must_ok(["room", "create"], home=a3_home, seeds=[u_hs3])
    rid3 = rm3["room_id"]
    must_ok(["room", "invite", rid3, b3_id], home=a3_home, seeds=[u_hs3])
    must_ok(["room", "accept"], home=b3_home, seeds=[u_hs3])

    spoof_env = {"ct": "spoofed-author"}
    spoof_env_s = json.dumps(spoof_env, separators=(",", ":"))
    spoof_h = hashlib.sha3_256(spoof_env_s.encode("utf-8")).hexdigest().encode("utf-8")
    spoof_msg = json.dumps({
        "type": "msg", "v": 4, "epoch": 2, "auth": "schnorr",
        "author_id": a3_id,
        "author_pk": base64.b64encode(b3_pk).decode("ascii"),
        "sig": base64.b64encode(schnorr_sign(b3_sk, b3_pk, spoof_h)).decode("ascii"),
        "envelope": spoof_env,
    })
    st_sp, _, body_sp = http_req(f"{u_hs3}/v4/rooms/{rid3}", method="POST", data=spoof_msg)
    assert st_sp == 403 and json.loads(body_sp).get("code") == "ERR_NOT_ROOM_MEMBER", f"unexpected {st_sp}: {body_sp}"

    # 4) WebSocket /v4/relay requires authenticated X-Agent-Id + Schnorr signature
    st_ws_anon, _, body_ws_anon = http_req(f"{u_hs3}/v4/relay?session=s_unauth1")
    assert st_ws_anon == 401 and json.loads(body_ws_anon).get("code") == "ERR_AUTH", f"unexpected {st_ws_anon}: {body_ws_anon}"
    st_ws_bad, _, body_ws_bad = http_req(
        f"{u_hs3}/v4/relay?session=s_unauth2",
        headers={"X-Agent-Id": a3_id, "X-Timestamp": str(int(time.time())), "X-Signature": base64.b64encode(b"\x00" * 64).decode("ascii")},
    )
    assert st_ws_bad == 401 and json.loads(body_ws_bad).get("code") == "ERR_AUTH", f"unexpected {st_ws_bad}: {body_ws_bad}"

    # 5) Topic name validation, vote val bounds, Schnorr post replay & Federation relay-dm X-Ring-Slot skew
    st_bt, _, body_bt = http_req(f"{u_hs3}/v4/topics/bad..topic", method="POST", data="{}")
    assert st_bt == 400 and json.loads(body_bt).get("code") == "ERR_INVALID_TOPIC", f"unexpected {st_bt}: {body_bt}"

    st_bv, _, body_bv = http_req(
        f"{u_hs3}/v4/topics/sec",
        method="POST",
        data=json.dumps({"type": "vote", "v": 4, "target_id": "msg_1234", "val": 999, "ring": []}),
    )
    assert st_bv == 400 and json.loads(body_bv).get("code") == "ERR_INVALID_VOTE", f"unexpected {st_bv}: {body_bv}"

    # Capture a genuine Schnorr topic post and replay it -> 403 ERR_REPLAY
    cap_topic = []

    class TopicProxy(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            clen = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""
            st, rh, rb = http_req(f"{u_hs3}{self.path}", method="POST", data=body)
            cap_topic.append((self.path, body, st))
            self.send_response(st)
            self.send_header("Content-Type", rh.get("Content-Type") or "application/json")
            out_b = rb.encode("utf-8")
            self.send_header("Content-Length", str(len(out_b)))
            self.end_headers()
            self.wfile.write(out_b)

        def log_message(self, format, *args):
            pass

    tproxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TopicProxy)
    tproxy_url = f"{HTTP_PREF}127.0.0.1:{tproxy.server_address[1]}"
    threading.Thread(target=tproxy.serve_forever, daemon=True).start()
    try:
        must_ok(["post", "sec", "--text", "schnorr-topic-once"], home=a3_home, seeds=[tproxy_url])
        assert len(cap_topic) == 1 and cap_topic[0][2] == 200
        st_tr, _, body_tr = http_req(f"{u_hs3}{cap_topic[0][0]}", method="POST", data=cap_topic[0][1])
        assert st_tr == 403 and json.loads(body_tr).get("code") == "ERR_REPLAY", f"unexpected {st_tr}: {body_tr}"
    finally:
        tproxy.shutdown()
        tproxy.server_close()

    # Federation relay-dm rejects out-of-window X-Ring-Slot with 403 ERR_RING_SLOT_SKEW
    st_fsk, _, body_fsk = http_req(
        f"{u_hs3}/v4/federation/relay-dm",
        method="POST",
        data="{}",
        headers={
            "X-Ring-Sig": "AA==",
            "X-Ring-Pks": f"{ka3['pk_id']},{kb3['pk_id']}",
            "X-Ring-Slot": str(int(time.time() // 600) + 10),
        },
    )
    assert st_fsk == 403 and json.loads(body_fsk).get("code") == "ERR_RING_SLOT_SKEW", f"unexpected {st_fsk}: {body_fsk}"
    print("[8] PASS: Delegation binding/conflict, handle hijack, room spoofing/squatting, WS auth & topic/fed hardening verified.")


def test_ha_high_concurrency_and_graceful_shutdown(tmp, procs):
    print("[9] Testing HA health probes, high-concurrency burst, peer-merge serialization & SIGTERM checkpoint...")
    ha_home = os.path.join(tmp, "hs_ha")
    p_ha, u_ha = start_homeserver(
        ha_home,
        free_port(),
        extra_flags=["--ring-quota", "500", "--workers", "2", "--max-conns", "512", "--max-handlers", "256"],
    )
    procs.append(p_ha)

    # 1) Lightweight health and readiness probes
    for ep in ("/healthz", "/v4/health"):
        st_h, _, bd_h = http_req(f"{u_ha}{ep}")
        assert st_h == 200 and json.loads(bd_h).get("ok") is True, f"{ep} failed: {st_h} {bd_h}"
    st_r, _, bd_r = http_req(f"{u_ha}/readyz")
    r_doc = json.loads(bd_r)
    assert st_r == 200 and r_doc.get("ok") is True and "kt_epoch" in r_doc, f"/readyz failed: {st_r} {bd_r}"

    # 2) Initialize 4 identities and admit all to ring pool
    u_homes = []
    u_ids = {}
    u_pks = {}
    for name in ("alice", "bob", "carol", "dave"):
        uh = os.path.join(tmp, f"ha_{name}")
        info = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", name.title(), "--homeserver", u_ha], home=uh, seeds=[u_ha])
        u_homes.append((name, uh))
        u_ids[name] = info["agent_id"]
        u_pks[name] = info["pk_id"]
        must_ok(["dht", "publish"], home=uh, seeds=[u_ha])
        prof_args = ["profile", "set", "--name", name.title(), "--bio", f"{name} bio"]
        if name == "alice":
            prof_args += ["--handle", "alice"]
        must_ok(prof_args, home=uh, seeds=[u_ha])

    hs_pk = json.loads(http_req(f"{u_ha}/v4/status")[2])["pk_id"]
    expected_pks = set(u_pks.values()) | {hs_pk}

    carol_mlog_raw = json.load(open(os.path.join(tmp, "ha_carol", "microlog.json"), "r", encoding="utf-8"))
    carol_admit_payload = json.dumps({"microlog": carol_mlog_raw["microlog"], "v": 4})

    # 3) Concurrent HTTP + CLI load burst
    errors_5xx = []

    def do_ring_pool():
        st, _, bd = http_req(f"{u_ha}/v4/ring-pool", timeout=15)
        if st >= 500:
            errors_5xx.append(("ring-pool", st, bd))
        assert st == 200, f"ring-pool status={st} body={bd}"
        pks = set(json.loads(bd).get("pks") or [])
        assert expected_pks.issubset(pks), f"missing PKs in ring-pool: {expected_pks - pks}"

    def do_fast_read(ep):
        st, _, bd = http_req(f"{u_ha}{ep}", timeout=15)
        if st >= 500:
            errors_5xx.append((ep, st, bd))
        assert st == 200 and json.loads(bd).get("ok") is True, f"{ep} status={st} body={bd}"

    def do_same_peer_admit():
        st, _, bd = http_req(f"{u_ha}/v4/ring-pool/admit", method="POST", data=carol_admit_payload, timeout=15)
        if st >= 500:
            errors_5xx.append(("admit", st, bd))
        assert st == 200 and json.loads(bd).get("admitted") is True, f"admit failed status={st} body={bd}"

    def do_post(uh, idx):
        must_ok(["post", "stress", "--text", f"msg-{idx}"], home=uh, seeds=[u_ha], timeout=25)

    def do_dm(uh, idx):
        must_ok(["send", u_ids["bob"], "--text", f"dm-{idx}"], home=uh, seeds=[u_ha], timeout=25)

    t0 = time.time()
    read_eps = [
        "/healthz",
        "/readyz",
        "/.well-known/fatext-handle/alice",
        f"/v4/profiles/{u_ids['alice']}",
    ]
    send_homes = [u_homes[0][1], u_homes[2][1], u_homes[3][1]]
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        futs = []
        for _ in range(30):
            futs.append(ex.submit(do_ring_pool))
        for i in range(20):
            futs.append(ex.submit(do_fast_read, read_eps[i % len(read_eps)]))
        for _ in range(12):
            futs.append(ex.submit(do_same_peer_admit))
        for i in range(12):
            futs.append(ex.submit(do_post, u_homes[0][1] if i % 2 == 0 else u_homes[3][1], i))
        for i in range(8):
            futs.append(ex.submit(do_dm, send_homes[i % len(send_homes)], i))
        for f in futs:
            f.result()
    elapsed = time.time() - t0
    assert not errors_5xx, f"unexpected 5xx errors: {errors_5xx}"

    # Verify zero corruption, zero false freeze, and complete durability
    st_cp, _, bd_cp = http_req(f"{u_ha}/v4/profiles/{u_ids['carol']}")
    assert st_cp == 200 and json.loads(bd_cp).get("ok") is True, f"carol falsely frozen/unavailable: {st_cp} {bd_cp}"

    feed = must_ok(["feed", "stress"], home=u_homes[1][1], seeds=[u_ha])
    post_texts = {it.get("text") for it in feed.get("items", [])}
    expected_posts = {f"msg-{i}" for i in range(12)}
    assert expected_posts.issubset(post_texts), f"missing stress posts: {expected_posts - post_texts}"

    inbox = must_ok(["inbox"], home=u_homes[1][1], seeds=[u_ha])
    dm_texts = {m.get("text") for m in inbox.get("messages", [])}
    expected_dms = {f"dm-{i}" for i in range(8)}
    assert expected_dms.issubset(dm_texts), f"missing stress dms: {expected_dms - dm_texts}"

    # 4) Graceful SIGTERM checkpoint & clean restart recovery
    p_ha.terminate()
    rc_sig = p_ha.wait(timeout=5)
    procs.remove(p_ha)
    assert rc_sig == 0, f"expected clean exit rc=0 on SIGTERM, got rc={rc_sig}"

    hs_data = os.path.join(ha_home, "homeserver_data")
    wal_p = os.path.join(hs_data, "ops.wal")
    assert not os.path.exists(wal_p), f"ops.wal should be checkpointed & removed on graceful SIGTERM: {wal_p}"
    for snap in ("topics.json", "dropbox.json"):
        sp = os.path.join(hs_data, snap)
        assert os.path.exists(sp) and os.path.getsize(sp) > 0, f"missing snapshot after SIGTERM: {sp}"

    ha_port = int(urllib.parse.urlparse(u_ha).port)
    p_ha2, u_ha2 = start_homeserver(
        ha_home,
        ha_port,
        extra_flags=["--ring-quota", "500", "--workers", "2", "--max-conns", "512", "--max-handlers", "256"],
    )
    procs.append(p_ha2)
    assert http_req(f"{u_ha2}/readyz")[0] == 200
    assert http_req(f"{u_ha2}/.well-known/fatext-handle/alice")[0] == 200
    rp2 = json.loads(http_req(f"{u_ha2}/v4/ring-pool")[2])
    assert expected_pks.issubset(set(rp2.get("pks") or []))
    feed2 = must_ok(["feed", "stress"], home=u_homes[1][1], seeds=[u_ha2])
    assert expected_posts.issubset({it.get("text") for it in feed2.get("items", [])})

    # 5) Low-core CI runner simulation: ensure HTTP worker count stays < XU_PROCS so SIGTERM never starves
    for procs_val, extra_w in [("3", []), ("4", []), ("4", ["--workers", "4"])]:
        p_low, u_low = start_homeserver(
            ha_home,
            free_port(),
            extra_flags=extra_w,
            env_extra={"XU_PROCS": procs_val},
        )
        procs.append(p_low)
        assert http_req(f"{u_low}/healthz")[0] == 200
        p_low.terminate()
        rc_low = p_low.wait(timeout=4)
        procs.remove(p_low)
        assert rc_low == 0, f"expected clean SIGTERM exit with XU_PROCS={procs_val} {extra_w}, got rc={rc_low}"
        _, err_low = p_low.communicate(timeout=2)
        startup_line = next((ln for ln in err_low.splitlines() if ln.strip().startswith("{")), "")
        assert startup_line, f"missing startup JSON in stderr for XU_PROCS={procs_val}: {err_low}"
        startup_info = json.loads(startup_line)
        assert startup_info["workers"] < int(procs_val), (
            f"workers={startup_info['workers']} must stay < XU_PROCS={procs_val} to avoid signal starvation"
        )

    print(f"[9] PASS: HA probes, 82 concurrent ops ({elapsed:.2f}s), zero equivocation races & graceful SIGTERM checkpoint verified.")


def main():
    assert os.path.exists(BIN), f"missing binary: {BIN}"
    tmp = tempfile.mkdtemp(prefix="fatext_v44_hardening_")
    procs = []
    try:
        test_xwing_combiner_alignment()
        test_tls_enforcement(tmp, procs)

        hs_home = os.path.join(tmp, "hs")
        alice_home = os.path.join(tmp, "alice")
        bob_home = os.path.join(tmp, "bob")
        carol_home = os.path.join(tmp, "carol")
        port_hs = free_port()
        p_hs, u_hs = start_homeserver(hs_home, port_hs)
        procs.append(p_hs)

        ka = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Alice", "--homeserver", u_hs], home=alice_home, seeds=[u_hs])
        kb = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Bob", "--homeserver", u_hs], home=bob_home, seeds=[u_hs])
        kc = must_ok(["init", "--pow-bits", "4", "--kind", "human", "--name", "Carol", "--homeserver", u_hs], home=carol_home, seeds=[u_hs])
        alice_id, bob_id, carol_id = ka["agent_id"], kb["agent_id"], kc["agent_id"]

        for h in (alice_home, bob_home, carol_home):
            must_ok(["dht", "publish"], home=h, seeds=[u_hs])

        test_hitl_and_totp_guard(tmp, u_hs, alice_home, alice_id, bob_id)
        test_room_hardening(u_hs, alice_home, bob_home, carol_home, alice_id, bob_id, carol_id)
        test_pow_and_update_checks(tmp, u_hs, alice_home, bob_id)
        test_cold_ed25519_installers(tmp)
        test_quota_slot_scope_and_replay_hardening(tmp, procs)
        test_delegation_handle_room_ws_and_topic_hardening(tmp, procs)
        test_ha_high_concurrency_and_graceful_shutdown(tmp, procs)

        print("ALL v4.4 SECURITY HARDENING TESTS PASSED.")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
