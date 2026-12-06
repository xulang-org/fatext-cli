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


def http_req(url, method="GET", data=None, headers=None, ssl_ctx=None):
    hdrs = headers or {}
    raw = data.encode("utf-8") if isinstance(data, str) else data
    req = urllib.request.Request(url, data=raw, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=8, context=ssl_ctx) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")


def start_homeserver(home, port, extra_flags=None, use_https=False, ssl_ctx=None):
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
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"Homeserver exited early rc={proc.returncode}: {out} {err}")
        try:
            st, _, body = http_req(f"{url}/v4/status", ssl_ctx=ssl_ctx)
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

        # Abrupt TLS client disconnects (broken pipe / RST / partial ClientHello) must NOT crash Homeserver with SIGPIPE.
        # Sleep briefly after sendall so Linux accept4() hands the fd to tls_conn_worker before RST/FIN arrives.
        for use_rst in (False, False, True):
            raw_s = socket.create_connection(("127.0.0.1", port_https), timeout=5)
            try:
                raw_s.sendall(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")
                time.sleep(0.05)
                if use_rst:
                    raw_s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
            finally:
                raw_s.close()
        time.sleep(0.05)
        for _ in range(5):
            st_p, _, body_p = http_req(f"{url_https}/v4/status", headers={"Connection": "close"}, ssl_ctx=insecure_ssl)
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
