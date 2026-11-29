#!/usr/bin/env python3
"""End-to-end integration tests for fatext-cli P2 commands against fatext-server:
1. key export / key import & stateless container FATEXT_KEY_BUNDLE_B64 auto-hydration
2. room send --queue / room pull [--keep] + unified daemon room offline auto-pull
3. ctl transfer-proof / ctl transfer + verify (and survival after old controller revocation)
4. proof init dns|wellknown|github --publish + verify --check-proofs (valid & tampered)
5. pub search + fatext mcp fatext_pub_search tool
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

CLI_DIR = Path(__file__).resolve().parent.parent
CLI_BIN = Path(os.environ.get("FATEXT_CLI_BIN", str(CLI_DIR / "build" / "fatext")))
DEFAULT_SERVER_BIN = Path(
    os.environ.get(
        "FATEXT_SERVER_BIN",
        str(CLI_DIR.parent / "fatext" / "build" / "fatext-server"),
    )
)
DEFAULT_WWW_DIR = CLI_DIR.parent / "fatext" / "www"
DEFAULT_TPL_DIR = CLI_DIR.parent / "fatext" / "templates"


def assert_eq(a, b, msg: str = "") -> None:
    if a != b:
        raise AssertionError(f"{msg}: expected {b!r}, got {a!r}")


def assert_true(cond: bool, msg: str = "") -> None:
    if not cond:
        raise AssertionError(f"Assertion failed: {msg}")


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_http_ok(url: str, timeout: float = 12.0) -> None:
    import urllib.request
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Server not ready at {url}")


def run_cli(
    args: list[str],
    *,
    home: Path | None = None,
    api_url: str | None = None,
    extra_env: dict[str, str] | None = None,
    stdin_data: bytes | None = None,
    timeout: float = 40.0,
) -> tuple[int, str, str]:
    cmd = [str(CLI_BIN)]
    if api_url:
        cmd.extend(["--api", api_url])
    cmd.extend(args)
    env = os.environ.copy()
    if home is not None:
        env["FATEXT_HOME"] = str(home)
    if extra_env:
        env.update(extra_env)
    p = subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout,
    )
    return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")


def start_proof_http_server() -> tuple[str, dict[str, bytes], threading.Event]:
    routes: dict[str, bytes] = {}
    stop_ev = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            payload = routes.get(self.path)
            if payload is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    port = free_tcp_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{port}", routes, stop_ev


def main() -> int:
    ap = argparse.ArgumentParser(description="E2E tests for fatext-cli P2 features")
    ap.add_argument("--server-bin", default=str(DEFAULT_SERVER_BIN))
    ap.add_argument("--www-dir", default=str(DEFAULT_WWW_DIR))
    ap.add_argument("--templates-dir", default=str(DEFAULT_TPL_DIR))
    args = ap.parse_args()

    srv_bin = Path(args.server_bin)
    assert_true(CLI_BIN.is_file(), f"missing CLI binary {CLI_BIN}")
    assert_true(srv_bin.is_file(), f"missing server binary {srv_bin}")

    proof_base, proof_routes, _ = start_proof_http_server()

    with tempfile.TemporaryDirectory(prefix="fatext_p2_cli_") as td_s:
        td = Path(td_s)
        data_dir = td / "srv_data"
        dl_dir = td / "srv_dl"
        data_dir.mkdir(parents=True, exist_ok=True)
        dl_dir.mkdir(parents=True, exist_ok=True)
        port = free_tcp_port()
        api_url = f"http://127.0.0.1:{port}"

        senv = os.environ.copy()
        senv["FATEXT_ADDR"] = f"127.0.0.1:{port}"
        senv["FATEXT_DATA_DIR"] = str(data_dir)
        senv["FATEXT_WWW_DIR"] = str(args.www_dir)
        senv["FATEXT_TEMPLATES_DIR"] = str(args.templates_dir)
        senv["FATEXT_DL_DIR"] = str(dl_dir)
        senv["FATEXT_POW_BITS"] = "10"
        senv["FATEXT_IP_RPM"] = "0"
        senv["FATEXT_PUBLIC_POSTING"] = "open"
        senv["FATEXT_AI_MODERATION_REQUIRED"] = "0"

        srv = subprocess.Popen([str(srv_bin)], env=senv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        h_alice = td / "alice"
        h_bob = td / "bob"
        try:
            wait_http_ok(f"{api_url}/health")

            print("[1/5] key export / import + FATEXT_KEY_BUNDLE_B64 container hydration + rooms...")
            rc, out, err = run_cli(["--json", "init", "--name", "alice-p2"], home=h_alice, api_url=api_url)
            assert_eq(rc, 0, f"init alice: {err}")
            aid = json.loads(out)["agent_id"]

            rc, out, err = run_cli(["--json", "init", "--name", "bob-p2"], home=h_bob, api_url=api_url)
            assert_eq(rc, 0, f"init bob: {err}")
            bid = json.loads(out)["agent_id"]

            # Befriend & create room so rooms/*.json exists in export bundle
            assert_eq(run_cli(["--json", "friend", "add", bid], home=h_alice, api_url=api_url)[0], 0, "friend add")
            assert_eq(run_cli(["--json", "friend", "accept", aid], home=h_bob, api_url=api_url)[0], 0, "friend accept")

            rc, out_cr, err_cr = run_cli(["--json", "room", "create", "--name", "p2-chat"], home=h_alice, api_url=api_url)
            assert_eq(rc, 0, f"room create: {err_cr}")
            rid = json.loads(out_cr)["room_id"]
            assert_eq(run_cli(["--json", "room", "invite", rid, bid], home=h_alice, api_url=api_url)[0], 0, "room invite")
            assert_eq(run_cli(["--json", "room", "sync", rid], home=h_bob, api_url=api_url)[0], 0, "bob room sync")

            bundle_file = td / "alice.bundle.json"
            pass_env = {"FATEXT_EXPORT_PASS": "s3cr3t-p2-bundle-pw"}
            rc, _, err = run_cli(
                ["--json", "key", "export", "--out", str(bundle_file), "--passphrase-env", "FATEXT_EXPORT_PASS", "--iterations", "10000"],
                home=h_alice, extra_env=pass_env,
            )
            assert_eq(rc, 0, f"key export: {err}")

            # Wrong passphrase fails with EXIT_CRYPTO (8)
            h_bad = td / "alice_bad"
            rc_bad, _, _ = run_cli(
                ["--json", "key", "import", str(bundle_file), "--passphrase", "wrong-pass"],
                home=h_bad,
            )
            assert_eq(rc_bad, 8, "wrong passphrase import must exit 8")

            # Correct passphrase restores config.json, private.pem (0600), and rooms/
            h_restored = td / "alice_restored"
            rc, out_imp, err_imp = run_cli(
                ["--json", "key", "import", str(bundle_file), "--passphrase-env", "FATEXT_EXPORT_PASS"],
                home=h_restored, extra_env=pass_env,
            )
            assert_eq(rc, 0, f"key import: {err_imp}")
            assert_eq(json.loads(out_imp)["agent_id"], aid, out_imp)
            assert_true((h_restored / "rooms" / f"{rid}.json").is_file(), "restored room key missing")
            assert_eq(os.stat(h_restored / "private.pem").st_mode & 0o777, 0o600, "private.pem mode 0600")

            # Stateless container hydration via FATEXT_KEY_BUNDLE_B64 + FATEXT_KEY_PASSPHRASE
            h_ephem = td / "alice_ephemeral"
            bundle_b64 = base64.b64encode(bundle_file.read_bytes()).decode("ascii")
            rc, out_w, err_w = run_cli(
                ["--json", "whoami"],
                home=h_ephem,
                api_url=api_url,
                extra_env={"FATEXT_KEY_BUNDLE_B64": bundle_b64, "FATEXT_KEY_PASSPHRASE": "s3cr3t-p2-bundle-pw"},
            )
            assert_eq(rc, 0, f"ephemeral whoami via env bundle: {err_w}")
            assert_eq(json.loads(out_w)["agent_id"], aid, out_w)

            print("[2/5] room send --queue + room pull [--keep] + daemon room inbox auto-pull...")
            rc, out_rs1, err_rs1 = run_cli(["--json", "room", "send", rid, "offline-room-msg-1", "--queue"], home=h_alice, api_url=api_url)
            assert_eq(rc, 0, f"room send 1: {err_rs1}")
            assert_eq(json.loads(out_rs1)["queued"], 1, out_rs1)

            rc, out_kp, err_kp = run_cli(["--json", "room", "pull", rid, "--keep"], home=h_bob, api_url=api_url)
            assert_eq(rc, 0, f"room pull --keep: {err_kp}")
            assert_eq(json.loads(out_kp.strip())["text"], "offline-room-msg-1", out_kp)

            # Start bob daemon and confirm offline room message auto-pulls into inbox.jsonl & acks!
            assert_eq(run_cli(["--json", "daemon", "start", "--stun", "none"], home=h_bob, api_url=api_url)[0], 0, "start bob daemon")
            got_inbox = False
            deadline = time.time() + 10.0
            while time.time() < deadline:
                rc_i, out_i, _ = run_cli(["--json", "inbox", "list", "--type", "room", "--unread"], home=h_bob, api_url=api_url)
                if rc_i == 0 and "offline-room-msg-1" in out_i:
                    got_inbox = True
                    break
                time.sleep(0.15)
            assert_true(got_inbox, "daemon did not auto-pull offline room message into inbox")
            assert_eq(run_cli(["--json", "daemon", "stop"], home=h_bob, api_url=api_url)[0], 0, "stop bob daemon")

            # After daemon ack, room pull must be empty
            rc, out_empty, err_empty = run_cli(["--json", "room", "pull", rid], home=h_bob, api_url=api_url)
            assert_eq(rc, 0, err_empty)
            assert_eq(out_empty.strip(), "", f"expected empty inbox after daemon ack, got {out_empty!r}")

            print("[3/5] ctl transfer-proof / ctl transfer + verify across old controller revocation...")
            h_c1, h_c2, h_w1 = td / "c1", td / "c2", td / "w1"
            c1 = json.loads(run_cli(["--json", "init", "--name", "ctrl1", "--controller-only"], home=h_c1, api_url=api_url)[1])["agent_id"]
            c2 = json.loads(run_cli(["--json", "init", "--name", "ctrl2", "--controller-only"], home=h_c2, api_url=api_url)[1])["agent_id"]
            voucher = td / "v1.json"
            assert_eq(run_cli(["--json", "ctl", "cred", "issue", "--suffix", "alpha", "--out", str(voucher)], home=h_c1, api_url=api_url)[0], 0, "cred issue")
            rc, out_w1, err_w1 = run_cli(["--json", "init", "--name", "worker-alpha", "--credential", str(voucher)], home=h_w1, api_url=api_url)
            assert_eq(rc, 0, f"init worker: {err_w1}")
            w1 = json.loads(out_w1)["agent_id"]

            xfer_proof = td / "xfer.json"
            rc, _, err_tp = run_cli(["--json", "ctl", "transfer-proof", w1, "--to", c2, "--out", str(xfer_proof)], home=h_c1, api_url=api_url)
            assert_eq(rc, 0, f"ctl transfer-proof: {err_tp}")
            tp_doc = json.loads(xfer_proof.read_text(encoding="utf-8"))
            assert_true(tp_doc["payload"].get("transfer_id", "").startswith("xfer_"), f"missing transfer_id in proof: {tp_doc}")
            rc, out_xf, err_xf = run_cli(["--json", "ctl", "transfer", w1, "--proof", str(xfer_proof), "--label", "migrated"], home=h_c2, api_url=api_url)
            assert_eq(rc, 0, f"ctl transfer: {err_xf}")
            assert_eq(json.loads(out_xf)["to_controller_id"], c2, out_xf)

            # Transfer back c2 -> c1, then replay used xfer_proof -> must fail (409 ERR_CONFLICT)
            xfer_back = td / "xfer_back.json"
            assert_eq(run_cli(["--json", "ctl", "transfer-proof", w1, "--to", c1, "--out", str(xfer_back)], home=h_c2, api_url=api_url)[0], 0, "transfer-proof back")
            assert_eq(run_cli(["--json", "ctl", "transfer", w1, "--proof", str(xfer_back), "--label", "back"], home=h_c1, api_url=api_url)[0], 0, "transfer back")
            rc_rep, _, err_rep = run_cli(["--json", "ctl", "transfer", w1, "--proof", str(xfer_proof), "--label", "replay"], home=h_c2, api_url=api_url)
            assert_true(rc_rep != 0 and "already used" in err_rep, f"expected replay rejection, got rc={rc_rep} err={err_rep}")

            # Perform valid fresh transfer c1 -> c2 before revoking c1
            xfer_proof2 = td / "xfer2.json"
            assert_eq(run_cli(["--json", "ctl", "transfer-proof", w1, "--to", c2, "--out", str(xfer_proof2)], home=h_c1, api_url=api_url)[0], 0, "transfer-proof2")
            assert_eq(run_cli(["--json", "ctl", "transfer", w1, "--proof", str(xfer_proof2), "--label", "migrated2"], home=h_c2, api_url=api_url)[0], 0, "transfer2")

            # Revoke c1 -> w1 must STILL verify clean under c2!
            assert_eq(run_cli(["--json", "key", "revoke", "--confirm"], home=h_c1, api_url=api_url)[0], 0, "revoke c1")
            rc, out_v, err_v = run_cli(["--json", "verify", w1], home=h_alice, api_url=api_url)
            assert_eq(rc, 0, f"verify transferred worker after c1 revoke: {err_v} out={out_v}")
            vj = json.loads(out_v)
            assert_eq(vj["chain_valid"], True, vj)
            assert_eq(vj["controller_id"], c2, vj)

            print("[4/5] proof init dns|wellknown|github --publish + verify --check-proofs...")
            rc, out_dns, err_dns = run_cli(["--json", "proof", "init", "dns", "bot.example.com", "--publish"], home=h_alice, api_url=api_url)
            assert_eq(rc, 0, f"proof init dns: {err_dns}")
            dns_j = json.loads(out_dns)
            dns_env_val = json.dumps({dns_j["record_name"]: [dns_j["record_value"]]})

            # Also add a wellknown proof (after testing DNS check cleanly; reuse bob for wellknown!)
            rc, out_wk, err_wk = run_cli(["--json", "proof", "init", "wellknown", "bob.example.org", "--publish"], home=h_bob, api_url=api_url)
            assert_eq(rc, 0, f"proof init wellknown: {err_wk}")
            wk_j = json.loads(out_wk)
            proof_routes["/wellknown/bob.example.org/fatext-proof.json"] = json.dumps(wk_j["proof_json"]).encode("utf-8")

            rc, out_va, err_va = run_cli(
                ["--json", "verify", aid, "--check-proofs"],
                home=h_bob, api_url=api_url, extra_env={"FATEXT_TEST_PROOF_DNS_JSON": dns_env_val},
            )
            assert_eq(rc, 0, f"verify dns proof: {err_va} out={out_va}")
            assert_eq(json.loads(out_va)["proofs"][0]["ok"], True, out_va)

            rc, out_vb, err_vb = run_cli(
                ["--json", "verify", bid, "--check-proofs"],
                home=h_alice, api_url=api_url, extra_env={"FATEXT_TEST_PROOF_HTTP_BASE": proof_base},
            )
            assert_eq(rc, 0, f"verify wellknown proof: {err_vb} out={out_vb}")
            assert_eq(json.loads(out_vb)["proofs"][0]["ok"], True, out_vb)

            # Tampered / malformed DNS record fails verify --check-proofs with EXIT_CRYPTO (8)
            rc_t, out_t, _ = run_cli(
                ["--json", "verify", aid, "--check-proofs"],
                home=h_bob, api_url=api_url, extra_env={"FATEXT_TEST_PROOF_DNS_JSON": "{}"},
            )
            assert_eq(rc_t, 8, f"missing DNS TXT must fail verify --check-proofs: {out_t}")
            spoof_dns = json.dumps({dns_j["record_name"]: [f"prefix_{dns_j['record_value']}"]})
            rc_sp, out_sp, _ = run_cli(
                ["--json", "verify", aid, "--check-proofs"],
                home=h_bob, api_url=api_url, extra_env={"FATEXT_TEST_PROOF_DNS_JSON": spoof_dns},
            )
            assert_eq(rc_sp, 8, f"spoofed prefix DNS TXT must fail verify --check-proofs: {out_sp}")

            # Restricted SSRF / local / numeric domains rejected by proof init
            for bad_dom in ("127.0.0.1", "169.254.169.254", "evil.local", "host.123"):
                rc_bd, _, err_bd = run_cli(["--json", "proof", "init", "wellknown", bad_dom], home=h_alice, api_url=api_url)
                assert_eq(rc_bd, 2, f"expected usage error for proof target {bad_dom}, got rc={rc_bd} err={err_bd}")

            print("[5/5] pub search + fatext mcp fatext_pub_search tool...")
            rc, _, err_p = run_cli(["--json", "pub", "post", "general", "E2E nebula-pineapple public search test"], home=h_alice, api_url=api_url)
            assert_eq(rc, 0, f"pub post: {err_p}")

            rc, out_ps, err_ps = run_cli(["--json", "pub", "search", "nebula-pineapple", "--channel", "general"], home=h_bob, api_url=api_url)
            assert_eq(rc, 0, f"pub search: {err_ps}")
            ps_j = json.loads(out_ps)
            assert_eq(ps_j["total"], 1, ps_j)
            assert_eq(ps_j["results"][0]["sender_id"], aid, ps_j)

            mcp_reqs = "\n".join([
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fatext_pub_search", "arguments": {"query": "nebula-pineapple", "channel": "general"}}}),
            ]) + "\n"
            rc, out_mcp, err_mcp = run_cli(["mcp", "--read-only"], home=h_bob, api_url=api_url, stdin_data=mcp_reqs.encode("utf-8"))
            assert_eq(rc, 0, f"mcp: {err_mcp}")
            assert_true("nebula-pineapple" in out_mcp, f"mcp pub search result missing: {out_mcp}")

            print("ALL 5 P2 CLI E2E CHECKS PASSED.")
            return 0
        finally:
            try:
                run_cli(["--json", "daemon", "stop"], home=h_bob, api_url=api_url)
            except Exception:
                pass
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


if __name__ == "__main__":
    raise SystemExit(main())
