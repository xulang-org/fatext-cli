#!/usr/bin/env python3
"""End-to-end integration tests for fatext-cli P3 Verifiable Identity Chain (idlog):
1. Full lifecycle across multiple 5-event gzip segments (init, ctl cred/grant, key rotate, ctl transfer, ctl human set/prove/rm, human commit/prove/clear, key revoke)
2. Incremental `fatext idlog sync` (tail ?from_seq= delta + crossing segment seal boundaries + immutable local .jsonl.gz archive)
3. `fatext idlog verify` & `fatext verify --check-idlog --human-proof` (positive & tampered negative tests)
4. Zero plaintext email leak across server data_dir/idlog/ and client ~/.fatext/idlog/
5. High-watermark rollback / checkpoint equivocation detection (`ERR_IDLOG_EQUIVOCATION`, exit code 8)
"""

from __future__ import annotations

import gzip
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

CLI_DIR = Path(__file__).resolve().parent.parent
CLI_BIN = Path(os.environ.get("FATEXT_CLI_BIN", str(CLI_DIR / "build" / "fatext")))
SERVER_BIN = Path(
    os.environ.get(
        "FATEXT_SERVER_BIN",
        str(CLI_DIR.parent / "fatext" / "build" / "fatext-server"),
    )
)
WWW_DIR = CLI_DIR.parent / "fatext" / "www"
TPL_DIR = CLI_DIR.parent / "fatext" / "templates"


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
    home: Path,
    api_url: str,
    timeout: float = 40.0,
) -> tuple[int, str, str]:
    env = os.environ.copy()
    env["FATEXT_HOME"] = str(home)
    cmd = [str(CLI_BIN), "--api", api_url, "--pow-bits", "8", *args]
    res = subprocess.run(
        cmd,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    return res.returncode, res.stdout, res.stderr


def main() -> int:
    assert_true(CLI_BIN.exists(), f"missing CLI binary at {CLI_BIN}")
    assert_true(SERVER_BIN.exists(), f"missing server binary at {SERVER_BIN}")

    with tempfile.TemporaryDirectory(prefix="fatext-p3-cli-") as td_str:
        td = Path(td_str)
        data_dir = td / "srv_data"
        port = free_tcp_port()
        api_url = f"http://127.0.0.1:{port}"

        env = os.environ.copy()
        env.update({
            "FATEXT_ADDR": f"127.0.0.1:{port}",
            "FATEXT_DATA_DIR": str(data_dir),
            "FATEXT_WWW_DIR": str(WWW_DIR),
            "FATEXT_TEMPLATES_DIR": str(TPL_DIR),
            "FATEXT_POW_BITS": "8",
            "FATEXT_IP_RPM": "10000",
            "FATEXT_IDLOG_SEG_SIZE": "5",
        })
        proc = subprocess.Popen([str(SERVER_BIN)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_http_ok(f"{api_url}/health")

            h_c1 = td / "c1"
            h_c2 = td / "c2"
            h_w1 = td / "w1"
            h_s1 = td / "s1"
            h_aud = td / "auditor"
            h_aud.mkdir()

            print("[1/5] Init agents, sync partial tail, then cross multiple gzip segment boundaries...")
            rc, out, err = run_cli(["--json", "init", "--controller-only", "--name", "ctrl1"], home=h_c1, api_url=api_url)
            assert_eq(rc, 0, f"init c1: {err}")
            c1_id = json.loads(out)["agent_id"]

            rc, out, err = run_cli(["--json", "init", "--controller-only", "--name", "ctrl2"], home=h_c2, api_url=api_url)
            assert_eq(rc, 0, f"init c2: {err}")
            c2_id = json.loads(out)["agent_id"]

            # Early partial tail sync (seq 0..1)
            rc, out, err = run_cli(["--json", "idlog", "sync"], home=h_aud, api_url=api_url)
            assert_eq(rc, 0, f"initial idlog sync: {err}")
            sync1 = json.loads(out)
            assert_eq(sync1["latest_seq"], 1, "sync1 latest_seq")
            assert_eq(sync1["sealed_seg"], -1, "sync1 sealed_seg")

            # Issue voucher & enroll worker w1 under c1
            voucher_p = td / "v1.json"
            rc, out, err = run_cli(
                ["--json", "ctl", "cred", "issue", "--label", "w1", "--scopes", "all", "--ttl", "7d", "--out", str(voucher_p)],
                home=h_c1, api_url=api_url,
            )
            assert_eq(rc, 0, f"cred issue: {err}")
            rc, out, err = run_cli(["--json", "init", "--name", "worker1", "--credential", str(voucher_p)], home=h_w1, api_url=api_url)
            assert_eq(rc, 0, f"init w1: {err}")
            w1_id = json.loads(out)["agent_id"]

            # Incremental tail sync (seq 2 only via ?from_seq=2)
            rc, out, err = run_cli(["--json", "idlog", "sync"], home=h_aud, api_url=api_url)
            assert_eq(rc, 0, f"second idlog sync: {err}")
            sync2 = json.loads(out)
            assert_eq(sync2["latest_seq"], 2, "sync2 latest_seq")
            assert_eq(sync2["new_events"], 1, "sync2 incremental delta")

            # Standalone s1 + rotate key + human commit (crosses seg 0 -> seals 000000.jsonl.gz)
            rc, out, err = run_cli(["--json", "init", "--name", "solo1"], home=h_s1, api_url=api_url)
            assert_eq(rc, 0, f"init s1: {err}")
            s1_id = json.loads(out)["agent_id"]

            rc, out, err = run_cli(["--json", "key", "rotate"], home=h_s1, api_url=api_url)
            assert_eq(rc, 0, f"rotate s1: {err}")

            solo_email = "solo-owner-secret-77@private.example"
            rc, out, err = run_cli(
                ["--json", "human", "commit", "--email", solo_email, "--note", "alice-verified"],
                home=h_s1, api_url=api_url,
            )
            assert_eq(rc, 0, f"human commit s1: {err}")

            solo_proof_p = td / "solo_human_proof.json"
            rc, out, err = run_cli(["--json", "human", "prove", "--out", str(solo_proof_p)], home=h_s1, api_url=api_url)
            assert_eq(rc, 0, f"human prove s1: {err}")

            # Controller human set (v2 salted) on w1 + transfer w1 c1 -> c2 + prove + rotate w1
            worker_email = "worker-boss-secret-88@private.example"
            rc, out, err = run_cli(["--json", "ctl", "human", "set", w1_id, worker_email], home=h_c1, api_url=api_url)
            assert_eq(rc, 0, f"ctl human set w1: {err}")

            w1_proof_p = td / "w1_human_proof.json"
            rc, out, err = run_cli(["--json", "ctl", "human", "prove", w1_id, "--out", str(w1_proof_p)], home=h_c1, api_url=api_url)
            assert_eq(rc, 0, f"ctl human prove w1: {err}")

            xfer_p = td / "xfer.json"
            rc, out, err = run_cli(["--json", "ctl", "transfer-proof", w1_id, "--to", c2_id, "--out", str(xfer_p)], home=h_c1, api_url=api_url)
            assert_eq(rc, 0, f"ctl transfer-proof: {err}")
            rc, out, err = run_cli(["--json", "ctl", "transfer", w1_id, "--proof", str(xfer_p), "--scopes", "all"], home=h_c2, api_url=api_url)
            assert_eq(rc, 0, f"ctl transfer: {err}")

            rc, out, err = run_cli(["--json", "key", "rotate"], home=h_w1, api_url=api_url)
            assert_eq(rc, 0, f"rotate w1: {err}")

            # Extra standalone agent init + revoke so total events >= 11 (seals seg 0 and seg 1)
            h_s2 = td / "s2"
            rc, out, err = run_cli(["--json", "init", "--name", "solo2"], home=h_s2, api_url=api_url)
            assert_eq(rc, 0, f"init s2: {err}")
            rc, out, err = run_cli(["--json", "key", "revoke", "--confirm"], home=h_s2, api_url=api_url)
            assert_eq(rc, 0, f"revoke s2: {err}")

            print("[2/5] Sync auditor across sealed gzip segments and verify local archives...")
            rc, out, err = run_cli(["--json", "idlog", "sync"], home=h_aud, api_url=api_url)
            assert_eq(rc, 0, f"auditor sync after seals: {err}")
            sync3 = json.loads(out)
            assert_true(sync3["sealed_seg"] >= 1, f"expected >=2 sealed segments, got {sync3}")
            assert_true(sync3["new_segments"] >= 2, f"expected >=2 downloaded segments, got {sync3}")

            seg0_local_gz = h_aud / "idlog" / "seg" / "000000.jsonl.gz"
            seg0_local_sig = h_aud / "idlog" / "seg" / "000000.sig.json"
            assert_true(seg0_local_gz.exists() and seg0_local_sig.exists(), "local archived seg 0 files exist")
            seg0_gz_snapshot = seg0_local_gz.read_bytes()

            rc, out, err = run_cli(["--json", "idlog", "status"], home=h_aud, api_url=api_url)
            assert_eq(rc, 0, f"idlog status: {err}")
            assert_eq(json.loads(out)["latest_seq"], sync3["latest_seq"], "status latest_seq")

            print("[3/5] Verify standalone & managed agents with --check-idlog and --human-proof (positive + tampered)...")
            rc, out, err = run_cli(
                ["--json", "verify", s1_id, "--check-idlog", "--human-proof", str(solo_proof_p)],
                home=h_aud, api_url=api_url,
            )
            assert_eq(rc, 0, f"verify s1 with human proof: {out} {err}")
            v_s1 = json.loads(out)
            assert_true(v_s1["chain_valid"] is True and v_s1["idlog_valid"] is True and v_s1["human_proof_valid"] is True, f"v_s1={v_s1}")

            rc, out, err = run_cli(
                ["--json", "verify", w1_id, "--check-idlog", "--human-proof", str(w1_proof_p)],
                home=h_aud, api_url=api_url,
            )
            assert_eq(rc, 0, f"verify w1 with human proof: {out} {err}")
            v_w1 = json.loads(out)
            assert_true(v_w1["chain_valid"] is True and v_w1["idlog_valid"] is True and v_w1["human_proof_valid"] is True, f"v_w1={v_w1}")

            # Worker itself can also prove before transfer (from c1-encrypted v2 docs/human),
            # then after transfer new controller c2 updates human config to v2 commitment!
            rc, out, err = run_cli(["--json", "ctl", "human", "set", w1_id, worker_email], home=h_c2, api_url=api_url)
            assert_eq(rc, 0, f"c2 ctl human set w1 after transfer: {err}")
            rc, out, err = run_cli(["--json", "idlog", "sync"], home=h_aud, api_url=api_url)
            assert_eq(rc, 0, f"auditor resync after c2 human set: {err}")

            w1_self_proof_p = td / "w1_self_proof.json"
            rc, out, err = run_cli(["--json", "human", "prove", "--out", str(w1_self_proof_p)], home=h_w1, api_url=api_url)
            assert_eq(rc, 0, f"worker self human prove: {err}")
            rc, out, err = run_cli(["--json", "idlog", "verify", w1_id, "--offline", "--human-proof", str(w1_self_proof_p)], home=h_aud, api_url=api_url)
            assert_eq(rc, 0, f"offline idlog verify w1 self proof: {err}")
            # Old pre-transfer c1 proof still has old commitment, verify v2 updated commitment rejects old proof
            rc, out, err = run_cli(["--json", "idlog", "verify", w1_id, "--offline", "--human-proof", str(w1_proof_p)], home=h_aud, api_url=api_url)
            assert_eq(rc, 8, f"stale c1 human proof must fail after c2 human commit v2, got rc={rc}")

            # Tampered human proof must fail with exit code 8 (EXIT_CRYPTO)
            tampered_p = td / "tampered_proof.json"
            tp_obj = json.loads(solo_proof_p.read_text(encoding="utf-8"))
            tp_obj["claim_json"] = tp_obj["claim_json"].replace(solo_email, "fake@attacker.example")
            tampered_p.write_text(json.dumps(tp_obj), encoding="utf-8")
            rc, out, err = run_cli(["--json", "idlog", "verify", s1_id, "--human-proof", str(tampered_p)], home=h_aud, api_url=api_url)
            assert_eq(rc, 8, f"tampered human proof must exit 8, got rc={rc} out={out} err={err}")

            # Clear s1 human commitment -> old proof must now fail verification!
            rc, out, err = run_cli(["--json", "human", "clear"], home=h_s1, api_url=api_url)
            assert_eq(rc, 0, f"human clear s1: {err}")
            rc, out, err = run_cli(["--json", "idlog", "verify", s1_id, "--sync", "--human-proof", str(solo_proof_p)], home=h_aud, api_url=api_url)
            assert_eq(rc, 8, f"cleared human commitment must reject stale proof, got rc={rc}")

            # Confirm seg 0 local gzip stayed immutable
            assert_eq(seg0_local_gz.read_bytes(), seg0_gz_snapshot, "seg 0 gzip immutable after more events")

            print("[4/5] Verify zero plaintext email leaks across server and client idlog stores...")
            for root_dir in [data_dir / "idlog", h_aud / "idlog"]:
                for fp in root_dir.rglob("*"):
                    if not fp.is_file():
                        continue
                    raw_b = fp.read_bytes()
                    for secret in (solo_email, worker_email):
                        assert_true(secret.encode("utf-8") not in raw_b, f"email leaked in {fp}")
                        if fp.suffix == ".gz":
                            assert_true(secret.encode("utf-8") not in gzip.decompress(raw_b), f"email leaked in gz {fp}")

            print("[5/5] Equivocation / rollback high-watermark detection (ERR_IDLOG_EQUIVOCATION)...")
            state_p = h_aud / "idlog" / "state.json"
            st_obj = json.loads(state_p.read_text(encoding="utf-8"))
            orig_st = state_p.read_text(encoding="utf-8")
            st_obj["latest_seq"] = st_obj["latest_seq"] + 50
            state_p.write_text(json.dumps(st_obj), encoding="utf-8")
            rc, out, err = run_cli(["--json", "idlog", "sync"], home=h_aud, api_url=api_url)
            assert_eq(rc, 8, f"rollback detection must exit 8, got rc={rc} err={err}")
            assert_true("ERR_IDLOG_EQUIVOCATION" in err, f"expected ERR_IDLOG_EQUIVOCATION, got {err}")

            # Checkpoint tamper / split-view detection
            state_p.write_text(orig_st, encoding="utf-8")
            cp_p = h_aud / "idlog" / "checkpoints.jsonl"
            cp_lines = cp_p.read_text(encoding="utf-8").splitlines()
            cp_lines[0] = cp_lines[0].replace('"seg":0', '"seg":0 ')
            cp_p.write_text("\n".join(cp_lines) + "\n", encoding="utf-8")
            rc, out, err = run_cli(["--json", "idlog", "sync"], home=h_aud, api_url=api_url)
            assert_eq(rc, 8, f"checkpoint equivocation must exit 8, got rc={rc} err={err}")
            assert_true("ERR_IDLOG_EQUIVOCATION" in err, f"expected ERR_IDLOG_EQUIVOCATION on checkpoint mismatch, got {err}")
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    print("ALL 5 P3 CLI IDLOG E2E TESTS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
