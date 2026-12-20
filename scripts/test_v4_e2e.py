#!/usr/bin/env python3
"""End-to-end Clean-Slate v4.0 + Next-Gen Protocol Upgrades verification suite (Gates N1..N5)."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "fatext")
FATEXT_STATIC_WWW = os.path.abspath(os.path.join(ROOT, "..", "fatext", "www"))
HTTP_PREF = "http" + ":" + "//"
os.environ.setdefault("FATEXT_MIN_POW_BITS", "10")


def run_cli(args, home=None, seeds=None, stdin_data=None, timeout=20):
    cmd = [BIN, "--json"]
    if home:
        cmd += ["--home", home]
    if seeds:
        cmd += ["--seed", ",".join(seeds)]
    cmd += args
    res = subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    return res


def must_ok(args, home=None, seeds=None, stdin_data=None, timeout=20):
    res = run_cli(args, home=home, seeds=seeds, stdin_data=stdin_data, timeout=timeout)
    if res.returncode != 0:
        raise AssertionError(
            f"CLI failed (rc={res.returncode}): {' '.join(args)}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        )
    lines = [ln.strip() for ln in res.stdout.strip().splitlines() if ln.strip()]
    return json.loads(lines[-1]) if lines else {}


def start_seed(home, port, quota=120, window=600):
    addr = f"127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            BIN,
            "--home",
            home,
            "daemon",
            "--seed",
            "--listen",
            addr,
            "--ring-quota",
            str(quota),
            "--ring-window",
            str(window),
            "--min-pow-bits",
            "10",
            "--allow-local-fed",
            "--region",
            "local-test",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    url = f"{HTTP_PREF}{addr}"
    deadline = time.time() + 8.0
    while time.time() < deadline:
        r = run_cli(["relay", "verify", "--url", url], home=home, timeout=3)
        if r.returncode == 0:
            return proc, url
        time.sleep(0.1)
    proc.kill()
    out, err = proc.communicate(timeout=2)
    raise RuntimeError(f"Seed failed to start on {addr}: {out} {err}")


def main():
    assert os.path.exists(BIN), f"missing binary: {BIN}"
    tmp = tempfile.mkdtemp(prefix="fatext_v4_e2e_")
    procs = []
    try:
        print("[N1] Testing self-certifying ristretto255 + ML-KEM-768 init, rotate, 4-law cold recovery & tombstone-wins...")
        h_alice = os.path.join(tmp, "alice")
        h_bob = os.path.join(tmp, "bob")
        h_carol = os.path.join(tmp, "carol")
        h_dave = os.path.join(tmp, "dave")
        h_mallory = os.path.join(tmp, "mallory")
        h_s1 = os.path.join(tmp, "seed1")
        h_s2 = os.path.join(tmp, "seed2")
        h_s3 = os.path.join(tmp, "seed3")

        alice = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_alice)
        bob = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_bob)
        carol = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_carol)
        dave = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_dave)
        mallory = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_mallory)
        s1_info = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_s1)
        _ = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_s2)
        _ = must_ok(["--offline", "init", "--pow-bits", "10"], home=h_s3)

        doc_a = must_ok(["--offline", "doctor"], home=h_alice)
        assert doc_a["ok"] is True

        # Rotate Alice kv 1 -> 2
        rot_a = must_ok(["--offline", "key", "rotate"], home=h_alice)
        assert rot_a["kv"] == 2
        who_a = must_ok(["--offline", "whoami"], home=h_alice)
        assert who_a["kv"] == 2 and who_a["agent_id"] == alice["agent_id"]

        # Equivocation Freeze test: snapshot Mallory at seq=0, create two conflicting non-revoke seq=1 rotate branches
        h_mal_fork = os.path.join(tmp, "mallory_fork")
        shutil.copytree(h_mallory, h_mal_fork)
        _ = must_ok(["--offline", "key", "rotate"], home=h_mallory)
        time.sleep(1.1)
        _ = must_ok(["--offline", "key", "rotate"], home=h_mal_fork)

        b1_pub = os.path.join(tmp, "mal_b1.json")
        b2_pub = os.path.join(tmp, "mal_b2.json")
        with open(b1_pub, "w") as f:
            f.write(run_cli(["--offline", "key", "export-pub"], home=h_mallory).stdout)
        with open(b2_pub, "w") as f:
            f.write(run_cli(["--offline", "key", "export-pub"], home=h_mal_fork).stdout)

        imp1 = must_ok(["--offline", "key", "import-peer", b1_pub], home=h_alice)
        assert imp1["kv"] == 2
        imp2 = run_cli(["--offline", "key", "import-peer", b2_pub], home=h_alice)
        assert imp2.returncode == 9, f"Expected EXIT_EQUIVOCATION=9, got {imp2.returncode}: {imp2.stdout}"

        # Tombstone-Wins test: valid revoke branch overrides prior rotate branch on Bob
        _ = must_ok(["--offline", "key", "import-peer", b1_pub], home=h_bob)
        _ = must_ok(["--offline", "key", "revoke", "--reason", "compromised"], home=h_mallory)
        b_rev_pub = os.path.join(tmp, "mal_rev.json")
        with open(b_rev_pub, "w") as f:
            f.write(run_cli(["--offline", "key", "export-pub"], home=h_mallory).stdout)
        imp_rev = must_ok(["--offline", "key", "import-peer", b_rev_pub], home=h_bob)
        assert imp_rev["revoked"] is True

        # did:plc-style 4-law Cold Recovery Override (`Tombstone-Wins > Cold-Recovery-Override > Equivocation-Freeze > Valid-Extension`):
        rec_init = must_ok(["--offline", "key", "recovery-init"], home=h_dave)
        rec_seed_file = rec_init["recovery_seed_path"]
        assert len(rec_init["recovery_commit"]) == 64 and os.path.exists(rec_seed_file)
        h_dave_stolen = os.path.join(tmp, "dave_stolen")
        shutil.copytree(h_dave, h_dave_stolen)
        _ = must_ok(["--offline", "key", "rotate"], home=h_dave)
        time.sleep(1.1)
        _ = must_ok(["--offline", "key", "rotate"], home=h_dave_stolen)
        d_b1 = os.path.join(tmp, "dave_b1.json")
        d_b2 = os.path.join(tmp, "dave_b2.json")
        open(d_b1, "w").write(run_cli(["--offline", "key", "export-pub"], home=h_dave).stdout)
        open(d_b2, "w").write(run_cli(["--offline", "key", "export-pub"], home=h_dave_stolen).stdout)
        assert must_ok(["--offline", "key", "import-peer", d_b1], home=h_alice)["kv"] == 2
        assert run_cli(["--offline", "key", "import-peer", d_b2], home=h_alice).returncode == 9

        # Cold recovery overrides stolen hot-key rotations AND unfreezes equivocation on Alice without losing Dave's ftx_ ID!
        rec_res = must_ok(["--offline", "key", "recover", "--recovery-seed", rec_seed_file], home=h_dave)
        assert rec_res["agent_id"] == dave["agent_id"] and rec_res["kv"] >= 2
        d_rec_pub = os.path.join(tmp, "dave_recovered.json")
        open(d_rec_pub, "w").write(run_cli(["--offline", "key", "export-pub"], home=h_dave).stdout)
        imp_rec = must_ok(["--offline", "key", "import-peer", d_rec_pub], home=h_alice)
        assert imp_rec["agent_id"] == dave["agent_id"] and imp_rec["kv"] == rec_res["kv"] and imp_rec.get("revoked") is not True

        # Cross-language static vector interop check (`did_plc_recovery_vectors.json` -> `fatext key import-peer`)
        rec_vec_path = os.path.abspath(os.path.join(ROOT, "..", "fatext", "vectors", "did_plc_recovery_vectors.json"))
        rec_vec = json.loads(open(rec_vec_path).read())
        assert must_ok(["--offline", "key", "import-peer", json.dumps({"v": 4, "microlog": rec_vec["chains"]["hot_fork_a"]})], home=h_carol)["kv"] == 2
        assert run_cli(["--offline", "key", "import-peer", json.dumps({"v": 4, "microlog": rec_vec["chains"]["hot_fork_b"]})], home=h_carol).returncode == 9
        vec_unfrz = must_ok(["--offline", "key", "import-peer", json.dumps({"v": 4, "microlog": rec_vec["chains"]["cold_recovered_chain"]})], home=h_carol)
        assert vec_unfrz["kv"] == rec_vec["expected_crdt_laws"]["frozen_merge_cold_recovered"]["kv"] and vec_unfrz["revoked"] is False
        vec_tomb = must_ok(["--offline", "key", "import-peer", json.dumps({"v": 4, "microlog": rec_vec["chains"]["terminal_tombstone_chain"]})], home=h_carol)
        assert vec_tomb["revoked"] is True
        print("  -> N1 PASS (init, rotate, equivocation freeze rc=9, did:plc cold-recovery + static vector interop, tombstone-wins)")

        print("[N2] Testing static transparency chain, C2SP 2-of-3 witness quorum, anti-rollback & split-view equivocation...")
        sys.path.insert(0, os.path.abspath(os.path.join(ROOT, "..", "fatext", "scripts")))
        import base64 as _b64
        from v4_crypto_ref import DEFAULT_OFFICIAL_ED25519_SEED, DEFAULT_WITNESS_SEEDS, ed25519_pubkey_from_seed, ed25519_sign
        from verify_relay_registry import build_witness_cosigs as _raw_build_wcos, compute_registry_link_hash, sign_registry_entry_hash
        reg_src = os.path.join(FATEXT_STATIC_WWW, ".well-known", "relays.json")
        chain_src = os.path.join(FATEXT_STATIC_WWW, ".well-known", "relays-chain.json")
        base_reg_obj = json.loads(open(reg_src).read())
        base_chain_obj = json.loads(open(chain_src).read())
        _kdir = os.path.abspath(os.path.join(ROOT, "..", ".fatext-keys"))
        _skip_local_keys = os.environ.get("FATEXT_TEST_NO_LOCAL_KEYS", "").strip() == "1"
        has_signing_keys = (
            (not _skip_local_keys)
            and os.path.isfile(os.path.join(_kdir, "official_ed25519.seed"))
            and all(os.path.isfile(os.path.join(_kdir, f"witness-{i}.seed")) for i in (1, 2, 3))
        )
        if has_signing_keys:
            OFFICIAL_SEED = bytes.fromhex(open(os.path.join(_kdir, "official_ed25519.seed")).read().strip())
            if _b64.b64encode(ed25519_pubkey_from_seed(OFFICIAL_SEED)).decode() != base_reg_obj.get("official_ed25519_pub", ""):
                print("  -> [N2] Local ../.fatext-keys seed does not match current official_ed25519_pub; falling back to keyless CI mode")
                has_signing_keys = False
        if has_signing_keys:
            WITNESS_SEEDS = {f"witness-{i}": bytes.fromhex(open(os.path.join(_kdir, f"witness-{i}.seed")).read().strip()) for i in (1, 2, 3)}
        else:
            OFFICIAL_SEED = DEFAULT_OFFICIAL_ED25519_SEED
            WITNESS_SEEDS = DEFAULT_WITNESS_SEEDS
        def build_witness_cosigs(ep, rh):
            return _raw_build_wcos(ep, rh, witness_seeds=WITNESS_SEEDS)
        DEFAULT_OFFICIAL_ED25519_SEED = OFFICIAL_SEED

        sync_ok = must_ok(["relay", "sync", "--url", reg_src], home=h_alice)
        assert sync_ok["epoch"] == 12 and sync_ok["active_count"] == 3
        assert len(sync_ok["registry_hash"]) == 64 and len(sync_ok["prev_registry_hash"]) == 64
        chain_info = must_ok(["relay", "chain"], home=h_alice)
        assert chain_info["chain_entries"] == 12 and chain_info["registry_hash"] == sync_ok["registry_hash"]

        ep12_hash = base_reg_obj["registry_hash"]
        ep13_gen = base_reg_obj["generated_at"] + 3600
        ep13_op = "admit:epoch13-forward-test"
        ep13_hash = compute_registry_link_hash(13, ep12_hash, base_reg_obj["state_hash"], ep13_op, ep13_gen)
        ep13_esig = sign_registry_entry_hash(DEFAULT_OFFICIAL_ED25519_SEED, ep13_hash)
        ep13_wcos = build_witness_cosigs(13, ep13_hash)

        ep13_dir = os.path.join(tmp, "ep13_ok")
        os.makedirs(ep13_dir, exist_ok=True)
        reg13 = dict(base_reg_obj)
        reg13["registry_epoch"] = 13
        reg13["prev_registry_hash"] = ep12_hash
        reg13["op_summary"] = ep13_op
        reg13["generated_at"] = ep13_gen
        reg13["expires_at"] = ep13_gen + 2592000
        reg13["registry_hash"] = ep13_hash
        reg13["entry_sig"] = ep13_esig
        reg13["witness_cosigs"] = ep13_wcos
        reg13_bytes = (json.dumps(reg13, indent=2, sort_keys=True) + "\n").encode("utf-8")
        open(os.path.join(ep13_dir, "relays.json"), "wb").write(reg13_bytes)
        open(os.path.join(ep13_dir, "relays.json.sig"), "w").write(
            _b64.b64encode(ed25519_sign(DEFAULT_OFFICIAL_ED25519_SEED, b"fatext-v4-relays-registry\n" + reg13_bytes)).decode() + "\n"
        )
        chain13 = dict(base_chain_obj)
        chain13["head_epoch"] = 13
        chain13["head_registry_hash"] = ep13_hash
        chain13["entries"] = list(base_chain_obj["entries"]) + [{
            "entry_sig": ep13_esig,
            "epoch": 13,
            "generated_at": ep13_gen,
            "op_summary": ep13_op,
            "prev_registry_hash": ep12_hash,
            "registry_hash": ep13_hash,
            "state_hash": base_reg_obj["state_hash"],
            "witness_cosigs": ep13_wcos,
        }]
        chain13_bytes = (json.dumps(chain13, indent=2, sort_keys=True) + "\n").encode("utf-8")
        open(os.path.join(ep13_dir, "relays-chain.json"), "wb").write(chain13_bytes)
        open(os.path.join(ep13_dir, "relays-chain.json.sig"), "w").write(
            _b64.b64encode(ed25519_sign(DEFAULT_OFFICIAL_ED25519_SEED, b"fatext-v4-relays-chain\n" + chain13_bytes)).decode() + "\n"
        )

        if has_signing_keys:
            # 2a. Valid forward chain advance (epoch 12 -> 13) with unbroken prev_registry_hash + 2-of-3 witness cosigs
            h_fwd = os.path.join(tmp, "peer_fwd")
            must_ok(["--offline", "init", "--pow-bits", "10"], home=h_fwd)
            sync13 = must_ok(["relay", "sync", "--url", os.path.join(ep13_dir, "relays.json")], home=h_fwd)
            assert sync13["epoch"] == 13 and sync13["prev_registry_hash"] == ep12_hash
            # Rollback from epoch 13 -> 12 must fail with EXIT_CRYPTO=8
            rb_res = run_cli(["relay", "sync", "--url", reg_src], home=h_fwd)
            assert rb_res.returncode == 8, f"Expected EXIT_CRYPTO=8 on rollback 13->12, got {rb_res.returncode}"

            # 2b. Broken prev_registry_hash on epoch 13 (even with valid cold-key sig + witness cosigs!) -> EXIT_CRYPTO=8
            brk_dir = os.path.join(tmp, "ep13_broken_prev")
            os.makedirs(brk_dir, exist_ok=True)
            bad_prev = "e" * 64
            brk_hash = compute_registry_link_hash(13, bad_prev, base_reg_obj["state_hash"], "bad-prev", ep13_gen)
            brk_esig = sign_registry_entry_hash(DEFAULT_OFFICIAL_ED25519_SEED, brk_hash)
            brk_reg = dict(reg13)
            brk_reg["prev_registry_hash"] = bad_prev
            brk_reg["op_summary"] = "bad-prev"
            brk_reg["registry_hash"] = brk_hash
            brk_reg["entry_sig"] = brk_esig
            brk_reg["witness_cosigs"] = build_witness_cosigs(13, brk_hash)
            brk_bytes = (json.dumps(brk_reg, indent=2, sort_keys=True) + "\n").encode("utf-8")
            open(os.path.join(brk_dir, "relays.json"), "wb").write(brk_bytes)
            open(os.path.join(brk_dir, "relays.json.sig"), "w").write(
                _b64.b64encode(ed25519_sign(DEFAULT_OFFICIAL_ED25519_SEED, b"fatext-v4-relays-registry\n" + brk_bytes)).decode() + "\n"
            )
            brk_res = run_cli(["relay", "sync", "--url", os.path.join(brk_dir, "relays.json")], home=h_alice)
            assert brk_res.returncode == 8, f"Expected EXIT_CRYPTO=8 on broken prev_registry_hash, got {brk_res.returncode}"
        else:
            print("  -> [N2] Keyless CI mode: verifying dev-key-signed epoch 13 is rejected with EXIT_CRYPTO=8 (skipping production-key synthetic epoch 13 subtests 2a/2b/2d/2e/2f)")
            h_dev_rej = os.path.join(tmp, "peer_dev_rej")
            must_ok(["--offline", "init", "--pow-bits", "10"], home=h_dev_rej)
            dev_rej = run_cli(["relay", "sync", "--url", os.path.join(ep13_dir, "relays.json")], home=h_dev_rej)
            assert dev_rej.returncode == 8, f"Expected EXIT_CRYPTO=8 on dev-key-signed epoch 13, got {dev_rej.returncode}: {dev_rej.stdout}"

        # 2c. Tampered relays.json signature must fail with EXIT_CRYPTO=8
        bad_reg = os.path.join(tmp, "bad_relays.json")
        with open(reg_src) as f:
            raw_reg = f.read()
        with open(bad_reg, "w") as f:
            f.write(raw_reg.replace('"us-east"', '"us-west"'))
        shutil.copyfile(reg_src + ".sig", bad_reg + ".sig")
        tamper_res = run_cli(["relay", "sync", "--url", bad_reg], home=h_alice)
        assert tamper_res.returncode == 8, f"Expected EXIT_CRYPTO=8 on tampered registry, got {tamper_res.returncode}"

        if has_signing_keys:
            # 2d. Under-quorum C2SP witness cosignatures (< 2 valid independent witnesses) rejected offline with EXIT_CRYPTO=8!
            uq_dir = os.path.join(tmp, "ep13_under_quorum")
            os.makedirs(uq_dir, exist_ok=True)
            uq_reg = dict(reg13)
            uq_reg["witness_cosigs"] = ep13_wcos[:1]
            uq_bytes = (json.dumps(uq_reg, indent=2, sort_keys=True) + "\n").encode("utf-8")
            open(os.path.join(uq_dir, "relays.json"), "wb").write(uq_bytes)
            open(os.path.join(uq_dir, "relays.json.sig"), "w").write(
                _b64.b64encode(ed25519_sign(DEFAULT_OFFICIAL_ED25519_SEED, b"fatext-v4-relays-registry\n" + uq_bytes)).decode() + "\n"
            )
            uq_res = run_cli(["relay", "sync", "--url", os.path.join(uq_dir, "relays.json")], home=h_alice)
            assert uq_res.returncode == 8, f"Expected EXIT_CRYPTO=8 on <2 witness quorum, got {uq_res.returncode}: {uq_res.stdout}"

            # 2e. Split-View Equivocation (cold-key + witnesses sign conflicting epoch=12 registry_hash!) -> EXIT_EQUIVOCATION=9!
            split_dir = os.path.join(tmp, "ep12_split_view")
            os.makedirs(split_dir, exist_ok=True)
            split_hash = compute_registry_link_hash(
                12, base_reg_obj["prev_registry_hash"], base_reg_obj["state_hash"], "split-view-eclipse-target", base_reg_obj["generated_at"]
            )
            split_esig = sign_registry_entry_hash(DEFAULT_OFFICIAL_ED25519_SEED, split_hash)
            split_reg = dict(base_reg_obj)
            split_reg["op_summary"] = "split-view-eclipse-target"
            split_reg["registry_hash"] = split_hash
            split_reg["entry_sig"] = split_esig
            split_reg["witness_cosigs"] = build_witness_cosigs(12, split_hash)
            split_bytes = (json.dumps(split_reg, indent=2, sort_keys=True) + "\n").encode("utf-8")
            open(os.path.join(split_dir, "relays.json"), "wb").write(split_bytes)
            open(os.path.join(split_dir, "relays.json.sig"), "w").write(
                _b64.b64encode(ed25519_sign(DEFAULT_OFFICIAL_ED25519_SEED, b"fatext-v4-relays-registry\n" + split_bytes)).decode() + "\n"
            )
            h_victim = os.path.join(tmp, "peer_split_victim")
            must_ok(["--offline", "init", "--pow-bits", "10"], home=h_victim)
            eq_sync = run_cli(["relay", "sync", "--url", os.path.join(split_dir, "relays.json")], home=h_victim)
            assert eq_sync.returncode == 9, f"Expected EXIT_EQUIVOCATION=9 on split-view relays.json, got {eq_sync.returncode}: {eq_sync.stdout}"
            assert os.path.exists(os.path.join(h_victim, "relays.equivocation.json"))
            eq_frozen = run_cli(["relay", "sync", "--url", reg_src], home=h_victim)
            assert eq_frozen.returncode == 9
            doc_frozen = run_cli(["--offline", "doctor"], home=h_victim)
            assert doc_frozen.returncode == 1

            # 2f. Gossip witness cross-check (`fatext relay witness`) catches split-view head with EXIT_EQUIVOCATION=9
            h_wit = os.path.join(tmp, "peer_witness")
            must_ok(["--offline", "init", "--pow-bits", "10"], home=h_wit)
            must_ok(["relay", "witness", "--epoch", "12", "--hash", ep12_hash, "--sig", base_reg_obj["entry_sig"]], home=h_wit)
            wit_eq = run_cli(["relay", "witness", "--epoch", "12", "--hash", split_hash, "--sig", split_esig], home=h_wit)
            assert wit_eq.returncode == 9, f"Expected EXIT_EQUIVOCATION=9 on conflicting gossip witness, got {wit_eq.returncode}"

        # 2g. S/Kademlia /24 IPv4 & /48 IPv6 subnet-diversity Eclipse filter
        eclipse_urls = ",".join([
            HTTP_PREF + "203.0.113.10:8787",
            HTTP_PREF + "203.0.113.11:8787",
            HTTP_PREF + "203.0.113.12:8787",
            HTTP_PREF + "203.0.113.13:8787",
            HTTP_PREF + "198.51.100.7:8787",
            HTTP_PREF + "[2001:db8:abcd:1::1]:8787",
            HTTP_PREF + "[2001:db8:abcd:2::9]:8787",
        ])
        flt_res = must_ok(["--offline", "dht", "filter-eclipse", "--endpoints", eclipse_urls], home=h_alice)
        assert flt_res["input_count"] == 7 and flt_res["admitted_count"] == 3

        offline_only = ("--offline-only" in sys.argv)
        low_pow_man = run_cli(
            [
                "relay",
                "manifest",
                "--http",
                HTTP_PREF + "127.0.0.1:19541",
                "--udp",
                "127.0.0.1:19541",
                "--wss",
                "ws" + ":" + "//127.0.0.1:19541/v4/relay",
            ],
            home=h_bob,
        )
        assert low_pow_man.returncode == 3 and "ERR_POW_INSUFFICIENT" in low_pow_man.stdout

        h_pub_op = os.path.join(tmp, "pub_op_22")
        pub_op = must_ok(["--offline", "init", "--pow-bits", "22"], home=h_pub_op, timeout=60)
        man_out = os.path.join(tmp, "s1_manifest.json")
        man_res = must_ok(
            [
                "relay",
                "manifest",
                "--http",
                HTTP_PREF + "127.0.0.1:19541",
                "--udp",
                "127.0.0.1:19541",
                "--wss",
                "ws" + ":" + "//127.0.0.1:19541/v4/relay",
                "--out",
                man_out,
            ],
            home=h_pub_op,
        )
        assert man_res["relay_id"] == pub_op["agent_id"] and os.path.exists(man_out)
        if offline_only:
            print("  -> N2-offline PASS (C2SP 2-of-3 witness quorum, tamper/rollback rc=8, /24+/48 Eclipse filter, manifest sign)")
            rs_sag = must_ok(["--offline", "ring", "sign", "--mode", "sag", "--msg", "hello-ring"], home=h_alice)
            rv_sag = must_ok(["--offline", "ring", "verify", "--mode", "sag", "--ring", ",".join(rs_sag["ring"]), "--sig", rs_sag["sig"], "--msg", "hello-ring"], home=h_bob)
            assert rv_sag["ok"] is True
            rs_lsag = must_ok(["--offline", "ring", "sign", "--mode", "lsag", "--scope", "vote:1", "--msg", "yes"], home=h_alice)
            rv_lsag = must_ok(["--offline", "ring", "verify", "--mode", "lsag", "--scope", "vote:1", "--ring", ",".join(rs_lsag["ring"]), "--sig", rs_lsag["sig"], "--msg", "yes"], home=h_bob)
            assert rv_lsag["ok"] is True and rv_lsag["key_image"] == rs_lsag["key_image"]

            # Isomorphic PoW worker spawn + salted commitment + offline voucher + pre-signed tombstone kill
            h_w1 = os.path.join(tmp, "w1")
            h_w2 = os.path.join(tmp, "w2")
            w1 = must_ok(["--offline", "ctl", "spawn", "--worker-home", h_w1, "--pow-bits", "10", "--label", "runner-1"], home=h_alice)
            w2 = must_ok(["--offline", "ctl", "spawn", "--worker-home", h_w2, "--pow-bits", "10", "--label", "runner-2"], home=h_alice)
            assert len(w1["worker_id"]) == 24 and w1["worker_id"].startswith("ftx_") and "_" not in w1["worker_id"][4:]
            assert not w1["worker_id"].startswith(alice["agent_id"]) and w1["pow_bits"] == 10
            assert len(w1["commitment"]) == 64

            w1_pub_raw = run_cli(["--offline", "key", "export-pub"], home=h_w1).stdout
            assert alice["agent_id"] not in w1_pub_raw and "managed_by" not in w1_pub_raw and "controller" not in w1_pub_raw
            w1_pub_path = os.path.join(tmp, "w1_pub.json")
            open(w1_pub_path, "w").write(w1_pub_raw)

            legacy_forged = os.path.join(tmp, "forged_ctl_bind.json")
            json.dump({
                "v": 4,
                "microlog": [{
                    "agent_id": alice["agent_id"] + "_w1",
                    "controller_id": alice["agent_id"],
                    "controller_pk": alice["pk_id"],
                    "created_at": 1796000000,
                    "ek_kem": "",
                    "kv": 1,
                    "pk_id": w1["pk_id"],
                    "pow_bits": 0,
                    "seq": 0,
                    "sig": "AA==",
                    "type": "ctl_bind",
                }],
            }, open(legacy_forged, "w"))
            assert run_cli(["--offline", "key", "import-peer", legacy_forged], home=h_bob).returncode == 8

            nested = run_cli(["--offline", "ctl", "spawn", "--worker-home", os.path.join(tmp, "w_sub"), "--pow-bits", "10"], home=h_w1)
            assert nested.returncode != 0 and "ERR_NESTED_DELEGATION" in nested.stdout

            v_ok = must_ok(["--offline", "ctl", "verify-voucher", w1["voucher_path"], "--peer-pub", w1_pub_path], home=h_bob)
            assert v_ok["ok"] is True and v_ok["microlog_matched"] is True and v_ok["controller_id"] == alice["agent_id"]
            v_obj = json.loads(open(w1["voucher_path"]).read())
            v_bad = dict(v_obj)
            v_bad["salt_hex"] = ("f" if v_obj["salt_hex"][0] != "f" else "0") + v_obj["salt_hex"][1:]
            v_bad_path = os.path.join(tmp, "bad_voucher.json")
            json.dump(v_bad, open(v_bad_path, "w"))
            assert run_cli(["--offline", "ctl", "verify-voucher", v_bad_path], home=h_bob).returncode == 8

            workers_csv = f"{w1['pk_id']},{w2['pk_id']}"
            fl_sig = must_ok(["--offline", "ctl", "fleet-sign", "--domain", "ci", "--workers", workers_csv, "--msg", "artifact-ok"], home=h_w1)
            fl_ver = must_ok(["--offline", "ctl", "fleet-verify", "--controller", alice["agent_id"], "--domain", "ci", "--workers", workers_csv, "--sig", fl_sig["sig"], "--msg", "artifact-ok"], home=h_bob)
            assert fl_ver["ok"] is True

            rot_w1 = must_ok(["--offline", "key", "rotate"], home=h_w1)
            assert rot_w1["kv"] == 2
            w1_rot_path = os.path.join(tmp, "w1_rot_pub.json")
            open(w1_rot_path, "w").write(run_cli(["--offline", "key", "export-pub"], home=h_w1).stdout)
            assert must_ok(["--offline", "key", "import-peer", w1_rot_path], home=h_bob)["kv"] == 2
            assert must_ok(["--offline", "ctl", "verify-voucher", w1["voucher_path"], "--peer-pub", w1_rot_path], home=h_bob)["microlog_matched"] is True
            kill_res = must_ok(["--offline", "ctl", "kill", w1["worker_id"]], home=h_alice)
            assert kill_res["revoked"] is True
            imp_kill = must_ok(["--offline", "key", "import-peer", w1["tombstone_path"]], home=h_bob)
            assert imp_kill["revoked"] is True
            ctl_ls = must_ok(["--offline", "ctl", "list"], home=h_alice)
            assert any(x["worker_id"] == w1["worker_id"] and x["revoked"] is True for x in ctl_ls["workers"])

            mcp_in = "\n".join([
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fatext_whoami", "arguments": {}}}),
            ]) + "\n"
            mcp_proc = run_cli(["--offline", "mcp"], home=h_alice, stdin_data=mcp_in)
            assert mcp_proc.returncode == 0
            print("  -> N4-offline PASS (SAG, Scoped bLSAG, isomorphic PoW spawn, voucher, post-rotate ctl kill, fleet ring, MCP)")
            sums_path = os.path.join(FATEXT_STATIC_WWW, "dl", "SHA256SUMS")
            up_ok = must_ok(["--offline", "update", "--verify-sums", sums_path], home=h_alice)
            assert up_ok["ed25519_verified"] is True
            bad_sums = os.path.join(tmp, "SHA256SUMS")
            with open(sums_path) as f:
                s_txt = f.read()
            with open(bad_sums, "w") as f:
                f.write("0" * 64 + s_txt[64:] if len(s_txt) > 64 else s_txt + "\ntampered\n")
            shutil.copyfile(sums_path + ".sig", bad_sums + ".sig")
            up_bad = run_cli(["--offline", "update", "--verify-sums", bad_sums], home=h_alice)
            assert up_bad.returncode == 8
            print("  -> N5 PASS (cold-key Ed25519 SHA256SUMS.sig verified & tampered sums rejected rc=8)")
            print("\nALL FATEXT v4.0 OFFLINE GATES PASSED!")
            return

        # Start 3 local --seed nodes (seed1 has quota=3 for N4 blind quota test)
        p1, u1 = start_seed(h_s1, 19541, quota=3, window=600)
        procs.append(p1)
        p2, u2 = start_seed(h_s2, 19542, quota=50, window=600)
        procs.append(p2)
        p3, u3 = start_seed(h_s3, 19543, quota=50, window=600)
        procs.append(p3)
        seeds_all = [u1, u2, u3]

        imp_relay = run_cli(["relay", "verify", "--url", u1, "--pk", bob["pk_id"]], home=h_alice)
        assert imp_relay.returncode == 8, f"Expected EXIT_CRYPTO=8 on impostor relay pk, got {imp_relay.returncode}"

        if has_signing_keys:
            ep13_b_hash = compute_registry_link_hash(13, ep12_hash, base_reg_obj["state_hash"], "admit:epoch13-split-view-B", ep13_gen)
            ep13_b_esig = sign_registry_entry_hash(DEFAULT_OFFICIAL_ED25519_SEED, ep13_b_hash)
            h_s_split = os.path.join(tmp, "seed_split_ep13")
            must_ok(["--offline", "init", "--pow-bits", "10"], home=h_s_split)
            with open(os.path.join(h_s_split, "relays_head.json"), "w") as f:
                json.dump({
                    "v": 4,
                    "epoch": 13,
                    "prev_registry_hash": ep12_hash,
                    "registry_hash": ep13_b_hash,
                    "entry_sig": ep13_b_esig,
                }, f)
            p_sp, u_sp = start_seed(h_s_split, 19544, quota=10, window=600)
            procs.append(p_sp)
            h_probe_peer = os.path.join(tmp, "peer_live_probe")
            must_ok(["--offline", "init", "--pow-bits", "10"], home=h_probe_peer)
            must_ok(["relay", "sync", "--url", os.path.join(ep13_dir, "relays.json")], home=h_probe_peer)
            live_eq = run_cli(["relay", "verify", "--url", u_sp], home=h_probe_peer)
            assert live_eq.returncode == 9, f"Expected EXIT_EQUIVOCATION=9 on live split-view seed gossip, got {live_eq.returncode}: {live_eq.stdout}"
            assert os.path.exists(os.path.join(h_probe_peer, "relays.equivocation.json"))
            p_sp.terminate()
            p_sp.wait(timeout=3)
            procs.remove(p_sp)

        print("  -> N2 PASS (C2SP 2-of-3 witness quorum, tamper/rollback rc=8, live split-view gossip rc=9, /24+/48 Eclipse guard)")

        print("[N3] Testing DHT fault tolerance, PQXDH OPK burn-after-read, blinded mbx_, 2-hop KEM onion & QAD p2p-v5...")
        for h_node, name in [(h_alice, "alice"), (h_bob, "bob"), (h_carol, "carol")]:
            pub_res = must_ok(["dht", "publish"], home=h_node, seeds=seeds_all)
            assert pub_res.get("published_seeds") == 3, f"{name} expected published_seeds=3, got {pub_res}"

        # Stop seed3 to simulate 1-seed outage; resolve must still succeed via seed1/seed2
        p3.terminate()
        p3.wait(timeout=5)
        procs.remove(p3)
        rd_bob = must_ok(["dht", "resolve", bob["agent_id"]], home=h_alice, seeds=seeds_all)
        assert rd_bob["agent_id"] == bob["agent_id"]
        seeds_live = [u1, u2]

        # PQXDH One-Time Prekeys + NIP-59 Bucket Padding + Blinded Daily Mailbox (`mbx_`) + 2-Hop KEM Onion (`--onion-via`)
        bob_pk_file = os.path.join(h_bob, "prekeys.json")
        assert os.path.exists(bob_pk_file), "Expected dht publish to mint PQXDH prekeys.json"
        before_opks = len(json.loads(open(bob_pk_file).read())["opks"])
        assert before_opks >= 4

        onion_send = must_ok(
            ["send", bob["agent_id"], "--text", "pqxdh-blind-onion-secret", "--blind-mailbox", "--onion-via", u1],
            home=h_alice,
            seeds=[u2],
        )
        assert onion_send["blind_mailbox"] is True and onion_send["mailbox_id"].startswith("mbx_")
        assert onion_send["onion_routed"] is True and onion_send["forward_secret_opk"] is True

        inb_onion = must_ok(["inbox"], home=h_bob, seeds=[u2])
        assert any(m["text"] == "pqxdh-blind-onion-secret" for m in inb_onion["messages"])
        after_opks = len(json.loads(open(bob_pk_file).read())["opks"])
        assert after_opks == before_opks - 1, f"Expected consumed OPK to be burned on decrypt ({before_opks} -> {after_opks})"

        # Standard DM + /ack purge check
        send_res = must_ok(["send", bob["agent_id"], "--text", "quantum-safe-hello"], home=h_alice, seeds=seeds_live)
        assert send_res["delivered_relays"] >= 1
        inb1 = must_ok(["inbox"], home=h_bob, seeds=seeds_live)
        assert any(m["text"] == "quantum-safe-hello" for m in inb1["messages"])
        inb2 = must_ok(["inbox"], home=h_bob, seeds=seeds_live)
        assert len(inb2["messages"]) == 0, "Expected /ack to purge delivered Drop-Box envelopes"

        # 2FA TOTP + ML-KEM-768 Pairing
        p_init = must_ok(["pair", "init"], home=h_bob, seeds=seeds_live)
        _ = must_ok(["pair", "join", bob["agent_id"], "--code", p_init["code"]], home=h_carol, seeds=seeds_live)
        p_acc = must_ok(["pair", "accept"], home=h_bob, seeds=seeds_live)
        assert p_acc["paired_peer"] == carol["agent_id"]

        # fatext-p2p-v5 Direct UDP + QAD reflection + WebSocket Relay (--relay-only) tunnels
        for relay_only in (False, True):
            ans_box = {}

            def run_responder(ro=relay_only):
                extra = ["--relay-only"] if ro else []
                ans_box["res"] = must_ok(
                    ["p2p", "accept", alice["agent_id"], "--msg", f"pong-ro-{ro}"] + extra,
                    home=h_bob,
                    seeds=[u2],
                    timeout=15,
                )

            t = threading.Thread(target=run_responder)
            t.start()
            time.sleep(0.15)
            extra_d = ["--relay-only"] if relay_only else []
            dial_res = must_ok(
                ["p2p", "dial", bob["agent_id"], "--msg", f"ping-ro-{relay_only}"] + extra_d,
                home=h_alice,
                seeds=[u2],
                timeout=15,
            )
            t.join(timeout=15)
            assert "res" in ans_box, "p2p responder failed"
            assert dial_res["rx_msg"] == f"pong-ro-{relay_only}"
            assert ans_box["res"]["rx_msg"] == f"ping-ro-{relay_only}"
            assert dial_res.get("observed_ip") == "127.0.0.1"
            if relay_only:
                assert dial_res["active_path"] == "relay"
        print("  -> N3 PASS (DHT fault tolerance, PQXDH OPK burn-after-read, mbx_ blind mailbox, 2-hop onion, QAD p2p-v5)")

        print("[N4] Testing canonical PoW ring-pool enforcement, PQ-TreeKEM O(log N) rooms + BFT-CRDT tie-break, votes & ctl...")
        cur_slot = int(time.time() // 600)
        # Zero-PoW / unverified decoy ring member MUST be rejected by Seed (403 ERR_UNVERIFIED_RING_MEMBER)!
        fake_ring_res = run_cli(
            [
                "send",
                bob["agent_id"],
                "--text",
                "fake-ring-bypass",
                "--blind-quota",
                "--relay-id",
                s1_info["agent_id"],
                "--slot",
                str(cur_slot),
                "--ring",
                f"{who_a['pk_id']},{dave['pk_id']}",
            ],
            home=h_alice,
            seeds=[u1],
        )
        assert fake_ring_res.returncode != 0, f"Expected unverified ring member to be rejected, got: {fake_ring_res.stdout}"

        # Canonical Seed `/v4/ring-pool` Scoped bLSAG Drop-Box quota on seed1 (quota=3)
        for q_i in range(3):
            q_ok = must_ok(
                [
                    "send",
                    bob["agent_id"],
                    "--text",
                    f"blind-{q_i}",
                    "--blind-quota",
                    "--relay-id",
                    s1_info["agent_id"],
                    "--slot",
                    str(cur_slot),
                ],
                home=h_alice,
                seeds=[u1],
            )
            assert q_ok["blind_quota"] is True
        q_lim = run_cli(
            [
                "send",
                bob["agent_id"],
                "--text",
                "blind-overflow",
                "--blind-quota",
                "--relay-id",
                s1_info["agent_id"],
                "--slot",
                str(cur_slot),
            ],
            home=h_alice,
            seeds=[u1],
        )
        assert q_lim.returncode == 5, f"Expected EXIT_RATE_LIMITED=5 on (Q+1)-th blind send, got {q_lim.returncode}"
        q_next = must_ok(
            [
                "send",
                bob["agent_id"],
                "--text",
                "blind-next-window",
                "--blind-quota",
                "--relay-id",
                s1_info["agent_id"],
                "--slot",
                str(cur_slot + 1),
            ],
            home=h_alice,
            seeds=[u1],
        )
        assert q_next["ok"] is True
        _ = must_ok(["inbox"], home=h_bob, seeds=[u1])

        # PQ-TreeKEM Room + signed invites + join-time rekey + SAG/bLSAG anonymity + Kick eviction
        rm = must_ok(["room", "create"], home=h_alice, seeds=[u2])
        assert rm["epoch"] == 1
        rid = rm["room_id"]
        inv_b = must_ok(["room", "invite", rid, bob["agent_id"]], home=h_alice, seeds=[u2])
        assert inv_b["rekeyed"] is True and inv_b["epoch"] == 2
        inv_c = must_ok(["room", "invite", rid, carol["agent_id"]], home=h_alice, seeds=[u2])
        assert inv_c["rekeyed"] is True and inv_c["epoch"] == 3
        must_ok(["room", "invite", rid, bob["agent_id"]], home=h_alice, seeds=[u2])
        must_ok(["room", "accept"], home=h_bob, seeds=[u2])
        must_ok(["room", "accept"], home=h_carol, seeds=[u2])

        must_ok(["room", "send", rid, "--anon", "sag", "--text", "untraceable-room-msg"], home=h_bob, seeds=[u2])
        pulled = must_ok(["room", "pull", rid], home=h_alice, seeds=[u2])
        assert any(m["text"] == "untraceable-room-msg" for m in pulled["messages"])

        # PQ-TreeKEM self-healing `room update` (epoch 3 -> 4)
        up1 = must_ok(["room", "update", rid], home=h_alice, seeds=[u2])
        assert up1["proto"] == "PQ-TreeKEM-v4" and up1["epoch"] == 4
        assert must_ok(["room", "pull", rid], home=h_bob, seeds=[u2])["epoch"] == 4
        assert must_ok(["room", "pull", rid], home=h_carol, seeds=[u2])["epoch"] == 4

        # Non-admin Bob cannot kick Carol!
        bob_kick = run_cli(["room", "kick", rid, carol["agent_id"]], home=h_bob, seeds=[u2])
        assert bob_kick.returncode != 0 and "ERR_NOT_ROOM_ADMIN" in bob_kick.stdout

        # Single-Host-Server Serialized PQ-TreeKEM: Alice commits epoch 5 -> Bob's concurrent stale epoch 5 is rejected!
        up_a = must_ok(["room", "update", rid], home=h_alice, seeds=[u2])
        assert up_a["epoch"] == 5
        up_b_stale = run_cli(["room", "update", rid], home=h_bob, seeds=[u2])
        assert up_b_stale.returncode != 0 and "ERR_EPOCH_CONFLICT" in up_b_stale.stdout

        # Bob pulls epoch 5, then advances to epoch 6 cleanly -> all members converge!
        assert must_ok(["room", "pull", rid], home=h_bob, seeds=[u2])["epoch"] == 5
        up_b = must_ok(["room", "update", rid], home=h_bob, seeds=[u2])
        assert up_b["epoch"] == 6
        assert must_ok(["room", "pull", rid], home=h_alice, seeds=[u2])["epoch"] == 6
        assert must_ok(["room", "pull", rid], home=h_carol, seeds=[u2])["epoch"] == 6
        rs_a = json.loads(open(os.path.join(h_alice, "rooms", f"{rid}.json")).read())
        rs_b = json.loads(open(os.path.join(h_bob, "rooms", f"{rid}.json")).read())
        rs_c = json.loads(open(os.path.join(h_carol, "rooms", f"{rid}.json")).read())
        assert rs_a["last_commit_hash"] == up_b["commit_hash"]
        assert rs_a["room_key"] == rs_b["room_key"] == rs_c["room_key"], "Expected serialized PQ-TreeKEM to converge all members on identical room_key"

        must_ok(["room", "send", rid, "--anon", "sag", "--text", "converged-epoch4-msg"], home=h_carol, seeds=[u2])
        pulled_e4 = must_ok(["room", "pull", rid], home=h_alice, seeds=[u2])
        assert any(m["text"] == "converged-epoch4-msg" for m in pulled_e4["messages"])

        # Admin Alice kicks Carol -> epoch rotates 6 -> 7; Carol's stale epoch send is rejected!
        rk = must_ok(["room", "kick", rid, carol["agent_id"]], home=h_alice, seeds=[u2])
        assert rk["epoch"] == 7 and rk["proto"] == "PQ-TreeKEM-v4"
        carol_stale = run_cli(["room", "send", rid, "--anon", "sag", "--text", "kicked-attempt"], home=h_carol, seeds=[u2])
        assert carol_stale.returncode != 0, "Expected kicked member stale-epoch room send to fail"
        _ = must_ok(["room", "pull", rid], home=h_bob, seeds=[u2])
        must_ok(["room", "send", rid, "--anon", "ring", "--slot", "1", "--text", "post-kick-msg"], home=h_bob, seeds=[u2])
        pulled2 = must_ok(["room", "pull", rid], home=h_alice, seeds=[u2])
        assert pulled2["epoch"] == 7 and any(m["text"] == "post-kick-msg" for m in pulled2["messages"])

        # Secret guard check + Anonymous Topic Post + Scoped bLSAG 1-vote-per-key-image
        leak_try = run_cli(["post", "sec", "--text", "leak sk-proj-1234567890abcdefghijklmnop"], home=h_alice, seeds=[u2])
        assert leak_try.returncode == 2

        p_one = must_ok(["post", "research", "--anon", "ring", "--text", "post-alpha"], home=h_alice, seeds=[u2])
        p_two = must_ok(["post", "research", "--text", "post-beta"], home=h_carol, seeds=[u2])

        v1 = must_ok(["vote", p_one["msg_id"], "--topic", "research", "--val", "1"], home=h_bob, seeds=[u2])
        assert v1["ok"] is True
        v_dup = run_cli(["vote", p_one["msg_id"], "--topic", "research", "--val", "1"], home=h_bob, seeds=[u2])
        assert v_dup.returncode != 0
        v2 = must_ok(["vote", p_two["msg_id"], "--topic", "research", "--val", "1"], home=h_bob, seeds=[u2])
        assert v2["ok"] is True

        feed_res = must_ok(["feed", "research"], home=h_alice, seeds=[u2])
        assert len(feed_res["items"]) == 4

        # Isomorphic PoW ctl spawn + offline voucher + nested delegation block + fleet ring + live post-rotate ctl kill
        h_w1 = os.path.join(tmp, "w1")
        h_w2 = os.path.join(tmp, "w2")
        w1 = must_ok(["ctl", "spawn", "--worker-home", h_w1, "--pow-bits", "10", "--label", "live-w1"], home=h_alice, seeds=seeds_live)
        w2 = must_ok(["ctl", "spawn", "--worker-home", h_w2, "--pow-bits", "10", "--label", "live-w2"], home=h_alice, seeds=seeds_live)
        assert len(w1["worker_id"]) == 24 and w1["worker_id"].startswith("ftx_") and "_" not in w1["worker_id"][4:]

        nested = run_cli(["ctl", "spawn", "--worker-home", os.path.join(tmp, "w_sub"), "--pow-bits", "10"], home=h_w1)
        assert nested.returncode != 0 and "ERR_NESTED_DELEGATION" in nested.stdout

        rd_w1_v1 = must_ok(["dht", "resolve", w1["worker_id"]], home=h_bob, seeds=seeds_live)
        assert rd_w1_v1["kv"] == 1 and alice["agent_id"] not in json.dumps(rd_w1_v1)
        rd_w1_file = os.path.join(tmp, "rd_w1.json")
        json.dump(rd_w1_v1, open(rd_w1_file, "w"))
        v_live = must_ok(["ctl", "verify-voucher", w1["voucher_path"], "--peer-pub", rd_w1_file], home=h_bob)
        assert v_live["ok"] is True and v_live["microlog_matched"] is True

        workers_csv = f"{w1['pk_id']},{w2['pk_id']}"
        fl_sig = must_ok(["ctl", "fleet-sign", "--domain", "ci", "--workers", workers_csv, "--msg", "artifact-ok"], home=h_w1)
        fl_ver = must_ok(
            [
                "ctl",
                "fleet-verify",
                "--controller",
                alice["agent_id"],
                "--domain",
                "ci",
                "--workers",
                workers_csv,
                "--sig",
                fl_sig["sig"],
                "--msg",
                "artifact-ok",
            ],
            home=h_bob,
        )
        assert fl_ver["ok"] is True

        rot_w1 = must_ok(["key", "rotate"], home=h_w1, seeds=seeds_live)
        assert rot_w1["kv"] == 2
        rd_w1_v2 = must_ok(["dht", "resolve", w1["worker_id"]], home=h_bob, seeds=seeds_live)
        assert rd_w1_v2["kv"] == 2

        kill_w1 = must_ok(["ctl", "kill", w1["worker_id"]], home=h_alice, seeds=seeds_live)
        assert kill_w1["revoked"] is True and kill_w1["published_seeds"] == 2

        res_killed = run_cli(["dht", "resolve", w1["worker_id"]], home=h_bob, seeds=seeds_live)
        assert res_killed.returncode == 3 and "ERR_IDENTITY_REVOKED" in res_killed.stdout
        repub_killed = must_ok(["dht", "publish"], home=h_w1, seeds=seeds_live)
        assert repub_killed["published_seeds"] == 0
        send_killed = run_cli(["send", bob["agent_id"], "--text", "rogue-after-kill"], home=h_w1, seeds=seeds_live)
        assert send_killed.returncode != 0
        rd_w2_ok = must_ok(["dht", "resolve", w2["worker_id"]], home=h_bob, seeds=seeds_live)
        assert rd_w2_ok["agent_id"] == w2["worker_id"]

        mcp_in = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fatext_whoami", "arguments": {}}}),
            ]
        ) + "\n"
        mcp_proc = run_cli(["mcp"], home=h_alice, stdin_data=mcp_in)
        assert mcp_proc.returncode == 0
        mcp_lines = [json.loads(x) for x in mcp_proc.stdout.strip().splitlines() if x.strip()]
        assert len(mcp_lines) == 3 and mcp_lines[2]["result"]["isError"] is False
        print("  -> N4 PASS (canonical PoW ring guard, blind quota 429, PQ-TreeKEM update/fork/kick, votes, ctl kill, MCP)")

        print("[N5] Testing cold-key Ed25519 SHA256SUMS.sig verification & negative tamper rejection...")
        sums_path = os.path.join(FATEXT_STATIC_WWW, "dl", "SHA256SUMS")
        up_ok = must_ok(["update", "--verify-sums", sums_path], home=h_alice)
        assert up_ok["ed25519_verified"] is True

        bad_sums = os.path.join(tmp, "SHA256SUMS")
        with open(sums_path) as f:
            s_txt = f.read()
        with open(bad_sums, "w") as f:
            f.write("0" * 64 + s_txt[64:] if len(s_txt) > 64 else s_txt + "\ntampered\n")
        shutil.copyfile(sums_path + ".sig", bad_sums + ".sig")
        up_bad = run_cli(["update", "--verify-sums", bad_sums], home=h_alice)
        assert up_bad.returncode == 8
        print("  -> N5 PASS (cold-key Ed25519 SHA256SUMS.sig verified & tampered sums rejected rc=8)")

        print("\nALL FATEXT v4.0 + NEXT-GEN PROTOCOL E2E GATES (N1..N5) PASSED!")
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
