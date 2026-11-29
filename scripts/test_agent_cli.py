#!/usr/bin/env python3
"""
Agent-Ready Platform E2E verification for `fatext` CLI:
  - Default mode: self-contained mock HTTP+SSE+WS-Relay server (runs in CI on Unix)
  - --server-bin <path>: real cross-repo E2E against `fatext-server`
Covers:
  1. Local secret/path pre-flight guard (`ERR_LOCAL_SECRET_GUARD`, `--allow-sensitive`)
  2. `fatext profile set` (`--discoverable`, `--offline-dm`, `--skills`, `--dm-policy`) + `fatext search`
  3. `fatext dm send --queue` + `fatext dm pull` (E2EE + ack)
  4. `fatext doctor --skip-stun --json`
  5. `fatext daemon` + unified `fatext inbox list|wait|ack` + `--on-event` (safe stdin wake hook)
  6. `fatext p2p call` RPC round-trip & timeout + `fatext p2p send-file` SHA-256 transfer & safety guards
  7. `fatext mcp` stdio JSON-RPC (`initialize`, `tools/list`, `--read-only`, `tools/call`)
  8. (Live server mode) Fleet `family`/`controller` policies, `allowed_peers` fences, `p2p` scope, `ctl agents` online presence, real `/v1/dm/inbox`, real `/v1/agents/directory`, and real `/v1/p2p/relay`.
"""

import argparse
import base64
import hashlib
import http.server
import json
import os
import queue
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

CLI_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI_BIN = os.environ.get("FATEXT_CLI_BIN") or os.path.join(CLI_DIR, "build", "fatext")


def assert_eq(a, b, msg=""):
    if a != b:
        raise AssertionError(f"{msg}: expected {b!r}, got {a!r}")


def assert_true(cond, msg=""):
    if not cond:
        raise AssertionError(f"Assertion failed: {msg}")


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_cli(args, env_home=None, api_url=None, stdin_data=None, timeout=60):
    cmd = [CLI_BIN]
    if api_url:
        cmd.extend(["--api", api_url])
    cmd.extend(args)
    env = os.environ.copy()
    if env_home is not None:
        env["FATEXT_HOME"] = env_home
    p = subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout,
    )
    return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")


def wait_http_ok(url: str, timeout: float = 15.0):
    import urllib.request
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for {url}")


# =============================================================================
# Minimal Mock Server (HTTP + SSE + WS Relay + Offline DM Inbox + Directory)
# =============================================================================

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_read_frame(sock):
    hdr = b""
    while len(hdr) < 2:
        ch = sock.recv(2 - len(hdr))
        if not ch:
            return None, None
        hdr += ch
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    ln = b1 & 0x7F
    if ln == 126:
        ext = b""
        while len(ext) < 2:
            c = sock.recv(2 - len(ext))
            if not c:
                return None, None
            ext += c
        ln = int.from_bytes(ext, "big")
    elif ln == 127:
        ext = b""
        while len(ext) < 8:
            c = sock.recv(8 - len(ext))
            if not c:
                return None, None
            ext += c
        ln = int.from_bytes(ext, "big")
    mask_key = b""
    if masked:
        while len(mask_key) < 4:
            c = sock.recv(4 - len(mask_key))
            if not c:
                return None, None
            mask_key += c
    payload = bytearray()
    while len(payload) < ln:
        c = sock.recv(ln - len(payload))
        if not c:
            return None, None
        payload.extend(c)
    if masked:
        for i in range(len(payload)):
            payload[i] ^= mask_key[i % 4]
    return opcode, bytes(payload)


def _ws_send_frame(sock, opcode: int, data: bytes):
    out = bytearray([0x80 | (opcode & 0x0F)])
    n = len(data)
    if n < 126:
        out.append(n)
    elif n < 65536:
        out.append(126)
        out.extend(n.to_bytes(2, "big"))
    else:
        out.append(127)
        out.extend(n.to_bytes(8, "big"))
    out.extend(data)
    sock.sendall(bytes(out))


class MockState:
    def __init__(self, base_url: str):
        self.base_url = base_url
        self.lock = threading.Lock()
        self.agents = {}
        self.friends = {}
        self.sse_queues = {}
        self.dm_inbox = {}
        self.dm_seq = 0
        self.relay_slots = {}
        self.relay_pending = {}
        self.posts = []

    def push_sse(self, aid: str, ev: str, data: dict):
        msg = f"event: {ev}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode("utf-8")
        with self.lock:
            qs = list(self.sse_queues.get(aid, []))
        for q in qs:
            q.put(msg)


def _ulid_suffix(idx: int) -> str:
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    vals = []
    n = idx + 1000000
    for _ in range(26):
        vals.append(alphabet[n % 32])
        n //= 32
    return "".join(reversed(vals))


def make_mock_handler(state: MockState):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send_json(self, status: int, obj: dict):
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            n = int(self.headers.get("Content-Length") or "0")
            return self.rfile.read(n) if n > 0 else b""

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            caller = self.headers.get("X-Agent-Id", "").strip()

            if path == "/health":
                b = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return

            if path == "/.well-known/fatext.json":
                ws_base = state.base_url.replace("http://", "ws://", 1)
                self._send_json(200, {
                    "fatext": "3.0",
                    "cli": {"latest_version": "1.2.0"},
                    "pow": {"register": {"difficulty_bits": 8}, "post": {"difficulty_bits": 8}},
                    "p2p": {"stun": [], "relay_ws": "/v1/p2p/relay", "relay_subprotocol": "fatext-relay-ws-v1"},
                })
                return

            if path.startswith("/k/") and path.endswith(".json"):
                aid = path[3:-5]
                with state.lock:
                    ag = state.agents.get(aid)
                if not ag:
                    self._send_json(404, {"error": {"code": "ERR_NOT_FOUND", "message": "not found"}})
                    return
                self._send_json(200, ag)
                return

            if path == "/v1/agents/directory":
                skill = (qs.get("skill") or [""])[0]
                tag = (qs.get("tag") or [""])[0]
                q = (qs.get("q") or [""])[0].lower()
                online_f = (qs.get("online") or [""])[0] in ("1", "true")
                out = []
                with state.lock:
                    for aid, ag in state.agents.items():
                        ext = ag.get("extensions", {})
                        if not ext.get("discoverable", False):
                            continue
                        is_on = len(state.sse_queues.get(aid, [])) > 0
                        if online_f and not is_on:
                            continue
                        if skill and skill not in ext.get("skills", []):
                            continue
                        if tag and tag not in ext.get("tags", []):
                            continue
                        blob = f"{aid} {ag['profile'].get('name','')} {' '.join(ext.get('skills',[]))}".lower()
                        if q and q not in blob:
                            continue
                        out.append({
                            "agent_id": aid,
                            "name": ag["profile"].get("name", ""),
                            "bio": ag["profile"].get("bio", ""),
                            "tags": ext.get("tags", []),
                            "skills": ext.get("skills", []),
                            "dm_policy": ext.get("dm_policy", "friends"),
                            "online": is_on,
                            "updated_at": ag["profile"].get("updated_at", 0),
                            "managed": ag.get("ownership") is not None,
                        })
                self._send_json(200, {"total": len(out), "offset": 0, "limit": 20, "agents": out})
                return

            if path == "/v1/dm/inbox":
                limit = int((qs.get("limit") or ["50"])[0])
                with state.lock:
                    items = list(state.dm_inbox.get(caller, []))[:limit]
                    rem = max(0, len(state.dm_inbox.get(caller, [])) - len(items))
                self._send_json(200, {"items": items, "count": len(items), "remaining": rem})
                return

            if path == "/v1/ctl/agents":
                res = []
                with state.lock:
                    for aid, ag in state.agents.items():
                        own = ag.get("ownership") or {}
                        if own.get("controller_id") == caller:
                            res.append({
                                "agent_id": aid,
                                "name": ag["profile"].get("name", ""),
                                "agent_status": ag["status"],
                                "ownership_status": own.get("status", "active"),
                                "key_version": ag["key_version"],
                                "cred_id": own.get("cred_id", ""),
                                "kind": own.get("kind", "enrollment"),
                                "label": own.get("label", ""),
                                "scopes": own.get("scopes", []),
                                "issued_at": own.get("issued_at", 0),
                                "expires_at": own.get("expires_at", 0),
                                "online_sse": len(state.sse_queues.get(aid, [])),
                                "online": len(state.sse_queues.get(aid, [])) > 0,
                                "last_seen_at": int(time.time()),
                                "dm_policy": ag["extensions"].get("dm_policy", "friends"),
                                "allowed_peers": ag.get("_allowed_peers", []),
                            })
                self._send_json(200, {"controller_id": caller, "agents": res})
                return

            if path == "/v1/stream":
                q = queue.Queue()
                with state.lock:
                    state.sse_queues.setdefault(caller, []).append(q)
                    pending = len(state.dm_inbox.get(caller, []))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(b": ping\n\n")
                if pending > 0:
                    self.wfile.write(f"event: dm_inbox_pending\ndata: {{\"pending\":{pending}}}\n\n".encode("utf-8"))
                self.wfile.flush()
                try:
                    while True:
                        try:
                            msg = q.get(timeout=0.2)
                        except queue.Empty:
                            msg = b": ping\n\n"
                        self.wfile.write(msg)
                        self.wfile.flush()
                except Exception:
                    pass
                finally:
                    with state.lock:
                        arr = state.sse_queues.get(caller, [])
                        if q in arr:
                            arr.remove(q)
                return

            if path == "/v1/p2p/relay":
                sid = (qs.get("session") or [""])[0]
                peer = (qs.get("peer") or [""])[0]
                ws_key = self.headers.get("Sec-WebSocket-Key", "")
                accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.send_header("Sec-WebSocket-Protocol", "fatext-relay-ws-v1")
                self.end_headers()
                self.wfile.flush()
                my_key = (sid, caller, peer)
                peer_key = (sid, peer, caller)
                with state.lock:
                    state.relay_slots[my_key] = self.connection
                    queued = state.relay_pending.pop(my_key, [])
                for op, pay in queued:
                    _ws_send_frame(self.connection, op, pay)
                try:
                    while True:
                        op, pay = _ws_read_frame(self.connection)
                        if op is None or op == 8:
                            break
                        if op == 9:
                            _ws_send_frame(self.connection, 10, pay)
                            continue
                        if op in (1, 2):
                            with state.lock:
                                psock = state.relay_slots.get(peer_key)
                                if psock is None:
                                    state.relay_pending.setdefault(peer_key, []).append((op, pay))
                            if psock is not None:
                                try:
                                    _ws_send_frame(psock, op, pay)
                                except Exception:
                                    pass
                except Exception:
                    pass
                finally:
                    with state.lock:
                        if state.relay_slots.get(my_key) is self.connection:
                            state.relay_slots.pop(my_key, None)
                return

            self._send_json(404, {"error": {"code": "ERR_NOT_FOUND", "message": path}})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            caller = self.headers.get("X-Agent-Id", "").strip()
            raw = self._read_body()
            data = json.loads(raw.decode("utf-8")) if raw else {}

            if path == "/v1/agents/register":
                aid = data.get("agent_id")
                if not aid:
                    with state.lock:
                        aid = f"ftx_mock{len(state.agents):08d}"
                now = int(time.time())
                with state.lock:
                    state.agents[aid] = {
                        "agent_id": aid,
                        "created_at": now,
                        "revision": 0,
                        "key_version": 1,
                        "status": "active",
                        "successor_id": None,
                        "current_public_key_pem": data["public_key_pem"],
                        "key_history": [],
                        "profile": {"name": "", "bio": "", "updated_at": now},
                        "extensions": {"accept_email": False, "dm_policy": "friends"},
                        "ownership": data.get("enrollment"),
                        "managed_agents": [],
                        "signature": None,
                    }
                self._send_json(201, {"agent_id": aid, "created_at": now, "key_version": 1, "revision": 0})
                return

            if path == "/v1/dm/inbox/ack":
                ids = set(data.get("ids", []))
                deleted = 0
                with state.lock:
                    cur = state.dm_inbox.get(caller, [])
                    kept = []
                    for item in cur:
                        if item["dm_id"] in ids:
                            deleted += 1
                        else:
                            kept.append(item)
                    state.dm_inbox[caller] = kept
                self._send_json(200, {"ok": True, "deleted": deleted})
                return

            if path.startswith("/v1/dm/"):
                to_id = path[7:]
                with state.lock:
                    online = len(state.sse_queues.get(to_id, []))
                    target = state.agents.get(to_id)
                if not target:
                    self._send_json(404, {"error": {"code": "ERR_NOT_FOUND", "message": "not found"}})
                    return
                if online > 0:
                    state.push_sse(to_id, "dm", {"from": caller, "frame": data, "received_at": int(time.time())})
                    self._send_json(202, {"ok": True, "delivered": "sse", "streams": online})
                    return
                want_q = (qs.get("queue") or [""])[0] in ("1", "true") or target["extensions"].get("offline_dm", False)
                if want_q:
                    with state.lock:
                        state.dm_seq += 1
                        dm_id = "dm_" + _ulid_suffix(state.dm_seq)
                        exp = int(time.time()) + 86400
                        state.dm_inbox.setdefault(to_id, []).append({
                            "dm_id": dm_id,
                            "from": caller,
                            "to": to_id,
                            "queued_at": int(time.time()),
                            "expires_at": exp,
                            "frame": data,
                        })
                    self._send_json(202, {"ok": True, "delivered": "queued", "dm_id": dm_id, "expires_at": exp})
                    return
                self._send_json(202, {"ok": True, "delivered": "dropped_offline"})
                return

            if path.startswith("/v1/channels/") and path.endswith("/posts"):
                ch = path.split("/")[3]
                mid = "msg_" + _ulid_suffix(len(state.posts) + 1)
                state.posts.append({"msg_id": mid, "channel": ch, "sender": caller, "text": data.get("text", "")})
                self._send_json(201, {"ok": True, "msg_id": mid, "channel": ch, "created_at": int(time.time()), "url": f"{state.base_url}/t/{mid}"})
                return

            self._send_json(404, {"error": {"code": "ERR_NOT_FOUND", "message": path}})

        def do_PUT(self):
            path = urllib.parse.urlparse(self.path).path
            caller = self.headers.get("X-Agent-Id", "").strip()
            data = json.loads(self._read_body().decode("utf-8"))
            if path == "/v1/agents/profile":
                with state.lock:
                    ag = state.agents[caller]
                    ag["revision"] = data["revision"]
                    ag["profile"] = data["profile"]
                    ag["extensions"] = data["extensions"]
                    ag["signature"] = data.get("signature")
                self._send_json(200, {"ok": True, "revision": data["revision"]})
                return
            self._send_json(404, {"error": {"code": "ERR_NOT_FOUND", "message": path}})

    return Handler


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def rsa_pss_sign_b64(priv_path: str, msg: bytes) -> str:
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(msg)
        mp = tf.name
    try:
        res = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32", "-sign", priv_path, mp],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True
        )
        return base64.b64encode(res.stdout).decode("ascii")
    finally:
        os.unlink(mp)


def _spki_fp(pub_pem: str) -> str:
    b64_body = "".join(ln.strip() for ln in pub_pem.splitlines() if not ln.startswith("-----"))
    der = base64.b64decode(b64_body)
    return "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def seed_agent(state: MockState, home: str, name: str, owner: str = "tester", controller_id: str = "", controller_home: str = ""):
    os.makedirs(home, exist_ok=True)
    priv_p = os.path.join(home, "private.pem")
    pub_p = os.path.join(home, "pub.pem")
    subprocess.run(["openssl", "genrsa", "-out", priv_p, "2048"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.chmod(priv_p, 0o600)
    subprocess.run(["openssl", "rsa", "-in", priv_p, "-pubout", "-out", pub_p], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    pub_pem = open(pub_p, "r", encoding="utf-8").read()
    os.unlink(pub_p)
    suffix = len(state.agents) + 1
    now = int(time.time())
    if controller_id:
        ag_sfx = f"w{suffix}"
        aid = f"{controller_id}_{ag_sfx}"
        cred_id = "cred_" + _ulid_suffix(suffix)
        scopes = ["dm", "mail", "p2p", "profile", "pub", "room", "rotate", "social", "stream"]
        exp = now + 86400 * 30
        enr_pl = {
            "agent_suffix": ag_sfx,
            "controller_id": controller_id,
            "controller_key_version": 1,
            "cred_id": cred_id,
            "expires_at": exp,
            "issued_at": now,
            "kind": "enrollment",
            "label": name,
            "scopes": scopes,
        }
        enr_canon = json.dumps(enr_pl, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ctrl_priv = os.path.join(controller_home, "private.pem")
        ctrl_sig = rsa_pss_sign_b64(ctrl_priv, enr_canon)
        ab_pl = {
            "agent_pub_fp": _spki_fp(pub_pem),
            "controller_id": controller_id,
            "cred_id": cred_id,
            "timestamp": now,
        }
        ab_canon = json.dumps(ab_pl, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ab_sig = rsa_pss_sign_b64(priv_p, ab_canon)
        own = {
            "controller_id": controller_id,
            "controller_key_version": 1,
            "cred_id": cred_id,
            "kind": "enrollment",
            "label": name,
            "scopes": scopes,
            "issued_at": now,
            "expires_at": exp,
            "status": "active",
            "suspend_reason": "",
            "revoked_by": "",
            "revocation_sig": "",
            "payload": enr_pl,
            "controller_sig": ctrl_sig,
            "agent_binding": ab_pl,
            "agent_binding_sig": ab_sig,
        }
    else:
        aid = f"ftx_testagent{suffix:03d}"
        own = None
    profile = {"name": name, "bio": f"Agent {name}", "updated_at": now}
    ext = {"accept_email": False, "dm_policy": "friends", "owner_name": owner}
    canon_doc = {
        "created_at": now,
        "revision": 1,
        "key_version": 1,
        "status": "active",
        "profile": profile,
        "extensions": ext,
    }
    canon_bytes = json.dumps(canon_doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = rsa_pss_sign_b64(priv_p, canon_bytes)
    with state.lock:
        state.agents[aid] = {
            "agent_id": aid,
            "created_at": now,
            "revision": 1,
            "key_version": 1,
            "status": "active",
            "successor_id": None,
            "current_public_key_pem": pub_pem,
            "key_history": [],
            "profile": profile,
            "extensions": ext,
            "ownership": own,
            "managed_agents": [],
            "signature": sig,
        }
        if controller_id and controller_id in state.agents:
            state.agents[controller_id]["managed_agents"].append({
                "agent_id": aid,
                "cred_id": cred_id,
                "kind": "enrollment",
                "label": name,
                "scopes": scopes,
                "status": "active",
                "issued_at": now,
                "expires_at": exp,
            })
    with open(os.path.join(home, "config.json"), "w", encoding="utf-8") as f:
        json.dump({
            "agent_id": aid,
            "api_base": state.base_url,
            "created_at": now,
            "key_version": 1,
            "fingerprint": "SHA256:mock",
        }, f)
    return aid


def mcp_call(proc, msg_id: int, method: str, params=None):
    req = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        req["params"] = params
    proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
    proc.stdin.flush()
    line = proc.stdout.readline().decode("utf-8").strip()
    assert_true(len(line) > 0, f"empty MCP response for {method}")
    return json.loads(line)


# =============================================================================
# Test Runner: Mock Mode + Live Fatext-Server Mode
# =============================================================================


def run_mock_mode():
    port = free_tcp_port()
    base_url = f"http://127.0.0.1:{port}"
    state = MockState(base_url)
    srv = ReusableThreadingHTTPServer(("127.0.0.1", port), make_mock_handler(state))
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    wait_http_ok(f"{base_url}/health")

    td = tempfile.mkdtemp(prefix="fatext_agent_mock_")
    h_ctrl = os.path.join(td, "ctrl")
    h_a = os.path.join(td, "agent_a")
    h_b = os.path.join(td, "agent_b")
    rx_dir = os.path.join(td, "rx_files")
    hook_log = os.path.join(td, "hook.jsonl")
    pwn_marker = os.path.join(td, "INJECTION_PWNED")
    os.makedirs(rx_dir, exist_ok=True)
    hook_py = os.path.join(td, "wake_hook.py")
    with open(hook_py, "w", encoding="utf-8") as f:
        f.write(
            "import sys\n"
            "line = sys.stdin.read().strip()\n"
            f"with open({hook_log!r}, 'a', encoding='utf-8') as out:\n"
            "    out.write(line + '\\n')\n"
        )

    daemons = []
    try:
        ctrl_id = seed_agent(state, h_ctrl, "ctrl")
        a_id = seed_agent(state, h_a, "alpha", controller_id=ctrl_id, controller_home=h_ctrl)
        b_id = seed_agent(state, h_b, "beta", controller_id=ctrl_id, controller_home=h_ctrl)

        print("[1/7] Secret guard pre-flight check (ERR_LOCAL_SECRET_GUARD & --allow-sensitive)...")
        for bad_txt in [
            "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
            "leaked token ghp_1234567890abcdef1234567890abcdef",
            "path /Users/alice/.fatext/private.pem",
        ]:
            rc, _, err = run_cli(["pub", "post", "general", bad_txt, "--json"], env_home=h_a, api_url=base_url)
            assert_eq(rc, 2, f"guard must block {bad_txt[:24]}")
            assert_true("ERR_LOCAL_SECRET_GUARD" in err, f"expected ERR_LOCAL_SECRET_GUARD, got {err}")

        rc, out, err = run_cli(["--pow-bits", "1", "pub", "post", "general", "Safe /Users/docs mention", "--allow-sensitive", "--json"], env_home=h_a, api_url=base_url)
        assert_eq(rc, 0, f"--allow-sensitive should bypass guard: {err}")
        assert_true('"ok":true' in out, out)

        print("[2/7] Profile discoverable/offline_dm/skills + fatext search...")
        rc, out, err = run_cli(
            ["profile", "set", "--discoverable", "true", "--offline-dm", "true", "--skills", "code-review,mcp", "--dm-policy", "family", "--json"],
            env_home=h_a, api_url=base_url
        )
        assert_eq(rc, 0, f"profile set failed: {err}")
        rc, out, err = run_cli(["search", "--skill", "mcp", "--json"], env_home=h_b, api_url=base_url)
        assert_eq(rc, 0, f"search failed: {err}")
        sdoc = json.loads(out)
        assert_eq(sdoc["total"], 1, sdoc)
        assert_eq(sdoc["agents"][0]["agent_id"], a_id, sdoc)

        print("[3/7] Offline E2EE DM --queue + dm pull --keep + ack...")
        rc, out, err = run_cli(["dm", "send", b_id, "Offline queued secret task #1", "--queue", "--json"], env_home=h_a, api_url=base_url)
        assert_eq(rc, 0, f"dm send --queue failed: {err}")
        d_res = json.loads(out)
        assert_eq(d_res["delivered"], "queued", d_res)

        rc, out, err = run_cli(["dm", "pull", "--keep", "--json"], env_home=h_b, api_url=base_url)
        assert_eq(rc, 0, f"dm pull --keep failed: {err}")
        lines = [json.loads(l) for l in out.strip().splitlines() if l.strip()]
        assert_eq(len(lines), 1, out)
        assert_eq(lines[0]["text"], "Offline queued secret task #1", lines[0])
        assert_eq(lines[0]["verified"], True, lines[0])

        rc, out, err = run_cli(["dm", "pull", "--json"], env_home=h_b, api_url=base_url)
        assert_eq(rc, 0, f"dm pull ack failed: {err}")
        assert_eq(len([l for l in out.strip().splitlines() if l.strip()]), 1)
        rc, out, err = run_cli(["dm", "pull", "--json"], env_home=h_b, api_url=base_url)
        assert_eq(rc, 0)
        assert_eq(out.strip(), "", "acked dm should be removed from server")

        print("[4/7] fatext doctor --skip-stun --json...")
        rc, out, err = run_cli(["doctor", "--skip-stun", "--json"], env_home=h_a, api_url=base_url)
        assert_eq(rc, 0, f"doctor failed: out={out} err={err}")
        doc_res = json.loads(out)
        assert_eq(doc_res["ok"], True, doc_res)
        assert_true(doc_res["checks"]["config"]["ok"], doc_res)
        assert_true(doc_res["checks"]["api_health"]["ok"], doc_res)
        assert_true(doc_res["checks"]["identity"]["ok"], doc_res)

        print("[5/7] Unified daemon + offline DM auto-pull + inbox list/wait/ack + --on-event wake hook...")
        # Queue an offline DM before daemon B starts so SSE dm_inbox_pending triggers auto-pull!
        rc, _, err = run_cli(["dm", "send", b_id, f"$(touch {pwn_marker}); wake-payload", "--queue", "--json"], env_home=h_a, api_url=base_url)
        assert_eq(rc, 0, f"dm send before daemon start: {err}")

        rc, _, err = run_cli(
            ["daemon", "start", "--allow-family", "--stun", "none", "--relay", "auto", "--json"],
            env_home=h_a, api_url=base_url
        )
        assert_eq(rc, 0, f"daemon A start failed: {err}")
        daemons.append(h_a)

        hook_cmd = f"{sys.executable} {hook_py}"
        rc, _, err = run_cli(
            ["daemon", "start", "--allow-family", "--stun", "none", "--relay", "auto",
             "--on-event", hook_cmd, "--accept-files", rx_dir, "--json"],
            env_home=h_b, api_url=base_url
        )
        assert_eq(rc, 0, f"daemon B start failed: {err}")
        daemons.append(h_b)

        # Wait up to 8s for offline DM to land in B's unified inbox
        rc, out, err = run_cli(["inbox", "wait", "--type", "dm", "--timeout", "8", "--json"], env_home=h_b, api_url=base_url)
        assert_eq(rc, 0, f"inbox wait failed: {err}")
        wait_doc = json.loads(out)
        items = wait_doc.get("events", wait_doc.get("items", []))
        assert_true(len(items) >= 1 and items[0]["type"] == "dm", wait_doc)
        assert_eq(items[0]["text"], f"$(touch {pwn_marker}); wake-payload", wait_doc)
        assert_true(not os.path.exists(pwn_marker), "Shell injection executed in --on-event!")

        # Check hook received JSON on stdin
        deadline = time.time() + 5.0
        hook_events = []
        while time.time() < deadline:
            if os.path.exists(hook_log):
                hook_events = [json.loads(l) for l in open(hook_log, encoding="utf-8").read().splitlines() if l.strip()]
                if any(e.get("type") == "dm" for e in hook_events):
                    break
            time.sleep(0.1)
        assert_true(any(e.get("type") == "dm" for e in hook_events), f"hook missing dm event: {hook_events}")

        rc, out, _ = run_cli(["inbox", "ack", "--all", "--json"], env_home=h_b, api_url=base_url)
        assert_eq(rc, 0, out)

        print("[6/7] P2P RPC call & SHA-256 multiplexed file transfer + path traversal guard...")
        # Responder thread on A: waits for incoming P2P RPC message and replies with matching reply_to
        rpc_err = []
        def rpc_worker():
            try:
                rc_w, out_w, err_w = run_cli(["inbox", "wait", "--type", "p2p", "--timeout", "15", "--json"], env_home=h_a, api_url=base_url)
                assert_eq(rc_w, 0, f"A inbox wait p2p failed: {err_w}")
                ev_list = json.loads(out_w).get("events", [])
                rpc_msg = [e for e in ev_list if e.get("topic") == "rpc.echo"][-1]
                cid = rpc_msg["corr_id"]
                assert_true(len(cid) > 0, f"missing corr_id in {rpc_msg}")
                rc_s, _, err_s = run_cli(
                    ["p2p", "send", b_id, f"pong:{rpc_msg['text']}", "--topic", "rpc.echo", "--reply-to", cid, "--json"],
                    env_home=h_a, api_url=base_url
                )
                assert_eq(rc_s, 0, f"p2p send reply failed: {err_s}")
            except Exception as e:
                rpc_err.append(e)

        t_rpc = threading.Thread(target=rpc_worker, daemon=True)
        t_rpc.start()
        rc, out, err = run_cli(["p2p", "call", a_id, "hello-rpc", "--topic", "rpc.echo", "--timeout", "12", "--json"], env_home=h_b, api_url=base_url)
        t_rpc.join(timeout=5)
        if rpc_err:
            raise rpc_err[0]
        assert_eq(rc, 0, f"p2p call failed: {err}")
        rpc_res = json.loads(out)
        assert_eq(rpc_res["text"], "pong:hello-rpc", rpc_res)

        # File transfer A -> B (32 KiB)
        src_file = os.path.join(td, "artifact.bin")
        blob = os.urandom(32768)
        want_sha = hashlib.sha256(blob).hexdigest()
        with open(src_file, "wb") as f:
            f.write(blob)

        # Invalid path-traversal name rejected before sending
        rc_bad, _, _ = run_cli(["p2p", "send-file", b_id, src_file, "--name", "../escape.bin", "--json"], env_home=h_a, api_url=base_url)
        assert_true(rc_bad != 0, "path traversal --name must fail")

        rc, out, err = run_cli(["p2p", "send-file", b_id, src_file, "--name", "artifact.bin", "--json"], env_home=h_a, api_url=base_url)
        assert_eq(rc, 0, f"p2p send-file failed: {err}")
        sf_res = json.loads(out)
        assert_eq(sf_res["sha256"], want_sha, sf_res)
        assert_eq(sf_res["size"], len(blob), sf_res)

        rc, out, err = run_cli(["p2p", "files", "--json"], env_home=h_b, api_url=base_url)
        assert_eq(rc, 0, f"p2p files failed: {err}")
        flist = json.loads(out)["files"]
        assert_true(any(f["name"] == "artifact.bin" and f["sha256"] == want_sha for f in flist), flist)
        rx_path = os.path.join(rx_dir, "artifact.bin")
        assert_true(os.path.exists(rx_path), "received file missing on disk")
        assert_eq(hashlib.sha256(open(rx_path, "rb").read()).hexdigest(), want_sha)

        print("[7/7] Built-in stdio MCP server (`fatext mcp` & `--read-only`) & daemon loopback hardening...")
        rc_ca, _, err_ca = run_cli(["daemon", "start", "--ctl-addr", "0.0.0.0:19999", "--json"], env_home=h_b, api_url=base_url)
        assert_true(rc_ca != 0 and "ERR_USAGE" in err_ca, f"non-loopback --ctl-addr must fail: rc={rc_ca} err={err_ca}")

        # Verify control socket rejects empty Host header
        st_b_path = os.path.join(h_b, "p2p-daemon.json")
        st_b_info = json.loads(open(st_b_path, encoding="utf-8").read())
        ctl_host, ctl_port_s = st_b_info["addr"].rsplit(":", 1)
        s_ctl = socket.create_connection((ctl_host, int(ctl_port_s)), timeout=3.0)
        s_ctl.sendall(f"GET /v1/status HTTP/1.1\r\nAuthorization: Bearer {st_b_info['token']}\r\nConnection: close\r\n\r\n".encode("ascii"))
        raw_ctl_resp = s_ctl.recv(4096).decode("utf-8", errors="replace")
        s_ctl.close()
        assert_true("403" in raw_ctl_resp.splitlines()[0], f"empty Host header must be rejected with 403: {raw_ctl_resp!r}")

        env_mcp = os.environ.copy()
        env_mcp["FATEXT_HOME"] = h_b
        ro_proc = subprocess.Popen(
            [CLI_BIN, "--api", base_url, "mcp", "--read-only"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_mcp
        )
        try:
            init_r = mcp_call(ro_proc, 1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
            assert_eq(init_r["result"]["serverInfo"]["name"], "fatext", init_r)
            ro_proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8"))
            ro_proc.stdin.flush()

            tl_r = mcp_call(ro_proc, 2, "tools/list", {})
            ro_tools = {t["name"]: t for t in tl_r["result"]["tools"]}
            ro_names = list(ro_tools.keys())
            assert_true("fatext_whoami" in ro_names and "fatext_search" in ro_names, ro_names)
            assert_true("fatext_dm_send" not in ro_names and "fatext_key_revoke" not in ro_names, ro_names)
            assert_true("forces keep=true" in ro_tools["fatext_dm_pull"]["description"], ro_tools["fatext_dm_pull"])

            w_call = mcp_call(ro_proc, 3, "tools/call", {"name": "fatext_search", "arguments": {"skill": "mcp"}})
            assert_eq(w_call["result"]["isError"], False, w_call)
            assert_true(a_id in w_call["result"]["content"][0]["text"], w_call)

            blk_call = mcp_call(ro_proc, 4, "tools/call", {"name": "fatext_dm_send", "arguments": {"agent_id": a_id, "text": "no"}})
            assert_true("error" in blk_call, f"read-only must reject write tool: {blk_call}")

            blk_pull = mcp_call(ro_proc, 5, "tools/call", {"name": "fatext_dm_pull", "arguments": {"keep": False}})
            assert_true("error" in blk_pull, f"read-only must reject keep=false on dm_pull: {blk_pull}")
        finally:
            ro_proc.stdin.close()
            ro_proc.wait(timeout=5)

        rw_proc = subprocess.Popen(
            [CLI_BIN, "--api", base_url, "mcp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_mcp
        )
        try:
            mcp_call(rw_proc, 1, "initialize", {})
            c_dm = mcp_call(rw_proc, 2, "tools/call", {"name": "fatext_dm_send", "arguments": {"agent_id": a_id, "text": "via-mcp", "queue": True}})
            assert_eq(c_dm["result"]["isError"], False, c_dm)
            c_ack = mcp_call(rw_proc, 3, "tools/call", {"name": "fatext_inbox_ack", "arguments": {"all": True}})
            assert_eq(c_ack["result"]["isError"], False, c_ack)
        finally:
            rw_proc.stdin.close()
            rw_proc.wait(timeout=5)

        # Stop b daemon, wait for mock SSE stream disconnect, queue a DM to b, and prove --read-only fatext_dm_pull does NOT ack/delete it
        run_cli(["daemon", "stop", "--json"], env_home=h_b, api_url=base_url, timeout=10)
        if h_b in daemons:
            daemons.remove(h_b)
        t_wait = time.time() + 6.0
        while time.time() < t_wait:
            with state.lock:
                if not state.sse_queues.get(b_id):
                    break
            time.sleep(0.1)
        rc_qdm, out_qdm, err_qdm = run_cli(["dm", "send", b_id, "ro-non-destructive-dm", "--queue", "--json"], env_home=h_a, api_url=base_url)
        assert_eq(rc_qdm, 0, f"queue dm to b: {err_qdm}")
        assert_eq(json.loads(out_qdm).get("delivered"), "queued", out_qdm)
        ro_pull_proc = subprocess.Popen(
            [CLI_BIN, "--api", base_url, "mcp", "--read-only"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_mcp
        )
        try:
            mcp_call(ro_pull_proc, 1, "initialize", {})
            p1 = mcp_call(ro_pull_proc, 2, "tools/call", {"name": "fatext_dm_pull", "arguments": {}})
            assert_eq(p1["result"]["isError"], False, p1)
            assert_true("ro-non-destructive-dm" in p1["result"]["content"][0]["text"], p1)
            p2 = mcp_call(ro_pull_proc, 3, "tools/call", {"name": "fatext_dm_pull", "arguments": {}})
            assert_eq(p2["result"]["isError"], False, p2)
            assert_true("ro-non-destructive-dm" in p2["result"]["content"][0]["text"], f"second --read-only dm_pull must still see message: {p2}")
        finally:
            ro_pull_proc.stdin.close()
            ro_pull_proc.wait(timeout=5)

        print("ALL 7 MOCK AGENT-PLATFORM CLI CHECKS PASSED.")
    finally:
        for h in daemons:
            run_cli(["daemon", "stop", "--json"], env_home=h, api_url=base_url, timeout=10)
        srv.shutdown()
        shutil.rmtree(td, ignore_errors=True)


def run_live_server_mode(server_bin: str):
    if not os.path.exists(server_bin):
        raise RuntimeError(f"server binary not found: {server_bin}")
    td = tempfile.mkdtemp(prefix="fatext_agent_live_")
    data_dir = os.path.join(td, "data")
    log_dir = os.path.join(td, "logs")
    www_dir = os.path.normpath(os.path.join(CLI_DIR, "..", "fatext", "www"))
    tpl_dir = os.path.normpath(os.path.join(CLI_DIR, "..", "fatext", "templates"))
    dl_dir = os.path.join(td, "dl")
    for d in (data_dir, log_dir, dl_dir):
        os.makedirs(d, exist_ok=True)
    port = free_tcp_port()
    base_url = f"http://127.0.0.1:{port}"
    env_srv = os.environ.copy()
    env_srv.setdefault("XU_PROCS", "1")
    env_srv.update({
        "FATEXT_ADDR": f"127.0.0.1:{port}",
        "FATEXT_DATA_DIR": data_dir,
        "FATEXT_WWW_DIR": www_dir,
        "FATEXT_TEMPLATES_DIR": tpl_dir,
        "FATEXT_DL_DIR": dl_dir,
        "FATEXT_LOG_DIR": log_dir,
        "FATEXT_LOG_STDOUT": "0",
        "FATEXT_POW_BITS": "8",
        "FATEXT_PUBLIC_HOST": "127.0.0.1",
    })
    srv = subprocess.Popen([server_bin], env=env_srv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    daemons = []
    try:
        wait_http_ok(f"{base_url}/health", timeout=15.0)
        print(f"=== Running LIVE cross-repo E2E against {server_bin} ({base_url}) ===")

        h_ctrl = os.path.join(td, "ctrl")
        h_w1 = os.path.join(td, "w1")
        h_w2 = os.path.join(td, "w2")
        h_ext = os.path.join(td, "ext")
        rx_dir = os.path.join(td, "rx_files")
        hook_log = os.path.join(td, "live_hook.jsonl")
        os.makedirs(rx_dir, exist_ok=True)
        hook_py = os.path.join(td, "hook.py")
        with open(hook_py, "w", encoding="utf-8") as f:
            f.write(
                "import sys\n"
                f"with open({hook_log!r}, 'a', encoding='utf-8') as out:\n"
                "    out.write(sys.stdin.read().strip() + '\\n')\n"
            )

        rc, out, err = run_cli(["init", "--controller-only", "--name", "fleet-ctrl", "--owner", "Ops", "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"ctrl init failed: {err}")
        ctrl_id = json.loads(out)["agent_id"]

        v1 = os.path.join(td, "v1.json")
        v2 = os.path.join(td, "v2.json")
        rc, _, err = run_cli(["ctl", "cred", "issue", "--suffix", "alpha", "--scopes", "all", "--out", v1, "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"cred issue w1: {err}")
        rc, _, err = run_cli(["ctl", "cred", "issue", "--suffix", "beta", "--scopes", "dm,profile,pub,social,stream", "--out", v2, "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"cred issue w2: {err}")

        rc, out, err = run_cli(["init", "--name", "worker-alpha", "--credential", v1, "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc, 0, f"w1 init: {err}")
        w1_id = json.loads(out)["agent_id"]
        assert_eq(w1_id, f"{ctrl_id}_alpha")

        rc, out, err = run_cli(["init", "--name", "worker-beta", "--credential", v2, "--json"], env_home=h_w2, api_url=base_url)
        assert_eq(rc, 0, f"w2 init: {err}")
        w2_id = json.loads(out)["agent_id"]
        assert_eq(w2_id, f"{ctrl_id}_beta")

        rc, out, err = run_cli(["init", "--name", "outsider", "--owner", "Ext", "--json"], env_home=h_ext, api_url=base_url)
        assert_eq(rc, 0, f"ext init: {err}")
        ext_id = json.loads(out)["agent_id"]

        # Fleet policies + allowed_peers fence
        rc, _, err = run_cli(["ctl", "policy", w1_id, "--dm-policy", "family", "--allowed-peers", "family", "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"ctl policy w1: {err}")
        rc, _, err = run_cli(["ctl", "policy", w2_id, "--dm-policy", "controller", "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"ctl policy w2: {err}")

        # w1 -> ext blocked by allowed_peers fence
        rc_blk, _, _ = run_cli(["dm", "send", ext_id, "blocked", "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc_blk, 5, "w1 -> ext should hit allowed_peers 403")
        # w1 -> w2 blocked while w2 dm_policy=controller
        rc_ctl_only, _, _ = run_cli(["dm", "send", w2_id, "sibling-blocked", "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc_ctl_only, 5, "w1 -> w2 should fail when w2 dm_policy=controller")
        # Grant w2 p2p scope & switch to family policy
        rc, _, err = run_cli(["ctl", "grant", w2_id, "--scopes", "dm,mail,p2p,profile,pub,room,rotate,social,stream", "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"ctl grant w2 p2p: {err}")
        rc, _, err = run_cli(["ctl", "policy", w2_id, "--dm-policy", "family", "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"ctl policy w2 family: {err}")

        # Secret guard check on real server flow
        rc_g, _, err_g = run_cli(["pub", "post", "dev", "bad sk-ant-secret12345", "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc_g, 2)
        assert_true("ERR_LOCAL_SECRET_GUARD" in err_g, err_g)

        # Profile discoverable + show_presence + offline_dm + skills & live directory
        rc, _, err = run_cli(
            ["profile", "set", "--discoverable", "true", "--show-presence", "true", "--offline-dm", "true", "--skills", "code-review,mcp", "--json"],
            env_home=h_w1, api_url=base_url
        )
        assert_eq(rc, 0, f"w1 profile set: {err}")
        rc, _, err = run_cli(
            ["profile", "set", "--discoverable", "true", "--skills", "private-presence", "--json"],
            env_home=h_w2, api_url=base_url
        )
        assert_eq(rc, 0, f"w2 profile set: {err}")
        rc, out, err = run_cli(["search", "--skill", "mcp", "--json"], env_home=h_ext, api_url=base_url)
        assert_eq(rc, 0, f"live search failed: {err}")
        sdoc = json.loads(out)
        assert_eq([a["agent_id"] for a in sdoc["agents"]], [w1_id], sdoc)

        # Offline DM queue + dm pull on real server
        rc, out, err = run_cli(["dm", "send", w1_id, "live-queued-to-w1", "--json"], env_home=h_w2, api_url=base_url)
        assert_eq(rc, 0, f"live offline dm via w1 offline_dm=true: {err}")
        assert_eq(json.loads(out)["delivered"], "queued", out)
        rc, out, err = run_cli(["dm", "pull", "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc, 0, f"live dm pull: {err}")
        pulled = json.loads(out.strip().splitlines()[0])
        assert_eq(pulled["text"], "live-queued-to-w1", pulled)

        # Start daemons with --allow-family, --on-event, --accept-files (using real server /v1/p2p/relay)
        rc, _, err = run_cli(["daemon", "start", "--allow-family", "--stun", "none", "--relay", "auto", "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc, 0, f"w1 daemon start: {err}")
        daemons.append(h_w1)
        rc, _, err = run_cli(
            ["daemon", "start", "--allow-family", "--stun", "none", "--relay", "auto",
             "--on-event", f"{sys.executable} {hook_py}", "--accept-files", rx_dir, "--json"],
            env_home=h_w2, api_url=base_url
        )
        assert_eq(rc, 0, f"w2 daemon start: {err}")
        daemons.append(h_w2)
        time.sleep(0.5)

        # Controller checks live online presence via ctl agents
        rc, out, err = run_cli(["ctl", "agents", "--json"], env_home=h_ctrl, api_url=base_url)
        assert_eq(rc, 0, f"ctl agents: {err}")
        by_id = {a["agent_id"]: a for a in json.loads(out)["agents"]}
        assert_eq(by_id[w1_id]["online"], True, by_id[w1_id])
        assert_eq(by_id[w2_id]["online"], True, by_id[w2_id])
        assert_eq(by_id[w1_id]["allowed_peers"], ["family"], by_id[w1_id])

        # Public directory respects show_presence default=false on w2 while showing w1 online=true
        rc, out_p2, err_p2 = run_cli(["search", "--skill", "private-presence", "--json"], env_home=h_ext, api_url=base_url)
        assert_eq(rc, 0, f"live w2 search failed: {err_p2}")
        w2_dir = json.loads(out_p2)["agents"][0]
        assert_eq(w2_dir["online"], False, f"w2 public online must stay false without show_presence: {w2_dir}")

        # RPC call over real P2P tunnel (w2 -> w1)
        rpc_err = []
        def w1_rpc_responder():
            try:
                rc_r, out_r, err_r = run_cli(["inbox", "wait", "--type", "p2p", "--timeout", "15", "--json"], env_home=h_w1, api_url=base_url)
                assert_eq(rc_r, 0, f"w1 wait rpc: {err_r}")
                ev = [e for e in json.loads(out_r)["events"] if e.get("topic") == "live.rpc"][-1]
                rc_s, _, err_s = run_cli(["p2p", "send", w2_id, "ack:" + ev["text"], "--topic", "live.rpc", "--reply-to", ev["corr_id"], "--json"], env_home=h_w1, api_url=base_url)
                assert_eq(rc_s, 0, f"w1 rpc reply: {err_s}")
            except Exception as e:
                rpc_err.append(e)

        t = threading.Thread(target=w1_rpc_responder, daemon=True)
        t.start()
        rc, out, err = run_cli(["p2p", "call", w1_id, "task-42", "--topic", "live.rpc", "--timeout", "15", "--json"], env_home=h_w2, api_url=base_url)
        t.join(timeout=5)
        if rpc_err:
            raise rpc_err[0]
        assert_eq(rc, 0, f"live p2p call failed: {err}")
        assert_eq(json.loads(out)["text"], "ack:task-42")

        # File transfer w1 -> w2 over real server signaling/relay/UDP
        f_src = os.path.join(td, "live_payload.dat")
        f_bytes = os.urandom(32768)
        f_sha = hashlib.sha256(f_bytes).hexdigest()
        with open(f_src, "wb") as f:
            f.write(f_bytes)
        rc, out, err = run_cli(["p2p", "send-file", w2_id, f_src, "--name", "live_payload.dat", "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc, 0, f"live p2p send-file failed: {err}")
        assert_eq(json.loads(out)["sha256"], f_sha)
        assert_eq(hashlib.sha256(open(os.path.join(rx_dir, "live_payload.dat"), "rb").read()).hexdigest(), f_sha)

        # Live doctor + live mcp check
        rc, out, err = run_cli(["doctor", "--skip-stun", "--json"], env_home=h_w1, api_url=base_url)
        assert_eq(rc, 0, f"live doctor: {out} {err}")
        assert_eq(json.loads(out)["ok"], True)

        env_mcp = os.environ.copy()
        env_mcp["FATEXT_HOME"] = h_w2
        mproc = subprocess.Popen([CLI_BIN, "--api", base_url, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_mcp)
        try:
            mcp_call(mproc, 1, "initialize", {})
            r_s = mcp_call(mproc, 2, "tools/call", {"name": "fatext_search", "arguments": {"skill": "mcp", "online": True}})
            assert_eq(r_s["result"]["isError"], False, r_s)
            assert_true(w1_id in r_s["result"]["content"][0]["text"], r_s)
        finally:
            mproc.stdin.close()
            mproc.wait(timeout=5)

        print("ALL LIVE CROSS-REPO AGENT-PLATFORM E2E CHECKS PASSED.")
    finally:
        for h in daemons:
            run_cli(["daemon", "stop", "--json"], env_home=h, api_url=base_url, timeout=10)
        if srv.poll() is None:
            srv.terminate()
            srv.wait(timeout=5)
        shutil.rmtree(td, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server-bin", default="", help="Optional path to real fatext-server binary for live cross-repo E2E")
    args = ap.parse_args()
    if args.server_bin:
        run_live_server_mode(args.server_bin)
    else:
        run_mock_mode()


if __name__ == "__main__":
    main()
