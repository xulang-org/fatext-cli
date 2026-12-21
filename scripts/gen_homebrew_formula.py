#!/usr/bin/env python3
"""Generate a Homebrew Formula/fatext.rb from VERSION and SHA256SUMS."""

import argparse
import os
import re
import sys
import urllib.request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BASE_URL = "https://fatext.com/dl"

TARGETS = [
    ("macos", "arm64", "macos_arm64"),
    ("macos", "x64", "macos_x64"),
    ("linux", "arm64", "linux_arm64"),
    ("linux", "x64", "linux_x64"),
]


def parse_sha256sums(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(\./)?(.+)$", line)
        if m:
            out[m.group(3).strip()] = m.group(1).lower()
    return out


def render_formula(version: str, base_url: str, shas: dict[str, str]) -> str:
    ver = version.lstrip("v").strip()
    dl = base_url.rstrip("/")

    def url_for(os_name: str, arch: str) -> str:
        return f"{dl}/fatext-v{ver}-{os_name}-{arch}.tar.gz"

    return f'''# typed: false
# frozen_string_literal: true

class Fatext < Formula
  desc "Single-binary CLI client for fatext.com (E2EE messaging, MCP, P2P tunnels)"
  homepage "https://fatext.com"
  version "{ver}"
  license :cannot_represent

  on_macos do
    on_arm do
      url "{url_for("macos", "arm64")}"
      sha256 "{shas["macos_arm64"]}"
    end

    on_intel do
      url "{url_for("macos", "x64")}"
      sha256 "{shas["macos_x64"]}"
    end
  end

  on_linux do
    on_arm do
      url "{url_for("linux", "arm64")}"
      sha256 "{shas["linux_arm64"]}"
    end

    on_intel do
      url "{url_for("linux", "x64")}"
      sha256 "{shas["linux_x64"]}"
    end
  end

  def install
    bin.install "fatext"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/fatext --version")
  end
end
'''


OFFICIAL_ED25519_PUB_B64 = "mX5WRLYV73ppLM2k5t9DZtqSB58GlrItWdiu4HJMySc="
OFFICIAL_KEY_PIN_FP = "SHA256:s8diHkv3wVKhSxvoB+SNb3IJaZ7BNMVEsxtyt/uFTD0="

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
_ED_SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752
_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return (e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P)


def _ed_mul(k: int, p):
    acc, addend, n = _ED_ID, p, k
    while n > 0:
        if n & 1:
            acc = _ed_add(acc, addend)
        addend = _ed_add(addend, addend)
        n >>= 1
    return acc


def _ed_encode(p) -> bytes:
    zinv = pow(p[2], _ED_P - 2, _ED_P)
    x, y = (p[0] * zinv) % _ED_P, (p[1] * zinv) % _ED_P
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


def _ed_decode(b: bytes):
    if len(b) != 32:
        raise ValueError("bad Ed25519 point length")
    x_sign = (b[31] >> 7) & 1
    yb = bytearray(b)
    yb[31] &= 0x7F
    y = int.from_bytes(yb, "little")
    if y >= _ED_P:
        raise ValueError("non-canonical y")
    u = (y * y - 1) % _ED_P
    v = (_ED_D * y * y + 1) % _ED_P
    x = (u * pow(v, 3, _ED_P) * pow((u * pow(v, 7, _ED_P)) % _ED_P, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 != u:
        if vx2 == (-u) % _ED_P:
            x = (x * _ED_SQRT_M1) % _ED_P
        else:
            raise ValueError("invalid Ed25519 point")
    if x == 0 and x_sign == 1:
        raise ValueError("negative zero x")
    if (x & 1) != x_sign:
        x = (_ED_P - x) % _ED_P
    return (x, y, 1, (x * y) % _ED_P)


def _ed_is_small_order(pt) -> bool:
    p2 = _ed_add(pt, pt)
    p4 = _ed_add(p2, p2)
    p8 = _ed_add(p4, p4)
    return (p8[0] % _ED_P) == 0


def verify_sums_ed25519(sums_bytes: bytes, sig_text: str, pub_b64: str = "") -> None:
    import base64
    import hashlib

    effective_pub = (pub_b64 or os.environ.get("FATEXT_OFFICIAL_ED25519_PUB_B64", OFFICIAL_ED25519_PUB_B64)).strip()
    pub_raw = base64.b64decode(effective_pub, validate=True)
    if len(pub_raw) != 32:
        raise ValueError("invalid Ed25519 public key length")
    actual_fp = "SHA256:" + base64.b64encode(hashlib.sha256(pub_raw).digest()).decode("ascii")
    expected_fp = os.environ.get("FATEXT_OFFICIAL_KEY_FP", OFFICIAL_KEY_PIN_FP).strip()
    if actual_fp != expected_fp:
        raise ValueError(f"official Ed25519 key fingerprint mismatch: expected={expected_fp} actual={actual_fp}")
    sig_raw = base64.b64decode(sig_text.strip(), validate=True)
    if len(sig_raw) != 64:
        raise ValueError("invalid Ed25519 signature length")
    s = int.from_bytes(sig_raw[32:64], "little")
    if s >= _ED_L:
        raise ValueError("non-canonical Ed25519 signature scalar")
    a_pt = _ed_decode(pub_raw)
    r_pt = _ed_decode(sig_raw[:32])
    if _ed_is_small_order(a_pt) or _ed_is_small_order(r_pt):
        raise ValueError("small-order Ed25519 point rejected")
    payload = b"fatext-v4-release-sums\n" + sums_bytes
    k = int.from_bytes(hashlib.sha512(sig_raw[:32] + pub_raw + payload).digest(), "little") % _ED_L
    lhs = _ed_mul(s, _ED_B)
    rhs = _ed_add(r_pt, _ed_mul(k, a_pt))
    if _ed_encode(lhs) != _ed_encode(rhs):
        raise ValueError("SHA256SUMS.sig Ed25519 verification failed")


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate Homebrew formula for fatext")
    ap.add_argument("--version", default="", help="Release version (defaults to VERSION file)")
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Download base URL")
    ap.add_argument("--sha256sums", default="", help="Path or URL to SHA256SUMS (default: <base-url>/SHA256SUMS)")
    ap.add_argument("--sig", default="", help="Path or URL to SHA256SUMS.sig (default: <sha256sums>.sig)")
    ap.add_argument("--skip-sig", action="store_true", help="Skip Ed25519 signature verification (testing only)")
    ap.add_argument("--out", default="", help="Output .rb path (default: stdout)")
    args = ap.parse_args()

    version = args.version.strip()
    if not version:
        with open(os.path.join(ROOT_DIR, "VERSION"), "r", encoding="utf-8") as f:
            version = f.read().strip()
    ver = version.lstrip("v")

    src = args.sha256sums.strip() or f"{args.base_url.rstrip('/')}/SHA256SUMS"
    if src.startswith("http://") or src.startswith("https://"):
        with urllib.request.urlopen(src, timeout=20) as resp:
            sums_bytes = resp.read()
    else:
        with open(src, "rb") as f:
            sums_bytes = f.read()
    if not args.skip_sig:
        sig_src = args.sig.strip() or (src + ".sig")
        if sig_src.startswith("http://") or sig_src.startswith("https://"):
            with urllib.request.urlopen(sig_src, timeout=20) as resp:
                sig_text = resp.read().decode("utf-8")
        else:
            with open(sig_src, "r", encoding="utf-8") as f:
                sig_text = f.read()
        verify_sums_ed25519(sums_bytes, sig_text)
    sums_text = sums_bytes.decode("utf-8")

    parsed = parse_sha256sums(sums_text)
    shas: dict[str, str] = {}
    missing: list[str] = []
    for os_name, arch, key in TARGETS:
        asset_ver = f"fatext-v{ver}-{os_name}-{arch}.tar.gz"
        asset_plain = f"fatext-{os_name}-{arch}.tar.gz"
        if asset_ver in parsed:
            shas[key] = parsed[asset_ver]
        elif asset_plain in parsed:
            shas[key] = parsed[asset_plain]
        else:
            missing.append(asset_ver)
    if missing:
        print(f"Missing SHA256SUMS entries: {', '.join(missing)}", file=sys.stderr)
        return 1

    formula = render_formula(ver, args.base_url, shas)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(formula)
    else:
        sys.stdout.write(formula)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
