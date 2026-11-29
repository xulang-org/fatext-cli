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
  license "MIT"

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


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate Homebrew formula for fatext")
    ap.add_argument("--version", default="", help="Release version (defaults to VERSION file)")
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Download base URL")
    ap.add_argument("--sha256sums", default="", help="Path or URL to SHA256SUMS (default: <base-url>/SHA256SUMS)")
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
            sums_text = resp.read().decode("utf-8")
    else:
        with open(src, "r", encoding="utf-8") as f:
            sums_text = f.read()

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
