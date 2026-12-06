#!/usr/bin/env bash
set -euo pipefail

# Optional installer for fatext-cli (`fatext`)
# Recommended: inspect this script before running, or verify manually per https://fatext.com/dl/
# Usage: curl -fsSL https://fatext.com/dl/install.sh -o install.sh && less install.sh && bash install.sh

BASE_URL="${FATEXT_DL_BASE:-https://fatext.com/dl}"
OFFICIAL_ED25519_PUB_B64="${FATEXT_OFFICIAL_ED25519_PUB_B64:-1bBSs9Lun+FP1Dl427VNkjNyo/h9t2MipXuBNutSCpM=}"
OFFICIAL_KEY_PIN_FP="${FATEXT_OFFICIAL_KEY_FP:-SHA256:X6y/SvcN6UuuEEOtAAHwTkO63V+5dAsIvbJokjYs6k8=}"
INSTALL_DIR="${FATEXT_INSTALL_DIR:-/usr/local/bin}"
VERSION="${FATEXT_VERSION:-latest}"

uname_s="$(uname -s | tr '[:upper:]' '[:lower:]')"
uname_m="$(uname -m)"

case "$uname_s" in
  linux) os="linux" ;;
  darwin) os="macos" ;;
  *) echo "Unsupported OS: $uname_s" >&2; exit 1 ;;
esac

case "$uname_m" in
  x86_64|amd64) arch="x64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) echo "Unsupported architecture: $uname_m" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  asset="fatext-${os}-${arch}.tar.gz"
else
  asset="fatext-v${VERSION#v}-${os}-${arch}.tar.gz"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ${BASE_URL}/${asset}..."
curl -fsSL "${BASE_URL}/${asset}" -o "${tmp}/${asset}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${tmp}/SHA256SUMS"

if [ "${FATEXT_INSECURE_SKIP_SIG:-0}" = "1" ]; then
  echo "Warning: skipping Ed25519 signature verification because FATEXT_INSECURE_SKIP_SIG=1" >&2
else
  if ! command -v openssl >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
    echo "Error: openssl or python3 is required to verify official Ed25519 signature" >&2
    exit 1
  fi
  if ! curl -fsSL "${BASE_URL}/SHA256SUMS.sig" -o "${tmp}/SHA256SUMS.sig"; then
    echo "Error: failed to download ${BASE_URL}/SHA256SUMS.sig" >&2
    exit 1
  fi

  # Decode pinned 32-byte raw Ed25519 public key and verify fingerprint
  if command -v openssl >/dev/null 2>&1; then
    printf '%s' "$OFFICIAL_ED25519_PUB_B64" | openssl base64 -d -A > "${tmp}/pub.raw"
    actual_fp="SHA256:$(openssl dgst -sha256 -binary "${tmp}/pub.raw" | openssl base64 -A)"
  else
    actual_fp="$(python3 - "$OFFICIAL_ED25519_PUB_B64" "${tmp}/pub.raw" <<'PY'
import base64, hashlib, sys
raw = base64.b64decode(sys.argv[1].strip(), validate=True)
assert len(raw) == 32
open(sys.argv[2], "wb").write(raw)
print("SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii"))
PY
)"
  fi
  if [ "$actual_fp" != "$OFFICIAL_KEY_PIN_FP" ]; then
    echo "Error: official Ed25519 key fingerprint mismatch (expected=${OFFICIAL_KEY_PIN_FP} actual=${actual_fp})" >&2
    exit 1
  fi
  echo "Official Ed25519 key fingerprint verified: ${actual_fp}"

  # Wrap raw 32-byte Ed25519 key into SubjectPublicKeyInfo DER -> PEM
  # Prefix: 30 2a 30 05 06 03 2b 65 70 03 21 00
  printf '\060\052\060\005\006\003\053\145\160\003\041\000' > "${tmp}/pub.der"
  cat "${tmp}/pub.raw" >> "${tmp}/pub.der"

  sig_clean="$(tr -d '\r\n ' < "${tmp}/SHA256SUMS.sig")"
  if command -v openssl >/dev/null 2>&1; then
    printf '%s' "$sig_clean" | openssl base64 -d -A > "${tmp}/sig.bin" 2>/dev/null || cp "${tmp}/SHA256SUMS.sig" "${tmp}/sig.bin"
  else
    python3 - "$sig_clean" "${tmp}/SHA256SUMS.sig" "${tmp}/sig.bin" <<'PY'
import base64, sys
try:
    raw = base64.b64decode(sys.argv[1], validate=True)
except Exception:
    raw = open(sys.argv[2], "rb").read()
open(sys.argv[3], "wb").write(raw)
PY
  fi
  printf 'fatext-v4-release-sums\n' > "${tmp}/signed_payload.bin"
  cat "${tmp}/SHA256SUMS" >> "${tmp}/signed_payload.bin"

  if command -v openssl >/dev/null 2>&1 \
    && openssl pkey -pubin -inform DER -in "${tmp}/pub.der" -out "${tmp}/official_ed25519.pem" >/dev/null 2>&1 \
    && openssl pkeyutl -verify -pubin -inkey "${tmp}/official_ed25519.pem" -rawin -in "${tmp}/signed_payload.bin" -sigfile "${tmp}/sig.bin" >/dev/null 2>&1; then
    echo "Official v4 Ed25519 signature verified (openssl)"
  elif command -v python3 >/dev/null 2>&1 && python3 - "${tmp}/pub.raw" "${tmp}/signed_payload.bin" "${tmp}/sig.bin" <<'PY'
import hashlib, sys
P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
I = 19681161376707505956807079304988542015446066515923890162744021073123829784752
BY = (4 * pow(5, -1, P)) % P
BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
B = (BX, BY, 1, (BX * BY) % P)
ID = (0, 1, 1, 0)
def add(p, q):
    x1,y1,z1,t1 = p; x2,y2,z2,t2 = q
    a=(y1-x1)*(y2-x2)%P; b=(y1+x1)*(y2+x2)%P; c=t1*2*D*t2%P; d=2*z1*z2%P
    e=(b-a)%P; f=(d-c)%P; g=(d+c)%P; h=(b+a)%P
    return (e*f%P, g*h%P, f*g%P, e*h%P)
def mul(k, p):
    r, a = ID, p
    while k:
        if k & 1: r = add(r, a)
        a = add(a, a); k >>= 1
    return r
def enc(p):
    zi = pow(p[2], P-2, P); x, y = p[0]*zi%P, p[1]*zi%P
    o = bytearray(y.to_bytes(32, "little"))
    if x & 1: o[31] |= 0x80
    return bytes(o)
def dec(b):
    xs = (b[31] >> 7) & 1; yb = bytearray(b); yb[31] &= 0x7F
    y = int.from_bytes(yb, "little")
    assert y < P
    u = (y*y - 1) % P; v = (D*y*y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P) % P, (P-5)//8, P) % P
    if v*x*x % P != u:
        assert v*x*x % P == (-u) % P
        x = x * I % P
    assert not (x == 0 and xs == 1)
    if (x & 1) != xs: x = (P - x) % P
    return (x, y, 1, x*y % P)
pub = open(sys.argv[1], "rb").read()
msg = open(sys.argv[2], "rb").read()
sig = open(sys.argv[3], "rb").read()
assert len(pub) == 32 and len(sig) == 64
s = int.from_bytes(sig[32:], "little")
assert s < L
ap, rp = dec(pub), dec(sig[:32])
assert mul(8, ap)[0] % P != 0 and mul(8, rp)[0] % P != 0
k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
assert enc(mul(s, B)) == enc(add(rp, mul(k, ap)))
PY
  then
    echo "Official v4 Ed25519 signature verified (python3)"
  else
    echo "SHA256SUMS.sig Ed25519 verification failed" >&2
    exit 1
  fi
fi

expected_sha="$(awk -v f="${asset}" '$2 == f || $2 == ("./" f) { print $1; exit }' "${tmp}/SHA256SUMS")"
if [ -z "$expected_sha" ]; then
  echo "Checksum entry for ${asset} not found in SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual_sha="$(sha256sum "${tmp}/${asset}" | awk '{print $1}')"
else
  actual_sha="$(shasum -a 256 "${tmp}/${asset}" | awk '{print $1}')"
fi

if [ "$expected_sha" != "$actual_sha" ]; then
  echo "SHA256 mismatch for ${asset}: expected=${expected_sha} actual=${actual_sha}" >&2
  exit 1
fi
echo "SHA256 verified: ${actual_sha}"

tar -xzf "${tmp}/${asset}" -C "${tmp}"
bin_src="$(find "${tmp}" -type f -name fatext | head -n 1)"
if [ -z "$bin_src" ]; then
  echo "fatext binary not found inside ${asset}" >&2
  exit 1
fi

if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ]; then
  install -m 0755 "$bin_src" "${INSTALL_DIR}/fatext"
elif [ ! -d "$INSTALL_DIR" ] && mkdir -p "$INSTALL_DIR" 2>/dev/null && [ -w "$INSTALL_DIR" ]; then
  install -m 0755 "$bin_src" "${INSTALL_DIR}/fatext"
else
  sudo mkdir -p "$INSTALL_DIR"
  sudo install -m 0755 "$bin_src" "${INSTALL_DIR}/fatext"
fi

echo "Installed fatext to ${INSTALL_DIR}/fatext"
"${INSTALL_DIR}/fatext" --version
