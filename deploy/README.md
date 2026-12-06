# Fatext v4.2 Production VPS Deployment Guide

This guide deploys the **Fatext v4.2** architecture on Linux VPS infrastructure:

1. **Static Trust Anchor (`fatext.com`)** — pure static HTML/JSON/specs/proofs served via Nginx (`zero dynamic upstream`).
2. **Official or Self-Hosted Homeserver** (e.g. `social.fatext.com` or `social.example.com`) — single-binary `fatext daemon --homeserver` behind HTTPS TLS termination.

---

## Part 1: Static Trust Anchor (`fatext.com`) via Nginx

### Option A: Unpack Release Bundle Directly
```bash
sudo mkdir -p /var/www/fatext/www
curl -fsSL https://github.com/xulang-org/fatext/releases/download/static-v4.2.0/fatext-static-static-v4.2.0.tar.gz -o /tmp/fatext-static.tar.gz
sudo tar -xzf /tmp/fatext-static.tar.gz -C /var/www/fatext/www
sudo chown -R www-data:www-data /var/www/fatext/www
```

### Option B: Build & Production-Sign with Cold Key (Offline Recommended)
Run on your offline signing machine using your production Ed25519 seed (`64-hex`):
```bash
git clone https://github.com/xulang-org/fatext.git && cd fatext
make site
FATEXT_PRODUCTION=1 FATEXT_OFFICIAL_KEY_SEED_HEX="<64-hex>" \
  python3 scripts/sign_static_artifacts.py --www www --production
make verify
rsync -avz --delete www/ user@vps:/var/www/fatext/www/
```

Install the hardened Nginx configuration from `fatext/deploy/nginx-static.conf` (add your TLS `ssl_certificate` / `ssl_certificate_key` directives or Certbot block) and reload Nginx:
```bash
sudo nginx -t && sudo systemctl reload nginx
```

---

## Part 2: Homeserver (`social.fatext.com`) — Option 1: Docker Compose + Caddy (Recommended)

Caddy handles automatic Let's Encrypt HTTPS certificates and forwards `/.well-known/*`, `/v4/*`, and `/`:

```bash
# Ensure build/fatext (linux-x64 or linux-arm64 release binary) is in ./build/fatext:
mkdir -p build
curl -fsSL https://github.com/xulang-org/fatext-cli/releases/download/v2.3.0/fatext-v2.3.0-linux-x64.tar.gz \
  | tar -xz -C build fatext

export FATEXT_DOMAIN="social.fatext.com"
export FATEXT_PUBLIC_URL="https://social.fatext.com"
export FATEXT_SERVER_NAME="Fatext Official Homeserver"

cd deploy
docker compose up -d --build
```

For official flagship mode (`--mode official`), override the entrypoint or systemd service flags below with `--mode official`.

---

## Part 3: Homeserver — Option 2: Native Binary + systemd + Nginx

```bash
> Note: Behind Caddy (`docker-compose.yml`), `FATEXT_ALLOW_INSECURE_HTTP=1` is set on the internal Homeserver container because Caddy terminates TLS at `:443`. When running the Docker image directly without a TLS-terminating proxy, provide `--tls-cert` / `--tls-key` (or `FATEXT_TLS_CERT` / `FATEXT_TLS_KEY`) or explicitly pass `--allow-insecure-http`.

# 1. Install release binary
curl -fsSL https://github.com/xulang-org/fatext-cli/releases/download/v2.3.0/fatext-v2.3.0-linux-x64.tar.gz -o /tmp/fatext.tar.gz
sudo tar -xzf /tmp/fatext.tar.gz -C /usr/local/bin fatext
sudo chmod 0755 /usr/local/bin/fatext

# 2. Create service account & initialize server identity (production 22-bit PoW)
sudo useradd -r -m -d /var/lib/fatext -s /usr/sbin/nologin fatext
sudo -u fatext /usr/local/bin/fatext --home /var/lib/fatext init --offline --pow-bits 22 --name "Fatext Official"

# 3. Install hardened systemd unit
sudo cp deploy/fatext-homeserver.service /etc/systemd/system/fatext-homeserver.service
# Edit --public-url (and add --mode official for flagship node) in /etc/systemd/system/fatext-homeserver.service
sudo systemctl daemon-reload
sudo systemctl enable --now fatext-homeserver
```

Configure Nginx HTTPS reverse proxy for `social.fatext.com` → `http://127.0.0.1:19440`:
```nginx
server {
    listen 443 ssl http2;
    server_name social.fatext.com;

    location / {
        proxy_pass http://127.0.0.1:19440;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

### Post-Deploy Verification
```bash
curl -fsS https://social.fatext.com/.well-known/fatext-homeserver.json
curl -fsS https://social.fatext.com/v4/kt/head
curl -fsSI https://fatext.com/.well-known/relays.json.sig
```
