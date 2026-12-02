FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN groupadd -r fatext && useradd -r -g fatext -d /var/lib/fatext -s /usr/sbin/nologin fatext

# Build or copy prebuilt single static/dynamic binary `build/fatext`
COPY build/fatext /usr/local/bin/fatext
RUN chmod 0755 /usr/local/bin/fatext && mkdir -p /var/lib/fatext && chown -R fatext:fatext /var/lib/fatext

USER fatext
WORKDIR /var/lib/fatext
VOLUME ["/var/lib/fatext"]
EXPOSE 19440

ENV FATEXT_LISTEN="0.0.0.0:19440"
ENV FATEXT_PUBLIC_URL="https://social.example.com"
ENV FATEXT_SERVER_NAME="Community Homeserver"
ENV FATEXT_MIN_POW_BITS="22"

ENTRYPOINT ["/bin/sh", "-c", "exec /usr/local/bin/fatext daemon --homeserver --listen \"$FATEXT_LISTEN\" --home /var/lib/fatext --public-url \"$FATEXT_PUBLIC_URL\" --server-name \"$FATEXT_SERVER_NAME\" --min-pow-bits \"$FATEXT_MIN_POW_BITS\""]
