#!/usr/bin/env bash
# Build rootfs.img: Alpine ARM64 ext4 with /sbin/guest-agent as PID 1 /init,
# go/bun/uv runtimes, and the ephemeral MITM Root CA in the trust store.
set -euo pipefail
cd "$(dirname "$0")/.."

export PATH="/opt/homebrew/opt/e2fsprogs/sbin:$PATH"
command -v mkfs.ext4 >/dev/null || { echo "mkfs.ext4 missing (brew install e2fsprogs)" >&2; exit 1; }
[[ -f bin/guest-agent ]] || { echo "bin/guest-agent missing (mise run build-guest)" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/rootfs"
mkdir -p "$ROOT"/{sbin,etc/ssl/certs,usr/local/bin,workspace,var/tmp,dev,proc,sys,tmp}

install -m 0755 bin/guest-agent "$ROOT/sbin/guest-agent"

# Ephemeral MITM Root CA baked into the trust store (written by sandboxd).
CA_PEM="var/sandboxes/sandbox-root-ca.pem"
if [[ -f "$CA_PEM" ]]; then
  cp "$CA_PEM" "$ROOT/etc/ssl/certs/sandbox-root-ca.pem"
else
  echo "!! warning: $CA_PEM missing; run sandboxd once or regenerate" >&2
fi
cat "$ROOT"/etc/ssl/certs/*.pem > "$ROOT/etc/ssl/certs/ca-certificates.crt" 2>/dev/null || true

# Polyglot runtimes (ARM64). Pinned URLs kept simple; extend as needed.
echo ">> installing go/bun/uv for linux/arm64"
curl -fSL "https://go.dev/dl/go1.23.4.linux-arm64.tar.gz" -o "$WORK/go.tgz"
mkdir -p "$ROOT/usr/local/go"
tar -xzf "$WORK/go.tgz" -C "$ROOT/usr/local/go" --strip-components=1
curl -fSL "https://github.com/oven-sh/bun/releases/latest/download/bun-linux-aarch64.zip" -o "$WORK/bun.zip"
unzip -o -q "$WORK/bun.zip" -d "$WORK/bun"
install -m 0755 "$WORK/bun/bun-linux-aarch64/bun" "$ROOT/usr/local/bin/bun"
curl -fSL "https://github.com/astral-sh/uv/releases/latest/download/uv-aarch64-unknown-linux-musl.tar.gz" -o "$WORK/uv.tgz"
tar -xzf "$WORK/uv.tgz" -C "$WORK"
install -m 0755 "$WORK"/uv-aarch64-unknown-linux-musl/uv "$ROOT/usr/local/bin/uv"
ln -sf /usr/local/go/bin/go "$ROOT/usr/local/bin/go"

cat > "$ROOT/init" <<'INIT'
#!/bin/busybox sh
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
export UV_NATIVE_TLS=true
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
exec /sbin/guest-agent
INIT
chmod 0755 "$ROOT/init"
cat > "$ROOT/etc/profile" <<'PROF'
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
export UV_NATIVE_TLS=true
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
PROF

SIZE_MB=512
dd if=/dev/zero of=rootfs.img bs=1m count=$SIZE_MB status=none
mkfs.ext4 -q -d "$ROOT" rootfs.img
echo ">> rootfs.img built ($(du -h rootfs.img | cut -f1))"
