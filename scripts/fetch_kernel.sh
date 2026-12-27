#!/usr/bin/env bash
# Download and decompress the Alpine ARM64 `virt` kernel + initrd for vz/v4.
set -euo pipefail
cd "$(dirname "$0")/.."

ALPINE_FLAVOR="${ALPINE_FLAVOR:-3.21}"
BASE="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_FLAVOR}/releases/aarch64"

# Resolve the latest published alpine-virt ISO for this flavor (or pin
# ALPINE_VERSION=x.y.z to force a specific release).
if [[ -n "${ALPINE_VERSION:-}" ]]; then
  IMG="alpine-virt-${ALPINE_VERSION}-aarch64.iso"
else
  IMG=$(curl -fsSL "${BASE}/" \
    | grep -oE 'alpine-virt-[0-9.]+-aarch64\.iso' | sort -V | tail -1)
  [[ -n "$IMG" ]] || { echo "could not resolve alpine-virt release" >&2; exit 1; }
fi

echo ">> fetching ${BASE}/${IMG}"
curl -fSL -o /tmp/alpine-virt.iso "${BASE}/${IMG}"

echo ">> extracting vmlinux + initrd.img"
hdiutil attach /tmp/alpine-virt.iso -nobrowse -quiet
VOL=$(ls -d /Volumes/alpine-virt-* 2>/dev/null | head -1)
if [[ -z "$VOL" ]]; then
  VOL=$(ls -d /Volumes/*lpine* 2>/dev/null | head -1)
fi
[[ -n "$VOL" ]] || { echo "could not find mounted alpine volume" >&2; exit 1; }
cp "$VOL/boot/vmlinuz-virt" vmlinux
cp "$VOL/boot/initramfs-virt" initrd.img
hdiutil detach "$VOL" -quiet

ls -lh vmlinux initrd.img
echo ">> kernel artifacts ready"
