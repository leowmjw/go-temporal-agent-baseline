#!/usr/bin/env bash
# Download and extract the Alpine ARM64 `virt` kernel (vmlinux) and initrd
# (initrd.img) for Apple Virtualization.framework (Code-Hex/vz/v4), with
# strict SHA-256 integrity verification and artifact validation.
set -euo pipefail
cd "$(dirname "$0")/.."

ALPINE_FLAVOR="${ALPINE_FLAVOR:-3.21}"
BASE="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_FLAVOR}/releases/aarch64"
KERNEL_OUT_DIR="${KERNEL_OUT_DIR:-.}"

WORK=$(mktemp -d)
MOUNTED_VOL=""

cleanup() {
  if [[ -n "$MOUNTED_VOL" && -d "$MOUNTED_VOL" ]]; then
    hdiutil detach "$MOUNTED_VOL" -quiet >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

verify_sha256() {
  local expected="$1" file="$2" source_label="$3"
  expected="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "!! invalid SHA-256 digest from ${source_label}: '${expected}'" >&2
    exit 1
  fi
  local dir base
  dir="$(dirname "$file")"
  base="$(basename "$file")"
  echo ">> verifying SHA-256 (${source_label})"
  if command -v shasum >/dev/null 2>&1; then
    (cd "$dir" && printf '%s  %s\n' "$expected" "$base" | shasum -a 256 -c -) || {
      echo "!! SHA-256 checksum mismatch for ${base} (${source_label})" >&2
      exit 1
    }
  elif command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && printf '%s  %s\n' "$expected" "$base" | sha256sum -c -) || {
      echo "!! SHA-256 checksum mismatch for ${base} (${source_label})" >&2
      exit 1
    }
  else
    echo "!! neither shasum nor sha256sum available for checksum verification" >&2
    exit 1
  fi
}

# Resolve the latest published alpine-virt ISO for this flavor (or pin
# ALPINE_VERSION=x.y.z to force a specific release).
if [[ -n "${ALPINE_VERSION:-}" ]]; then
  IMG="alpine-virt-${ALPINE_VERSION}-aarch64.iso"
else
  IMG=$(curl -fsSL "${BASE}/" \
    | grep -oE 'alpine-virt-[0-9.]+-aarch64\.iso' | sort -V | tail -1)
  [[ -n "$IMG" ]] || { echo "!! could not resolve alpine-virt release from ${BASE}/" >&2; exit 1; }
fi

ISO_PATH="$WORK/$IMG"
echo ">> fetching ${BASE}/${IMG}"
curl -fsSL -o "$ISO_PATH" "${BASE}/${IMG}"
[[ -s "$ISO_PATH" ]] || { echo "!! downloaded ISO is empty: $ISO_PATH" >&2; exit 1; }

# Fail-closed SHA-256 verification before mounting or extracting.
if [[ -n "${ALPINE_ISO_SHA256:-}" ]]; then
  verify_sha256 "$ALPINE_ISO_SHA256" "$ISO_PATH" "ALPINE_ISO_SHA256"
else
  SHA_URL="${BASE}/${IMG}.sha256"
  SHA_FILE="$WORK/${IMG}.sha256"
  echo ">> fetching official Alpine checksum ${SHA_URL}"
  curl -fsSL -o "$SHA_FILE" "$SHA_URL" || {
    echo "!! failed to fetch upstream checksum ${SHA_URL}; refusing to proceed unverified" >&2
    exit 1
  }
  EXPECTED_SHA=$(awk 'NF >= 1 {print $1; exit}' "$SHA_FILE" || true)
  verify_sha256 "$EXPECTED_SHA" "$ISO_PATH" "official Alpine ${IMG}.sha256"
fi

# Extract vmlinux + initrd.img. Prefer direct ISO9660 extraction via bsdtar
# (no mount needed, works cleanly on macOS and Linux); fall back to hdiutil
# attach/detach if needed.
mkdir -p "$WORK/iso"
VMLINUX_TMP="$WORK/vmlinux"
INITRD_TMP="$WORK/initrd.img"

echo ">> extracting vmlinux + initrd.img from ${IMG}"
EXTRACTED=0
if tar -xf "$ISO_PATH" -C "$WORK/iso" boot/vmlinuz-virt boot/initramfs-virt 2>/dev/null \
   && [[ -f "$WORK/iso/boot/vmlinuz-virt" && -f "$WORK/iso/boot/initramfs-virt" ]]; then
  cp "$WORK/iso/boot/vmlinuz-virt" "$VMLINUX_TMP"
  cp "$WORK/iso/boot/initramfs-virt" "$INITRD_TMP"
  chmod 0644 "$VMLINUX_TMP" "$INITRD_TMP"
  EXTRACTED=1
fi

if [[ "$EXTRACTED" -ne 1 ]]; then
  if ! command -v hdiutil >/dev/null 2>&1; then
    echo "!! failed to extract ISO via tar and hdiutil is unavailable" >&2
    exit 1
  fi
  echo ">> falling back to hdiutil attach"
  BEFORE_VOLS=$(ls -1 /Volumes 2>/dev/null || true)
  hdiutil attach "$ISO_PATH" -nobrowse -quiet
  AFTER_VOLS=$(ls -1 /Volumes 2>/dev/null || true)
  NEW_VOL_NAME=$(comm -13 <(printf '%s\n' "$BEFORE_VOLS") <(printf '%s\n' "$AFTER_VOLS") | head -1 || true)
  if [[ -n "$NEW_VOL_NAME" ]]; then
    MOUNTED_VOL="/Volumes/$NEW_VOL_NAME"
  else
    MOUNTED_VOL=$(ls -d /Volumes/alpine-virt-* 2>/dev/null | tail -1 || true)
    if [[ -z "$MOUNTED_VOL" ]]; then
      MOUNTED_VOL=$(ls -d /Volumes/*lpine* 2>/dev/null | tail -1 || true)
    fi
  fi
  [[ -n "$MOUNTED_VOL" && -d "$MOUNTED_VOL" ]] || {
    echo "!! could not find mounted alpine volume" >&2
    exit 1
  }
  [[ -f "$MOUNTED_VOL/boot/vmlinuz-virt" && -f "$MOUNTED_VOL/boot/initramfs-virt" ]] || {
    echo "!! expected boot/vmlinuz-virt and boot/initramfs-virt missing in $MOUNTED_VOL" >&2
    exit 1
  }
  cp "$MOUNTED_VOL/boot/vmlinuz-virt" "$VMLINUX_TMP"
  cp "$MOUNTED_VOL/boot/initramfs-virt" "$INITRD_TMP"
  chmod 0644 "$VMLINUX_TMP" "$INITRD_TMP"
  hdiutil detach "$MOUNTED_VOL" -quiet
  MOUNTED_VOL=""
fi

# Validate extracted kernel and initrd are non-empty and valid Linux ARM64
# artifacts before moving them into the repository root.
echo ">> validating extracted kernel and initrd artifacts"
validate_artifacts() {
  local vml="$1" initrd="$2"
  [[ -s "$vml" ]] || { echo "!! extracted vmlinux is missing or empty" >&2; return 1; }
  [[ -s "$initrd" ]] || { echo "!! extracted initrd.img is missing or empty" >&2; return 1; }

  local vml_sz initrd_sz
  vml_sz=$(wc -c < "$vml" | tr -d ' ')
  initrd_sz=$(wc -c < "$initrd" | tr -d ' ')
  if (( vml_sz < 1048576 )); then
    echo "!! extracted vmlinux unexpectedly small (${vml_sz} bytes)" >&2
    return 1
  fi
  if (( initrd_sz < 1048576 )); then
    echo "!! extracted initrd.img unexpectedly small (${initrd_sz} bytes)" >&2
    return 1
  fi

  if ! command -v file >/dev/null 2>&1; then
    echo "!! 'file' utility missing; cannot verify kernel/initrd artifact types" >&2
    return 1
  fi

  local vml_type initrd_type
  vml_type=$(file -b "$vml")
  initrd_type=$(file -b "$initrd")
  echo "   vmlinux  file: ${vml_type}"
  echo "   initrd   file: ${initrd_type}"

  # Validate Linux ARM64 kernel image (EFI PE32+ Aarch64 zboot or raw ARM64 Image / compressed kernel).
  printf '%s\n' "$vml_type" | grep -qiE 'Aarch64|ARM aarch64|ARM64|Linux kernel' || {
    echo "!! vmlinux does not look like an ARM64 Linux kernel: ${vml_type}" >&2
    return 1
  }
  python3 - "$vml" <<'PY'
import sys
data = open(sys.argv[1], "rb").read(8192)
valid = (
    data[:2] == b"MZ"                   # ARM64 EFI stub PE/COFF kernel (Alpine vmlinuz-virt)
    or b"ARM\x64" in data               # Raw ARM64 Linux Image header
    or data[:2] == b"\x1f\x8b"          # gzip-compressed kernel
    or data[:4] == b"\x28\xb5\x2f\xfd"  # zstd-compressed kernel
    or data[:6] == b"\xfd7zXZ\x00"      # xz-compressed kernel
    or data[:4] == b"\x02\x21\x4c\x18"  # lz4-compressed kernel
)
if not valid:
    sys.stderr.write(f"!! unrecognized vmlinux magic bytes: {data[:16].hex()}\n")
    sys.exit(1)
PY

  # Validate Linux initramfs artifact (gzip/zstd/xz/lz4/cpio) and readable archive.
  printf '%s\n' "$initrd_type" | grep -qiE 'gzip compressed|Zstandard|XZ compressed|LZ4|cpio archive' || {
    echo "!! initrd.img does not look like a valid initramfs archive: ${initrd_type}" >&2
    return 1
  }
  python3 - "$initrd" <<'PY'
import sys
data = open(sys.argv[1], "rb").read(64)
valid = (
    data[:2] == b"\x1f\x8b"             # gzip initramfs
    or data[:4] == b"\x28\xb5\x2f\xfd"  # zstd initramfs
    or data[:6] == b"\xfd7zXZ\x00"      # xz initramfs
    or data[:4] == b"\x02\x21\x4c\x18"  # lz4 initramfs
    or data[:6] in (b"070701", b"070702") # raw cpio newc initramfs
)
if not valid:
    sys.stderr.write(f"!! unrecognized initrd.img magic bytes: {data[:16].hex()}\n")
    sys.exit(1)
PY

  if gzip -t "$initrd" 2>/dev/null; then
    if command -v cpio >/dev/null 2>&1; then
      if ! gzip -dc "$initrd" | cpio -it 2>/dev/null | grep -qE '(^|/)init$|^bin/(busybox|sh)$'; then
        echo "!! decompressed initrd.img does not contain init or busybox/sh" >&2
        return 1
      fi
    fi
  fi
}

validate_artifacts "$VMLINUX_TMP" "$INITRD_TMP"

mkdir -p "$KERNEL_OUT_DIR"
install -m 0644 "$VMLINUX_TMP" "$KERNEL_OUT_DIR/vmlinux"
install -m 0644 "$INITRD_TMP" "$KERNEL_OUT_DIR/initrd.img"

ls -lh "$KERNEL_OUT_DIR/vmlinux" "$KERNEL_OUT_DIR/initrd.img"
if command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "$KERNEL_OUT_DIR/vmlinux" "$KERNEL_OUT_DIR/initrd.img"
elif command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$KERNEL_OUT_DIR/vmlinux" "$KERNEL_OUT_DIR/initrd.img"
fi
echo ">> kernel artifacts ready and verified"
