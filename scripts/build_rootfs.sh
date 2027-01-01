#!/usr/bin/env bash
# Build rootfs.img: hardened Alpine ARM64 ext4 image containing /sbin/guest-agent
# as PID 1 (/init), verified runtimes (go, bun, uv) and Alpine build tools
# (ca-certificates, git, gcc, musl-dev, linux-headers, python3), seeded example
# workloads under /opt/seed-workspace, and the ephemeral MITM Root CA in
# /etc/ssl/certs/ca-certificates.crt.
set -euo pipefail
cd "$(dirname "$0")/.."

export PATH="/opt/homebrew/opt/e2fsprogs/sbin:$PATH"

command -v mkfs.ext4 >/dev/null 2>&1 || {
  echo "!! mkfs.ext4 missing (brew install e2fsprogs)" >&2
  exit 1
}
command -v debugfs >/dev/null 2>&1 || {
  echo "!! debugfs missing (brew install e2fsprogs)" >&2
  exit 1
}
command -v python3 >/dev/null 2>&1 || {
  echo "!! python3 is required to resolve and verify packages" >&2
  exit 1
}
command -v openssl >/dev/null 2>&1 || {
  echo "!! openssl is required to verify Alpine package signatures" >&2
  exit 1
}
command -v unzip >/dev/null 2>&1 || {
  echo "!! unzip missing (brew install unzip)" >&2
  exit 1
}
[[ -f bin/guest-agent ]] || {
  echo "!! bin/guest-agent missing (run: mise run build-guest)" >&2
  exit 1
}

SKIP_CHECKSUM="${SKIP_CHECKSUM:-0}"
ALLOW_MISSING_CA="${ALLOW_MISSING_CA:-0}"
ALPINE_FLAVOR="${ALPINE_FLAVOR:-3.21}"
ALPINE_PACKAGES="${ALPINE_PACKAGES:-ca-certificates git gcc musl-dev linux-headers python3}"
GO_VERSION="${GO_VERSION:-1.27.5}"
BUN_VERSION="${BUN_VERSION:-1.2.4}"
BUN_ASSET="${BUN_ASSET:-bun-linux-aarch64-musl.zip}"
UV_VERSION="${UV_VERSION:-0.6.3}"
WORK_DIR="${SANDBOX_WORK_DIR:-var/sandboxes}"
CA_PEM="${SANDBOX_CA_PEM:-$WORK_DIR/sandbox-root-ca.pem}"
ROOTFS_OUT="${ROOTFS_OUT:-rootfs.img}"

# Fail fast if the ephemeral MITM Root CA is missing or invalid (unless explicitly opted out).
if [[ ! -s "$CA_PEM" ]] || ! grep -q "BEGIN CERTIFICATE" "$CA_PEM"; then
  if [[ "$ALLOW_MISSING_CA" == "1" ]]; then
    echo "!! WARNING: ${CA_PEM} missing or invalid (ALLOW_MISSING_CA=1); system CA bundle will be kept, sandbox MITM TLS will fail until CA is minted and baked" >&2
  else
    echo "!! ERROR: ${CA_PEM} missing or not a valid PEM certificate." >&2
    echo "   Mint it first with 'mise run ca-init' (or './bin/sandboxd ca init --dir var/sandboxes')," >&2
    echo "   or explicitly set ALLOW_MISSING_CA=1 to build without the sandbox Root CA." >&2
    exit 1
  fi
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/rootfs"
mkdir -p "$ROOT"/{sbin,etc/ssl/certs,usr/local/bin,opt/seed-workspace/services,home/nobody,workspace,var/tmp,dev,proc,sys,tmp}

verify_sha256() {
  local expected="$1" file="$2" label="$3"
  expected="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "!! invalid SHA-256 digest for ${label}: '${expected}'" >&2
    exit 1
  fi
  local dir base
  dir="$(dirname "$file")"
  base="$(basename "$file")"
  if command -v shasum >/dev/null 2>&1; then
    (cd "$dir" && printf '%s  %s\n' "$expected" "$base" | shasum -a 256 -c -) || {
      echo "!! SHA-256 mismatch for ${label} (${base})" >&2
      exit 1
    }
  elif command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && printf '%s  %s\n' "$expected" "$base" | sha256sum -c -) || {
      echo "!! SHA-256 mismatch for ${label} (${base})" >&2
      exit 1
    }
  else
    echo "!! neither shasum nor sha256sum available for checksum verification" >&2
    exit 1
  fi
}

verify_sha256_file() {
  local shafile="$1" target_file="$2" entry_name="$3" label="$4"
  local expected
  expected=$(awk -v f="$entry_name" '($2 == f || $2 == "*" f) && NF >= 2 {print $1; exit}' "$shafile" || true)
  if [[ -z "$expected" ]]; then
    expected=$(awk 'NF >= 1 {print $1; exit}' "$shafile" || true)
  fi
  if [[ -z "$expected" ]]; then
    echo "!! could not locate checksum entry for '${entry_name}' in ${label}" >&2
    exit 1
  fi
  verify_sha256 "$expected" "$target_file" "$label"
}

# 1. Install static ARM64 guest-agent as /sbin/guest-agent.
install -m 0755 bin/guest-agent "$ROOT/sbin/guest-agent"

# 2. Download, verify, and extract Alpine ARM64 minirootfs (busybox, musl, apk keys, base CA bundle).
BASE="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_FLAVOR}/releases/aarch64"
MINIROOTFS=$(curl -fsSL "${BASE}/" \
  | grep -oE 'alpine-minirootfs-[0-9.]+-aarch64\.tar\.gz' | sort -V | tail -1)
[[ -n "$MINIROOTFS" ]] || { echo "!! could not resolve alpine-minirootfs release from ${BASE}/" >&2; exit 1; }

echo ">> fetching ${BASE}/${MINIROOTFS}"
curl -fsSL --retry 3 --connect-timeout 15 -o "$WORK/minirootfs.tgz" "${BASE}/${MINIROOTFS}"

if [[ -n "${ALPINE_MINIROOTFS_SHA256:-}" ]]; then
  verify_sha256 "$ALPINE_MINIROOTFS_SHA256" "$WORK/minirootfs.tgz" "ALPINE_MINIROOTFS_SHA256"
elif [[ "$SKIP_CHECKSUM" != "1" ]]; then
  curl -fsSL -o "$WORK/minirootfs.sha256" "${BASE}/${MINIROOTFS}.sha256" || {
    echo "!! failed to fetch ${BASE}/${MINIROOTFS}.sha256 (set ALPINE_MINIROOTFS_SHA256 or SKIP_CHECKSUM=1)" >&2
    exit 1
  }
  verify_sha256_file "$WORK/minirootfs.sha256" "$WORK/minirootfs.tgz" "$MINIROOTFS" "official Alpine ${MINIROOTFS}.sha256"
else
  echo "!! WARNING: SKIP_CHECKSUM=1 set; skipping upstream checksum verification for minirootfs" >&2
fi

echo ">> extracting ${MINIROOTFS}"
tar -xzf "$WORK/minirootfs.tgz" -C "$ROOT"

# 3. Install required Alpine packages (ca-certificates, git, gcc, musl-dev, linux-headers, python3)
#    cleanly on macOS without root by resolving transitive dependencies from official
#    Alpine APKINDEX.tar.gz, cryptographically verifying every .apk (RSA-4096 signature
#    against the minirootfs Alpine keys + APKINDEX control SHA-1 + .PKGINFO datahash SHA-256),
#    and safely extracting the data tar stream into $ROOT.
echo ">> installing Alpine packages into rootfs: ${ALPINE_PACKAGES}"
python3 - "$ROOT" "$ALPINE_FLAVOR" "$ALPINE_PACKAGES" "$WORK/apk-cache" <<'PY'
import base64
import concurrent.futures
import hashlib
import io
import os
import re
import subprocess
import sys
import tarfile
import urllib.parse
import zlib

root = os.path.abspath(sys.argv[1])
flavor = sys.argv[2]
wanted = sys.argv[3].split()
cache = os.path.abspath(sys.argv[4])
base = f"https://dl-cdn.alpinelinux.org/alpine/v{flavor}"
os.makedirs(cache, exist_ok=True)

def download(url, dest):
    if not os.path.exists(dest) or os.path.getsize(dest) == 0:
        subprocess.check_call(["curl", "-fsSL", "--retry", "2", "-o", dest, url])
    return dest

def split_gzip_streams(raw):
    streams = []
    pos = 0
    while pos < len(raw):
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(raw[pos:]) + d.flush()
        consumed = len(raw) - pos - len(d.unused_data)
        if consumed <= 0:
            raise RuntimeError("Failed to parse concatenated gzip stream in APK")
        streams.append((raw[pos:pos + consumed], out))
        pos += consumed
    return streams

def resolve_in_root(rel_parts):
    cur = root
    for part in rel_parts:
        nxt = os.path.join(cur, part)
        if os.path.islink(nxt):
            target = os.readlink(nxt)
            if os.path.isabs(target):
                cur = os.path.normpath(os.path.join(root, target.lstrip("/")))
            else:
                cand = os.path.normpath(os.path.join(cur, target))
                if not (cand == root or cand.startswith(root + os.sep)):
                    raise RuntimeError(f"Symlink escapes root: {nxt} -> {target}")
                cur = cand
        else:
            cur = nxt
        if not (cur == root or cur.startswith(root + os.sep)):
            raise RuntimeError(f"Path escapes root: {cur}")
    return cur

def safe_extract_tar(tf):
    for m in tf.getmembers():
        rel = os.path.normpath(m.name.lstrip("/"))
        if rel in ("", "."):
            continue
        parts = rel.split("/")
        if ".." in parts:
            raise RuntimeError(f"Unsafe tar member path: {m.name}")
        parent = resolve_in_root(parts[:-1])
        os.makedirs(parent, exist_ok=True)
        target = os.path.join(parent, parts[-1])
        if m.isdir():
            if os.path.islink(target):
                os.unlink(target)
            os.makedirs(target, exist_ok=True)
        elif m.issym():
            if os.path.lexists(target):
                if os.path.isdir(target) and not os.path.islink(target):
                    continue
                os.unlink(target)
            os.symlink(m.linkname, target)
        elif m.islnk():
            if os.path.lexists(target):
                os.unlink(target)
            link_parts = os.path.normpath(m.linkname.lstrip("/")).split("/")
            src = os.path.join(resolve_in_root(link_parts[:-1]), link_parts[-1])
            os.link(src, target)
        elif m.isfile():
            if os.path.lexists(target):
                if os.path.isdir(target) and not os.path.islink(target):
                    continue
                os.unlink(target)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src_f = tf.extractfile(m)
            with open(target, "wb") as dst_f:
                dst_f.write(src_f.read())
            mode = m.mode & 0o777
            os.chmod(target, (mode | 0o200) if mode else 0o644)
        elif m.isfifo():
            if os.path.lexists(target):
                os.unlink(target)
            os.mkfifo(target)

def parse_index(data, repo):
    pkgs, prov = {}, {}
    for block in data.decode("utf-8").strip().split("\n\n"):
        d = {"_repo": repo}
        for line in block.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                d[k] = v
        name = d.get("P")
        if not name:
            continue
        pkgs[name] = d
        prov.setdefault(name, []).append(name)
        for tok in d.get("p", "").split():
            prov.setdefault(re.split(r"[=<>~]", tok)[0], []).append(name)
    return pkgs, prov

all_pkgs, all_prov = {}, {}
for repo in ("main", "community"):
    idx_tgz = download(f"{base}/{repo}/aarch64/APKINDEX.tar.gz", os.path.join(cache, f"APKINDEX-{repo}.tar.gz"))
    with tarfile.open(idx_tgz, "r:gz") as tf:
        idx_txt = tf.extractfile("APKINDEX").read()
    p, pr = parse_index(idx_txt, repo)
    all_pkgs.update(p)
    for k, v in pr.items():
        all_prov.setdefault(k, []).extend(v)

installed, installed_prov = set(), set()
inst_path = os.path.join(root, "lib/apk/db/installed")
if os.path.exists(inst_path):
    for block in open(inst_path).read().strip().split("\n\n"):
        for line in block.splitlines():
            if line.startswith("P:"):
                installed.add(line[2:])
                installed_prov.add(line[2:])
            elif line.startswith("p:"):
                for tok in line[2:].split():
                    installed_prov.add(re.split(r"[=<>~]", tok)[0])
            elif line.startswith("D:") and line[2:].startswith("so:"):
                installed_prov.add(line[2:].split("=")[0])

queue = list(wanted)
seen, seen_prov = set(installed), set(installed_prov)
order, missing = [], []
while queue:
    dep = queue.pop(0).strip()
    if not dep or dep.startswith("!"):
        continue
    op = re.split(r"[<>=~]", dep)[0]
    if op in ("/bin/sh", "/bin/busybox") or op in seen_prov:
        continue
    cand = next((p for p in all_prov.get(op, []) if p not in seen), None)
    if not cand and op in all_pkgs:
        cand = op
    if not cand:
        missing.append(dep)
        continue
    if cand in seen:
        continue
    seen.add(cand)
    d = all_pkgs[cand]
    order.append(d)
    seen_prov.add(cand)
    for tok in d.get("p", "").split():
        seen_prov.add(re.split(r"[=<>~]", tok)[0])
    for sub in d.get("D", "").split():
        if sub:
            queue.append(sub)

if missing:
    sys.stderr.write(f"!! unresolved Alpine package dependencies: {missing}\n")
    sys.exit(1)

with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
    futs = [
        ex.submit(
            download,
            f"{base}/{d['_repo']}/aarch64/{urllib.parse.quote(d['P'] + '-' + d['V'] + '.apk')}",
            os.path.join(cache, f"{d['P']}-{d['V']}.apk"),
        )
        for d in order
    ]
    for f in futs:
        f.result()

for d in order:
    fname = f"{d['P']}-{d['V']}.apk"
    raw = open(os.path.join(cache, fname), "rb").read()
    streams = split_gzip_streams(raw)
    if len(streams) < 3:
        raise RuntimeError(f"Expected 3 gzip streams in {fname}, got {len(streams)}")
    # 1. Verify Alpine RSA-4096 signature against key from verified minirootfs
    with tarfile.open(fileobj=io.BytesIO(streams[0][1]), mode="r:") as tf:
        m = tf.getmembers()[0]
        if ".SIGN.RSA." not in m.name:
            raise RuntimeError(f"Unexpected signature member {m.name} in {fname}")
        key_name = m.name.split(".SIGN.RSA.", 1)[1]
        sig_bytes = tf.extractfile(m).read()
    key_path = os.path.join(root, "etc/apk/keys", key_name)
    if not os.path.exists(key_path):
        raise RuntimeError(f"Missing Alpine public key {key_path} for {fname}")
    sig_tmp = os.path.join(cache, "verify.sig")
    with open(sig_tmp, "wb") as sf:
        sf.write(sig_bytes)
    proc = subprocess.run(
        ["openssl", "dgst", "-sha1", "-verify", key_path, "-signature", sig_tmp],
        input=streams[1][0],
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"RSA signature verification failed for {fname}: {proc.stderr.decode()}")
    # 2. Verify control stream SHA-1 against APKINDEX C:Q1...
    c_field = d.get("C", "")
    if not c_field.startswith("Q1"):
        raise RuntimeError(f"Unsupported APKINDEX digest {c_field} for {fname}")
    if base64.b64decode(c_field[2:] + "=") != hashlib.sha1(streams[1][0]).digest():
        raise RuntimeError(f"APKINDEX control hash mismatch for {fname}")
    # 3. Verify data stream SHA-256 against .PKGINFO datahash
    with tarfile.open(fileobj=io.BytesIO(streams[1][1]), mode="r:") as tf:
        pkginfo = tf.extractfile(".PKGINFO").read().decode("utf-8")
    datahash = None
    for line in pkginfo.splitlines():
        if line.startswith("datahash = "):
            datahash = line.split(" = ", 1)[1].strip()
            break
    if not datahash or hashlib.sha256(streams[2][0]).hexdigest() != datahash:
        raise RuntimeError(f"PKGINFO datahash SHA-256 mismatch for {fname}")
    # 4. Extract data tar cleanly into rootfs
    with tarfile.open(fileobj=io.BytesIO(streams[2][1]), mode="r:") as tf:
        safe_extract_tar(tf)

print(f">> verified (RSA-4096 + SHA-1 + SHA-256) and installed {len(order)} Alpine packages")
PY

# 4. Configure networkless guest identity and unprivileged nobody (65534:65534).
mkdir -p "$ROOT"/{workspace,tmp,var/tmp,home/nobody,opt/seed-workspace/services,etc/ssl/certs}
printf '127.0.0.1 localhost\n::1 localhost\n' > "$ROOT/etc/hosts"
printf 'nameserver 127.0.0.1\n' > "$ROOT/etc/resolv.conf"

# Ensure nobody (uid/gid 65534) exists in /etc/passwd and /etc/group with home /workspace.
if grep -q '^nobody:' "$ROOT/etc/passwd"; then
  sed 's|^nobody:x:65534:65534:nobody:.*$|nobody:x:65534:65534:nobody:/workspace:/sbin/nologin|' \
    "$ROOT/etc/passwd" > "$WORK/passwd.tmp"
  mv "$WORK/passwd.tmp" "$ROOT/etc/passwd"
else
  printf 'nobody:x:65534:65534:nobody:/workspace:/sbin/nologin\n' >> "$ROOT/etc/passwd"
fi
if ! grep -q '^nobody:' "$ROOT/etc/group"; then
  printf 'nobody:x:65534:\n' >> "$ROOT/etc/group"
fi
chmod 0644 "$ROOT/etc/passwd" "$ROOT/etc/group"
chmod 0755 "$ROOT/workspace" "$ROOT/home/nobody"
chmod 1777 "$ROOT/tmp" "$ROOT/var/tmp"

# 5. Ephemeral MITM Root CA installation + clean concatenation with system CA bundle.
CA_BUNDLE="$ROOT/etc/ssl/certs/ca-certificates.crt"
if [[ ! -s "$CA_BUNDLE" ]]; then
  if compgen -G "$ROOT/usr/share/ca-certificates/mozilla/*.crt" >/dev/null 2>&1; then
    cat "$ROOT"/usr/share/ca-certificates/mozilla/*.crt > "$CA_BUNDLE"
  else
    echo "!! system CA bundle missing in Alpine rootfs ($CA_BUNDLE)" >&2
    exit 1
  fi
fi
# Normalize permissions on system CA bundle so nobody can read it on a ro rootfs.
chmod 0644 "$CA_BUNDLE"

if [[ -s "$CA_PEM" ]] && grep -q "BEGIN CERTIFICATE" "$CA_PEM"; then
  echo ">> baking sandbox MITM Root CA from ${CA_PEM}"
  cp "$CA_PEM" "$ROOT/etc/ssl/certs/sandbox-root-ca.pem"
  chmod 0644 "$ROOT/etc/ssl/certs/sandbox-root-ca.pem"
  # Concatenate system CA bundle + sandbox Root CA without dropping system roots.
  cp "$CA_BUNDLE" "$WORK/ca-bundle.system.crt"
  printf '\n' >> "$WORK/ca-bundle.system.crt"
  cat "$CA_PEM" >> "$WORK/ca-bundle.system.crt"
  printf '\n' >> "$WORK/ca-bundle.system.crt"
  install -m 0644 "$WORK/ca-bundle.system.crt" "$CA_BUNDLE"
else
  if [[ "$ALLOW_MISSING_CA" == "1" ]]; then
    echo "!! WARNING: ${CA_PEM} missing or invalid (ALLOW_MISSING_CA=1); system CA bundle kept, sandbox MITM TLS will fail until CA is minted and baked" >&2
  else
    echo "!! ERROR: ${CA_PEM} missing or not a valid PEM certificate." >&2
    echo "   Mint it first with 'mise run ca-init' (or './bin/sandboxd ca init --dir var/sandboxes')," >&2
    echo "   or explicitly set ALLOW_MISSING_CA=1 to build without the sandbox Root CA." >&2
    exit 1
  fi
fi
ln -sfn certs/ca-certificates.crt "$ROOT/etc/ssl/cert.pem"
[[ -s "$CA_BUNDLE" ]] || { echo "!! resulting ca-certificates.crt is empty" >&2; exit 1; }

# 6. Download, verify SHA-256, and install polyglot runtimes (linux/arm64).
echo ">> installing go ${GO_VERSION} / bun ${BUN_VERSION} (${BUN_ASSET}) / uv ${UV_VERSION} for linux/arm64"

# --- Go ---
GO_FILE="go${GO_VERSION}.linux-arm64.tar.gz"
echo ">> downloading ${GO_FILE}"
curl -fsSL --retry 3 --connect-timeout 15 -o "$WORK/go.tgz" "https://go.dev/dl/${GO_FILE}"
if [[ -n "${GO_SHA256:-}" ]]; then
  verify_sha256 "$GO_SHA256" "$WORK/go.tgz" "GO_SHA256"
elif [[ "$SKIP_CHECKSUM" != "1" ]]; then
  GO_UPSTREAM_SHA=""
  # Try direct .sha256 sidecar (only accept if raw 64-hex, not redirect HTML).
  if curl -fsSL --retry 2 --connect-timeout 15 -o "$WORK/go.sha256" "https://go.dev/dl/${GO_FILE}.sha256" 2>/dev/null; then
    CAND_SHA=$(awk 'NF>=1{print $1; exit}' "$WORK/go.sha256" | tr '[:upper:]' '[:lower:]' || true)
    if [[ "$CAND_SHA" =~ ^[0-9a-f]{64}$ ]]; then
      GO_UPSTREAM_SHA="$CAND_SHA"
    fi
  fi
  # Fallback to official go.dev JSON release feed (canonical source since Go removed raw .sha256 URLs).
  if [[ -z "$GO_UPSTREAM_SHA" ]]; then
    curl -fsSL --retry 2 --connect-timeout 15 -o "$WORK/go-releases.json" "https://go.dev/dl/?mode=json&include=all" \
      || curl -fsSL --retry 2 --connect-timeout 15 -o "$WORK/go-releases.json" "https://go.dev/dl/?mode=json" || true
    if [[ -s "$WORK/go-releases.json" ]]; then
      GO_UPSTREAM_SHA=$(python3 - "$WORK/go-releases.json" "$GO_FILE" <<'PY'
import json, sys
for rel in json.load(open(sys.argv[1])):
    for f in rel.get("files", []):
        if f.get("filename") == sys.argv[2]:
            print(f.get("sha256", ""))
            sys.exit(0)
PY
      )
    fi
  fi
  [[ -n "$GO_UPSTREAM_SHA" ]] || {
    echo "!! could not resolve upstream SHA-256 for ${GO_FILE} (set GO_SHA256 or SKIP_CHECKSUM=1)" >&2
    exit 1
  }
  verify_sha256 "$GO_UPSTREAM_SHA" "$WORK/go.tgz" "official go.dev ${GO_FILE}"
else
  echo "!! WARNING: SKIP_CHECKSUM=1 set; skipping upstream checksum verification for Go" >&2
fi
mkdir -p "$ROOT/usr/local/go"
tar -xzf "$WORK/go.tgz" -C "$ROOT/usr/local/go" --strip-components=1
ln -sf /usr/local/go/bin/go "$ROOT/usr/local/bin/go"

# --- Bun ---
echo ">> downloading ${BUN_ASSET}"
curl -fsSL --retry 3 --connect-timeout 15 -o "$WORK/bun.zip" "https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/${BUN_ASSET}"
if [[ -n "${BUN_SHA256:-}" ]]; then
  verify_sha256 "$BUN_SHA256" "$WORK/bun.zip" "BUN_SHA256"
elif [[ "$SKIP_CHECKSUM" != "1" ]]; then
  curl -fsSL --retry 2 --connect-timeout 15 -o "$WORK/bun-SHASUMS256.txt" "https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/SHASUMS256.txt" || {
    echo "!! failed to fetch Bun SHASUMS256.txt (set BUN_SHA256 or SKIP_CHECKSUM=1)" >&2
    exit 1
  }
  verify_sha256_file "$WORK/bun-SHASUMS256.txt" "$WORK/bun.zip" "$BUN_ASSET" "official bun-v${BUN_VERSION} ${BUN_ASSET}"
else
  echo "!! WARNING: SKIP_CHECKSUM=1 set; skipping upstream checksum verification for Bun" >&2
fi
unzip -o -q "$WORK/bun.zip" -d "$WORK/bun"
BUN_BIN=$(find "$WORK/bun" -maxdepth 2 -type f -name bun | head -1)
[[ -n "$BUN_BIN" && -f "$BUN_BIN" ]] || { echo "!! bun binary missing from ${BUN_ASSET}" >&2; exit 1; }
install -m 0755 "$BUN_BIN" "$ROOT/usr/local/bin/bun"

# --- uv ---
UV_FILE="uv-aarch64-unknown-linux-musl.tar.gz"
echo ">> downloading ${UV_FILE}"
curl -fsSL --retry 3 --connect-timeout 15 -o "$WORK/uv.tgz" "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/${UV_FILE}"
if [[ -n "${UV_SHA256:-}" ]]; then
  verify_sha256 "$UV_SHA256" "$WORK/uv.tgz" "UV_SHA256"
elif [[ "$SKIP_CHECKSUM" != "1" ]]; then
  curl -fsSL --retry 2 --connect-timeout 15 -o "$WORK/uv.sha256" "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/${UV_FILE}.sha256" || {
    echo "!! failed to fetch uv .sha256 (set UV_SHA256 or SKIP_CHECKSUM=1)" >&2
    exit 1
  }
  verify_sha256 "$(awk 'NF>=1{print $1; exit}' "$WORK/uv.sha256")" "$WORK/uv.tgz" "official uv ${UV_VERSION} ${UV_FILE}"
else
  echo "!! WARNING: SKIP_CHECKSUM=1 set; skipping upstream checksum verification for uv" >&2
fi
tar -xzf "$WORK/uv.tgz" -C "$WORK"
install -m 0755 "$WORK/uv-aarch64-unknown-linux-musl/uv" "$ROOT/usr/local/bin/uv"

# 7. Provision example services into /opt/seed-workspace/ (read-only template seeded into tmpfs /workspace on boot).
echo ">> provisioning example workloads into /opt/seed-workspace"
if [[ -d examples/01-standalone-service/rate-limiter ]]; then
  cp -R examples/01-standalone-service/rate-limiter "$ROOT/opt/seed-workspace/rate-limiter"
fi
if [[ -d examples/02-polyglot-3-services/services ]]; then
  mkdir -p "$ROOT/opt/seed-workspace/services"
  cp -R examples/02-polyglot-3-services/services/. "$ROOT/opt/seed-workspace/services/"
fi
chmod -R u+rwX,go+rX "$ROOT/opt/seed-workspace"

# 8. Hardened /init and /etc/profile for read-only rootfs + tmpfs /tmp & /workspace.
cat > "$ROOT/init" <<'INIT'
#!/bin/busybox sh
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev

# Mount bounded nosuid,nodev tmpfs for /tmp and /workspace (ephemeral per VM).
mount -t tmpfs -o size=256m,nosuid,nodev,mode=1777 none /tmp 2>/dev/null || \
  mount -t tmpfs -o size=256m,nosuid,nodev none /tmp
chmod 1777 /tmp
chown 65534:65534 /tmp

mount -t tmpfs -o size=256m,nosuid,nodev,mode=0755,uid=65534,gid=65534 none /workspace 2>/dev/null || \
  mount -t tmpfs -o size=256m,nosuid,nodev none /workspace
chmod 0755 /workspace
chown 65534:65534 /workspace

# Seed ephemeral /workspace from read-only /opt/seed-workspace template.
if [ -d /opt/seed-workspace ]; then
  for item in /opt/seed-workspace/*; do
    if [ -e "$item" ]; then
      cp -R "$item" /workspace/
    fi
  done
fi
mkdir -p /workspace/go /tmp/go-build /tmp/go-mod /tmp/uv-cache /tmp/bun-cache
chown -R 65534:65534 /workspace /tmp
chmod 1777 /tmp
chmod 0755 /workspace

# Best-effort hardened read-only rootfs so untrusted guest code running as
# nobody (65534) cannot tamper with CA certs, /etc/hosts, or /sbin/guest-agent.
sync
mount -o remount,ro / 2>/dev/null || true

export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
export CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt
export UV_NATIVE_TLS=true
export UV_PYTHON_DOWNLOADS=never
export UV_SYSTEM_PYTHON=1
export UV_PYTHON=/usr/bin/python3
export UV_CACHE_DIR=/tmp/uv-cache
export GOCACHE=/tmp/go-build
export GOPATH=/workspace/go
export GOMODCACHE=/tmp/go-mod
export BUN_INSTALL_CACHE_DIR=/tmp/bun-cache
export PYTHONDONTWRITEBYTECODE=1
export HOME=/workspace
export TMPDIR=/tmp
export USER=nobody
export LOGNAME=nobody
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin

exec /sbin/guest-agent
INIT
chmod 0755 "$ROOT/init"

cat > "$ROOT/etc/profile" <<'PROF'
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
export CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt
export UV_NATIVE_TLS=true
export UV_PYTHON_DOWNLOADS=never
export UV_SYSTEM_PYTHON=1
export UV_PYTHON=/usr/bin/python3
export UV_CACHE_DIR=/tmp/uv-cache
export GOCACHE=/tmp/go-build
export GOPATH=/workspace/go
export GOMODCACHE=/tmp/go-mod
export BUN_INSTALL_CACHE_DIR=/tmp/bun-cache
export PYTHONDONTWRITEBYTECODE=1
export HOME=/workspace
export TMPDIR=/tmp
export USER=nobody
export LOGNAME=nobody
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
PROF
chmod 0644 "$ROOT/etc/profile"

# 9. Compute dynamic ext4 size (unpacked rootfs + 256 MiB headroom), pack image, and
#    harden numeric ext4 ownership & modes (0:0 for system, 65534:65534 for nobody-writable paths).
ROOT_MB=$(du -sm "$ROOT" | awk '{print $1}')
MIN_SIZE_MB=$((ROOT_MB + 256))
SIZE_MB="${ROOTFS_SIZE_MB:-$MIN_SIZE_MB}"
if (( SIZE_MB < MIN_SIZE_MB )); then
  SIZE_MB=$MIN_SIZE_MB
fi

IMG_TMP="$WORK/rootfs.img"
echo ">> building ext4 rootfs.img (${SIZE_MB} MiB, rootfs contents ${ROOT_MB} MiB)"
dd if=/dev/zero of="$IMG_TMP" bs=1m count="$SIZE_MB" status=none
mkfs.ext4 -q -m 0 -i 8192 -d "$ROOT" "$IMG_TMP"

# Apply real Linux numeric uid/gid & modes inside ext4 via debugfs (no root required on macOS).
# System files -> 0:0 (root:root); nobody-writable dirs & seeded workspace -> 65534:65534.
DEBUGFS_CMD="$WORK/debugfs.cmd"
python3 - "$ROOT" "$DEBUGFS_CMD" <<'PY'
import os, sys

root = os.path.abspath(sys.argv[1])
cmd_path = sys.argv[2]

nobody_roots = {"workspace", "tmp", "var/tmp", "home/nobody", "opt/seed-workspace"}

def to_ext4_path(full_path):
    rel = os.path.relpath(full_path, root)
    if rel == ".":
        return "/"
    return "/" + rel.replace(os.sep, "/")

def is_nobody_path(rel):
    return any(rel == p or rel.startswith(p + "/") for p in nobody_roots)

def debugfs_quote(p):
    if any(c in p for c in (" ", "\t", '"', "'", "\\")):
        return '"' + p.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return p

lines = [
    "sif / uid 0",
    "sif / gid 0",
    "sif / mode 040755",
]

for dirpath, dirnames, filenames in os.walk(root):
    rel_dir = os.path.relpath(dirpath, root)
    for name in dirnames + filenames:
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        ep = to_ext4_path(full)
        q = debugfs_quote(ep)
        if is_nobody_path(rel):
            lines.append(f"sif {q} uid 65534")
            lines.append(f"sif {q} gid 65534")
        else:
            lines.append(f"sif {q} uid 0")
            lines.append(f"sif {q} gid 0")

# Explicit permission hardening for critical paths.
lines.extend([
    "sif /init mode 0100755",
    "sif /sbin/guest-agent mode 0100755",
    "sif /workspace uid 65534",
    "sif /workspace gid 65534",
    "sif /workspace mode 040755",
    "sif /tmp uid 65534",
    "sif /tmp gid 65534",
    "sif /tmp mode 041777",
    "sif /var/tmp uid 65534",
    "sif /var/tmp gid 65534",
    "sif /var/tmp mode 041777",
    "sif /home/nobody uid 65534",
    "sif /home/nobody gid 65534",
    "sif /home/nobody mode 040755",
    "sif /etc/ssl/certs/ca-certificates.crt mode 0100644",
])

with open(cmd_path, "w") as f:
    f.write("\n".join(lines) + "\n")
PY

DEBUGFS_ERR="$WORK/debugfs.err"
debugfs -w -f "$DEBUGFS_CMD" "$IMG_TMP" >/dev/null 2>"$DEBUGFS_ERR" || {
  echo "!! debugfs failed while setting rootfs ownership/permissions:" >&2
  cat "$DEBUGFS_ERR" >&2
  exit 1
}
if grep -qiE 'File not found|Usage:|error' "$DEBUGFS_ERR"; then
  echo "!! debugfs reported errors while setting rootfs ownership/permissions:" >&2
  cat "$DEBUGFS_ERR" >&2
  exit 1
fi

# Verify critical paths exist in the built ext4 image.
for check_path in /init /sbin/guest-agent /etc/ssl/certs/ca-certificates.crt /workspace /tmp /var/tmp /opt/seed-workspace /usr/local/bin/go /usr/local/bin/bun /usr/local/bin/uv /usr/bin/python3 /usr/bin/git /usr/bin/gcc; do
  debugfs -R "stat $check_path" "$IMG_TMP" >/dev/null 2>&1 || {
    echo "!! rootfs.img verification failed: missing $check_path" >&2
    exit 1
  }
done

mv -f "$IMG_TMP" "$ROOTFS_OUT"
echo ">> ${ROOTFS_OUT} built and verified ($(du -h "$ROOTFS_OUT" | cut -f1))"
