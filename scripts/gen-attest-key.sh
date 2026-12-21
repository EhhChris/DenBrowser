#!/usr/bin/env bash
# gen-attest-key.sh — Generate a DenBrowser browser-attestation keypair.
#
# Key model:
#   Private key  → stays on the proxy (copy to your gateway config)
#   Public key   → embedded in the DenBrowser browser build (not secret)
#
# A deployment runs one attestation proxy per partner application, each with
# its own keypair, so run this once per proxy with a distinct --name:
#
#   ./scripts/gen-attest-key.sh                    # name defaults to "proxy"
#   ./scripts/gen-attest-key.sh --name partner-a
#   ./scripts/gen-attest-key.sh --name partner-b
#
# Usage:  ./scripts/gen-attest-key.sh [--name NAME] [--force]
#
#   --name NAME   Label for this proxy.  Names the output files and should
#                 match the "name" of the proxy's entry in
#                 config/site-config.json.  Default: "proxy".
#   --force       Overwrite an existing private key for this name.  Refused by
#                 default: regenerating a deployed key revokes every build that
#                 embeds its public half.
#
# Output:
#   build/<name>-private.pem  — ML-KEM-1024 private key, PKCS#8 PEM
#                               (deploy to that proxy)
#   build/<name>-public.pem   — matching public key   (not secret)
#   build/<name>-public.der   — public key in DER form (baked into the build)
#
# Requires OpenSSL 3.5+ (override with OPENSSL=/path/to/openssl), or falls
# back to Python cryptography>=48 linked against OpenSSL 3.5+ (override with
# PYTHON=/path/to/python). Both emit equivalent PKCS#8 ML-KEM-1024 keys.
#
# This script does NOT modify the Firefox source tree.  The public key reaches
# the binary through config/site-config.json: add (or update) a "proxies" entry
# naming the .der, and build.sh Step 2.5 generates the compiled-in proxy table
# from it.  That keeps one writer for the table and keeps what is compiled in
# matching what is committed.
#
# Workflow for each new DenBrowser release:
#   1. Run this script for each proxy.
#   2. Point that proxy's "attest_key" in config/site-config.json at the new
#      build/<name>-public.der (unchanged if the name is the same).
#   3. Rebuild DenBrowser (public keys are now baked in).
#   4. Copy each build/<name>-private.pem to its proxy and reload.
#   5. The old build's tokens will no longer decrypt correctly once the proxies
#      are updated — old builds are effectively revoked.
#
# SECURITY NOTES:
#   - Never commit *-private.pem.  build/ is gitignored.
#   - Treat each proxy private key like any other TLS private key.
#   - The public keys in the build are not secret.
#   - Keys are per proxy on purpose: one partner can never verify another
#     partner's tokens.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$ROOT_DIR/build"

NAME="proxy"
FORCE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --name)  NAME="${2:?--name requires a value}"; shift 2 ;;
        --force) FORCE=1;   shift ;;
        -h|--help)
            echo "Usage: $0 [--name NAME] [--force]"
            exit 0 ;;
        *) echo "unknown arg: $1" >&2; exit 1 ;;
    esac
done

# The name lands in a C string literal in the generated proxy table and in the
# output filenames; keep it to characters that are safe in both.
if [[ ! "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "[gen-attest-key] ERROR: --name must be letters/digits/._- : $NAME" >&2
    exit 1
fi

mkdir -p "$BUILD_DIR"

PRIV="$BUILD_DIR/$NAME-private.pem"
PUB_PEM="$BUILD_DIR/$NAME-public.pem"
PUB_DER="$BUILD_DIR/$NAME-public.der"

if [[ -f "$PRIV" && $FORCE -eq 0 ]]; then
    echo "[gen-attest-key] ERROR: $PRIV already exists." >&2
    echo "[gen-attest-key]        Overwriting it revokes every build carrying the" >&2
    echo "[gen-attest-key]        matching public key.  Re-run with --force if that" >&2
    echo "[gen-attest-key]        is what you want, or pick another --name." >&2
    exit 1
fi

# ── 1. Pick a tool that has ML-KEM-1024 ──────────────────────────────────────
OPENSSL="${OPENSSL:-openssl}"
PYTHON="${PYTHON:-python3}"

openssl_has_mlkem() {
    local out
    out=$("$OPENSSL" list -kem-algorithms 2>/dev/null || true)
    [[ "$out" == *ML-KEM-1024* ]]
}
python_has_mlkem() {
    "$PYTHON" -c 'from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey; MLKEM1024PrivateKey.generate()' \
        2>/dev/null
}

if openssl_has_mlkem; then
    TOOL=openssl
elif python_has_mlkem; then
    TOOL=python
else
    echo "[gen-attest-key] ERROR: nothing here can generate an ML-KEM-1024 key." >&2
    echo "[gen-attest-key]        \"$OPENSSL\" is $("$OPENSSL" version 2>/dev/null || echo "not installed");" >&2
    echo "[gen-attest-key]        ML-KEM needs OpenSSL 3.5 or later.  Either point OPENSSL" >&2
    echo "[gen-attest-key]        at a newer binary, or install Python cryptography>=48" >&2
    echo "[gen-attest-key]        (pip install -U 'cryptography>=48') linked against OpenSSL 3.5+" >&2
    echo "[gen-attest-key]        and run this again." >&2
    exit 1
fi

# ── 2. Generate the keypair and its public half (PEM + DER) ──────────────────
echo "[gen-attest-key] Generating ML-KEM-1024 keypair for \"$NAME\" with $TOOL..."
# Stage in a 0700 temp dir inside build/ so existing keys survive a failure
# under --force and the new private key is created 0600 from the start.
TMP_DIR="$(umask 077 && mktemp -d "$BUILD_DIR/.gen-attest-key.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
TMP_PRIV="$NAME-private.pem"
TMP_PUB_PEM="$NAME-public.pem"
TMP_PUB_DER="$NAME-public.der"
(
    cd "$TMP_DIR"
    if [[ "$TOOL" == openssl ]]; then
        (umask 077 && "$OPENSSL" genpkey -algorithm ML-KEM-1024 -out "$TMP_PRIV")
        "$OPENSSL" pkey -in "$TMP_PRIV" -pubout -out "$TMP_PUB_PEM"
        "$OPENSSL" pkey -in "$TMP_PRIV" -pubout -outform DER -out "$TMP_PUB_DER"
    else
        (umask 077 && "$PYTHON" - "$TMP_PRIV" "$TMP_PUB_PEM" "$TMP_PUB_DER" <<'PY'
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey

private_path, public_pem_path, public_der_path = sys.argv[1:4]
key = MLKEM1024PrivateKey.generate()
with open(private_path, "wb") as f:
    f.write(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
spki = serialization.PublicFormat.SubjectPublicKeyInfo
with open(public_pem_path, "wb") as f:
    f.write(key.public_key().public_bytes(serialization.Encoding.PEM, spki))
with open(public_der_path, "wb") as f:
    f.write(key.public_key().public_bytes(serialization.Encoding.DER, spki))
PY
        )
    fi
)
chmod 600 "$TMP_DIR/$TMP_PRIV"
chmod 644 "$TMP_DIR/$TMP_PUB_PEM" "$TMP_DIR/$TMP_PUB_DER"

# ML-KEM-1024 SPKI DER is always 1590 bytes (22-byte header + 1568-byte key).
KEY_SIZE=$(wc -c < "$TMP_DIR/$TMP_PUB_DER" | tr -d '[:space:]')
if [[ "$KEY_SIZE" != 1590 ]]; then
    echo "[gen-attest-key] ERROR: $TMP_PUB_DER is $KEY_SIZE bytes, not the 1590 of an" >&2
    echo "[gen-attest-key]        ML-KEM-1024 public key." >&2
    exit 1
fi
mv -f "$TMP_DIR/$TMP_PRIV" "$PRIV"
mv -f "$TMP_DIR/$TMP_PUB_PEM" "$PUB_PEM"
mv -f "$TMP_DIR/$TMP_PUB_DER" "$PUB_DER"
echo "[gen-attest-key] Public key DER: $KEY_SIZE bytes"

# ── 3. Summary ────────────────────────────────────────────────────────────────
cat <<EOF

[gen-attest-key] Done.

  Proxy private key : $PRIV  ← deploy to the "$NAME" proxy
  Proxy public key  : $PUB_PEM   ← not secret
  Public key DER    : $PUB_DER   ← baked into the build

  Next steps:
    1. Add or update this proxy in config/site-config.json:

         "proxies": [
           { "name":       "$NAME",
             "domains":    ["app.example.com"],
             "attest_key": "$NAME-public.der",
             "tls_cert":   "$NAME-tls.crt" }
         ]

       "domains" is every hostname this proxy fronts (subdomains included
       automatically).  There is no wildcard: hosts no proxy claims are sent
       without attestation headers.  Generate the TLS cert referenced above
       with:  ./scripts/gen-proxy-tls.sh --name $NAME

    2. Rebuild DenBrowser — build.sh regenerates the compiled-in proxy table.
    3. Copy $NAME-private.pem to the "$NAME" proxy, point that proxy's config
       file at it, and reload:

         # proxy.toml for the "$NAME" proxy
         [attestation]
         private_key = "/etc/denbrowser/$NAME-private.pem"

       The proxy exits at startup if that key is missing or is not an
       ML-KEM-1024 key.
    4. Distribute the new DenBrowser build.
    5. Old builds are now revoked for this proxy — the new private key means
       their tokens cannot be decrypted.

  NEVER commit $NAME-private.pem to version control.
EOF
