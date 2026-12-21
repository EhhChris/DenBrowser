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
# The keypair is ML-KEM-1024 (FIPS 203), the key-establishment algorithm of
# CNSA 2.0: the browser encapsulates a fresh secret to the public key for every
# request, and only the proxy holding the private key can recover it.
#
# Requirements: OpenSSL 3.5 or later, the first release with ML-KEM.  Set
# OPENSSL to use another binary than the "openssl" on PATH:
#
#   OPENSSL=/opt/openssl-3.5/bin/openssl ./scripts/gen-attest-key.sh
#
# Where no such OpenSSL is at hand, the script falls back to Python with a
# "cryptography" package that has ML-KEM (set PYTHON to choose the
# interpreter); the test clients under test/ need that package anyway.  The two
# write the private key in different but equivalent PKCS#8 encodings, and the
# proxy reads both.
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
        --name)  NAME="$2"; shift 2 ;;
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
    "$OPENSSL" list -kem-algorithms 2>/dev/null | grep -q 'ML-KEM-1024'
}
python_has_mlkem() {
    "$PYTHON" -c 'from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey' \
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
    echo "[gen-attest-key]        at a newer binary, or install a Python \"cryptography\"" >&2
    echo "[gen-attest-key]        package with ML-KEM (pip install -U cryptography) and" >&2
    echo "[gen-attest-key]        run this again." >&2
    exit 1
fi

# ── 2. Generate the keypair and its public half (PEM + DER) ──────────────────
echo "[gen-attest-key] Generating ML-KEM-1024 keypair for \"$NAME\" with $TOOL..."
# The private key is created unreadable to anyone else, not narrowed afterwards.
# That only holds for a file that does not exist yet: written over an old key
# (--force), the new one would keep the old file's mode until the chmod below.
rm -f "$PRIV" "$PUB_PEM" "$PUB_DER"
if [[ "$TOOL" == openssl ]]; then
    (umask 077 && "$OPENSSL" genpkey -algorithm ML-KEM-1024 -out "$PRIV")
    "$OPENSSL" pkey -in "$PRIV" -pubout -out "$PUB_PEM"
    "$OPENSSL" pkey -in "$PRIV" -pubout -outform DER -out "$PUB_DER"
else
    (umask 077 && "$PYTHON" - "$PRIV" "$PUB_PEM" "$PUB_DER" <<'PY'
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
    chmod 644 "$PUB_PEM" "$PUB_DER"
fi
chmod 600 "$PRIV"

# An ML-KEM-1024 SubjectPublicKeyInfo is always this long: a 22-byte header and
# the 1568-byte key.  build.sh checks the same thing before embedding it.
KEY_SIZE=$(wc -c < "$PUB_DER" | tr -d ' ')
if [[ "$KEY_SIZE" != 1590 ]]; then
    echo "[gen-attest-key] ERROR: $PUB_DER is $KEY_SIZE bytes, not the 1590 of an" >&2
    echo "[gen-attest-key]        ML-KEM-1024 public key." >&2
    exit 1
fi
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
