#!/usr/bin/env bash
# gen-proxy-tls.sh — Generate an attestation proxy's TLS server cert (or take
# the SPKI pin from an existing cert) so the browser build can pin that proxy
# and refuse to talk to any other TLS endpoint claiming to be it.
#
# Purpose:
#   Even with valid attestation, a local attacker on the same machine could
#   passively sniff outbound headers via a TUN device, WireGuard interface,
#   or libpcap.  When the browser pins a proxy's SPKI, that traffic is
#   inside TLS to a server only that proxy can speak as — so the captured
#   bytes are useless ciphertext.
#
# A deployment runs one proxy per partner application, each with its own cert,
# so run this once per proxy with a distinct --name:
#
#   # Fresh self-signed cert for development (RSA-4096, signed over SHA-384):
#   ./scripts/gen-proxy-tls.sh --name partner-a --host app.partner-a.example.com
#
#   # Existing production cert (internal CA, ACME, …):
#   ./scripts/gen-proxy-tls.sh --name partner-a \
#       --cert /path/to/server.crt --key /path/to/server.key
#
# Usage:
#   ./scripts/gen-proxy-tls.sh [--name NAME] [--host HOST] [--san HOST]
#                              [--cert FILE --key FILE] [--force]
#
#   --name NAME   Label for this proxy.  Names the output files and should
#                 match the "name" of the proxy's entry in
#                 config/site-config.json.  Default: "proxy".
#   --host HOST   CN/SAN for a generated self-signed cert.  Default: localhost.
#   --san HOST    Additional DNS SAN for a generated certificate. Repeatable;
#                 useful when the same development proxy is reached by both a
#                 host name and a Compose service name.
#   --cert/--key  Import an existing cert+key instead of generating one.
#   --force       Overwrite existing cert/key files for this name.
#
# Output:
#   build/<name>-tls.crt   ← the proxy's cert (Pingora reads it)
#   build/<name>-tls.key   ← the proxy's TLS private key
#
# This script does NOT modify the Firefox source tree.  The pin reaches the
# binary through config/site-config.json: the proxy's entry names either the
# cert file ("tls_cert") or the hash itself ("tls_spki_sha384"), and build.sh
# Step 2.5 generates the compiled-in proxy table from that.  One writer for the
# table means what is compiled in always matches what is committed.
#
# The pin is the SHA-384 of the certificate's SubjectPublicKeyInfo. RSA and ECDSA
# P-384 keys work as they are; ECDSA P-256 and P-521 keys need
# [proxy].tls_signature_algorithms set. The proxy won't start with any other kind.
#
# SECURITY NOTES:
#   - build/ is gitignored; never commit *-tls.key.
#   - Rotating a cert requires rebuilding DenBrowser so the pin matches.
#     This is intentional — it ties the browser binary to a specific server
#     identity, the way HPKP would for a website.  Rotating one partner's cert
#     does not disturb the other proxies' pins.

set -euo pipefail

# Stop Git Bash / MSYS2 on Windows from rewriting a leading-"/" subject DN into a
# Windows path; a no-op on Linux/macOS.  Lets us use a plain "/CN=..." subject,
# which OpenSSL 3 parses correctly (a "//CN=..." guard silently drops the CN).
# NB: this also disables path translation for file arguments, so every openssl
# file path below is a *bare relative filename* run from inside build/ — bare
# names need no translation on any platform (a POSIX "/c/Users/..." path handed
# to a native-Windows openssl would otherwise fail to open).
export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$ROOT_DIR/build"

OPENSSL="${OPENSSL:-openssl}"
NAME="proxy"
PROXY_HOST="localhost"
HOST_SET=0
CERT_IN=""
KEY_IN=""
EXTRA_SANS=()
FORCE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --name)  NAME="${2:?--name requires a value}";       shift 2 ;;
        --host)  PROXY_HOST="${2:?--host requires a value}"; HOST_SET=1; shift 2 ;;
        --san)   EXTRA_SANS+=("${2:?--san requires a value}"); shift 2 ;;
        --cert)  CERT_IN="${2:?--cert requires a value}";    shift 2 ;;
        --key)   KEY_IN="${2:?--key requires a value}";     shift 2 ;;
        --force) FORCE=1;         shift ;;
        -h|--help)
            echo "Usage: $0 [--name NAME] [--host HOST] [--san HOST] [--cert FILE --key FILE] [--force]"
            exit 0 ;;
        *) echo "unknown arg: $1" >&2; exit 1 ;;
    esac
done

validate_host_token() {
    local label="$1" val="$2"
    if [[ -z "$val" || "$val" == */* || "$val" == *,* || "$val" == *+* || "$val" == *\\* \
          || "$val" == *#* || "$val" == *=* || "$val" =~ [[:space:][:cntrl:]] ]]; then
        echo "[gen-proxy-tls] ERROR: invalid $label value: $val" >&2
        exit 1
    fi
}

is_ip_literal() {
    local val="$1"
    [[ "$val" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || ( "$val" =~ ^[0-9a-fA-F:]+$ && "$val" == *:*:* ) ]]
}

san_entry() {
    local val="$1"
    if is_ip_literal "$val"; then
        printf 'IP:%s' "$val"
    else
        printf 'DNS:%s' "$val"
    fi
}

validate_host_token "--host" "$PROXY_HOST"
for san in ${EXTRA_SANS[@]+"${EXTRA_SANS[@]}"}; do
    validate_host_token "--san" "$san"
done

# The name lands in the output filenames and in the site-config entry that
# refers to them; keep it to characters that are safe in both.
if [[ ! "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "[gen-proxy-tls] ERROR: --name must be letters/digits/._- : $NAME" >&2
    exit 1
fi

mkdir -p "$BUILD_DIR"
CERT_OUT="$BUILD_DIR/$NAME-tls.crt"
KEY_OUT="$BUILD_DIR/$NAME-tls.key"
# Bare filenames for the openssl calls below, which run from inside build/ (see
# the MSYS_NO_PATHCONV note above).  The absolute forms stay for messages and
# for `cp`, which is an MSYS program and handles POSIX paths on its own.
CERT_FILE="$NAME-tls.crt"
KEY_FILE="$NAME-tls.key"

# Resolve any supplied import paths before changing directory, so a relative
# --cert/--key still refers to where the user ran this from.  Left untouched
# when the file is missing, so `cp` reports it rather than a `cd` failure.
[[ -f "$CERT_IN" ]] && CERT_IN="$(cd "$(dirname "$CERT_IN")" && pwd)/$(basename "$CERT_IN")"
[[ -f "$KEY_IN"  ]] && KEY_IN="$(cd "$(dirname "$KEY_IN")" && pwd)/$(basename "$KEY_IN")"

if [[ ( -f "$CERT_OUT" || -f "$KEY_OUT" ) && $FORCE -eq 0 ]]; then
    echo "[gen-proxy-tls] ERROR: $NAME-tls.{crt,key} already exist in build/." >&2
    echo "[gen-proxy-tls]        Replacing a cert invalidates the pin in every" >&2
    echo "[gen-proxy-tls]        build carrying the old one, so those builds stop" >&2
    echo "[gen-proxy-tls]        connecting to this proxy until they are rebuilt." >&2
    echo "[gen-proxy-tls]        Re-run with --force, or pick another --name." >&2
    exit 1
fi

TMP_DIR="$(umask 077 && mktemp -d "$BUILD_DIR/.gen-proxy-tls.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
cd "$TMP_DIR"

# ── 1. Either generate a fresh self-signed cert or import the supplied one ──
if [[ -n "$CERT_IN" || -n "$KEY_IN" ]]; then
    [[ -n "$CERT_IN" && -n "$KEY_IN" ]] || {
        echo "[gen-proxy-tls] --cert and --key must be supplied together" >&2
        exit 1
    }
    echo "[gen-proxy-tls] Importing existing cert for \"$NAME\": $CERT_IN"
    cp "$CERT_IN" "$CERT_FILE"
    (umask 077 && cp "$KEY_IN" "$KEY_FILE")
    chmod 600 "$KEY_FILE"
    "$OPENSSL" x509 -in "$CERT_FILE" -noout >/dev/null
    if grep -Eq -- '-----BEGIN ENCRYPTED PRIVATE KEY-----|Proc-Type:[[:space:]]*4,[[:space:]]*ENCRYPTED' "$KEY_FILE"; then
        if ! grep -Eq -- '-----END .*PRIVATE KEY-----' "$KEY_FILE"; then
            echo "[gen-proxy-tls] ERROR: encrypted key $KEY_IN is truncated or malformed." >&2
            exit 1
        fi
        echo "[gen-proxy-tls] NOTE: imported key is encrypted; skipping passphrase prompt."
        echo "[gen-proxy-tls]       Configure [proxy].tls_key_passphrase_file in proxy.toml."
    else
        "$OPENSSL" pkey -in "$KEY_FILE" -passin pass: -noout >/dev/null
    fi
    if [[ $HOST_SET -eq 0 ]]; then
        SAN_RAW=$("$OPENSSL" x509 -in "$CERT_FILE" -noout -ext subjectAltName 2>/dev/null \
            | tr -d '\r' | tail -n +2 | tr ',' '\n' || true)
        EXTRACTED_HOST=$(printf '%s\n' "$SAN_RAW" \
            | sed -n 's/^[[:space:]]*DNS:\([^[:space:]]*\)[[:space:]]*$/\1/p' | head -n 1 || true)
        if [[ -z "$EXTRACTED_HOST" ]]; then
            EXTRACTED_HOST=$(printf '%s\n' "$SAN_RAW" \
                | sed -n 's/^[[:space:]]*IP Address:\([^[:space:]]*\)[[:space:]]*$/\1/p' | head -n 1 || true)
        fi
        if [[ -z "$EXTRACTED_HOST" ]]; then
            EXTRACTED_HOST=$("$OPENSSL" x509 -in "$CERT_FILE" -noout -subject 2>/dev/null \
                | tr -d '\r' \
                | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' \
                | sed 's/[[:space:]]*$//' | head -n 1 || true)
        fi
        if [[ -n "$EXTRACTED_HOST" ]]; then
            PROXY_HOST="$EXTRACTED_HOST"
        fi
    fi
else
    echo "[gen-proxy-tls] Generating self-signed cert for \"$NAME\" (CN=$PROXY_HOST, 10y)..."
    # Single-slash subject: OpenSSL 3 reads "//CN=..." as an empty leading RDN
    # followed by an unknown "/CN" attribute, warns, and silently drops the CN —
    # producing a cert with no subject at all.  MSYS_NO_PATHCONV (set at the top)
    # is what makes the plain "/CN=..." form safe under Git Bash.
    SAN_LIST="$(san_entry "$PROXY_HOST")"
    # Under set -u, bash before 4.4 (macOS has 3.2) fails on an empty array.
    for san in ${EXTRA_SANS[@]+"${EXTRA_SANS[@]}"}; do
        SAN_LIST+=",$(san_entry "$san")"
    done
    (umask 077 && "$OPENSSL" req -x509 -newkey rsa:4096 -sha384 -nodes -days 3650 \
        -subj "/CN=$PROXY_HOST" \
        -addext "subjectAltName=$SAN_LIST" \
        -keyout "$KEY_FILE" -out "$CERT_FILE")
    chmod 600 "$KEY_FILE"

    # Guard against silently shipping a subject-less self-signed cert.
    SUBJECT_OUT=$("$OPENSSL" x509 -in "$CERT_FILE" -noout -subject 2>/dev/null || true)
    if [[ ! "$SUBJECT_OUT" =~ CN[[:space:]]*= ]]; then
        echo "[gen-proxy-tls] ERROR: $CERT_FILE has no Common Name in its subject." >&2
        echo "[gen-proxy-tls]        Refusing to report a pin for an unusable cert." >&2
        exit 1
    fi
fi

chmod 644 "$CERT_FILE"
chmod 600 "$KEY_FILE"

# ── 2. Extract SPKI sha384 (RFC 7469 style, with SHA-384 as the digest) ──────
# `od` rather than `xxd`: xxd ships with vim, not coreutils, so it is absent on
# plenty of minimal Linux images and on a stock macOS without developer tools.
# `-v` stops od from collapsing repeated bytes into a "*" line.
SPKI_HASH_HEX=$("$OPENSSL" x509 -in "$CERT_FILE" -pubkey -noout \
                | "$OPENSSL" pkey -pubin -outform DER 2>/dev/null \
                | "$OPENSSL" dgst -sha384 -binary \
                | od -An -v -tx1 | tr -d '[:space:]')

SPKI_HASH_B64=$("$OPENSSL" x509 -in "$CERT_FILE" -pubkey -noout \
                | "$OPENSSL" pkey -pubin -outform DER 2>/dev/null \
                | "$OPENSSL" dgst -sha384 -binary \
                | "$OPENSSL" base64 -A)

mv -f "$CERT_FILE" "$CERT_OUT"
mv -f "$KEY_FILE" "$KEY_OUT"

echo "[gen-proxy-tls] SPKI sha384 (hex)    : $SPKI_HASH_HEX"
echo "[gen-proxy-tls] SPKI sha384 (base64) : $SPKI_HASH_B64"

cat <<EOF

[gen-proxy-tls] Done.

  Proxy TLS cert : $CERT_OUT
  Proxy TLS key  : $KEY_OUT  (NEVER commit)
  Cert hostname  : $PROXY_HOST
  SPKI pin       : $SPKI_HASH_B64

  Next steps:
    1. Reference this proxy in config/site-config.json.  Either point at the
       cert file and let the build hash it:

         { "name":       "$NAME",
           "domains":    ["$PROXY_HOST"],
           "attest_key": "$NAME-public.der",
           "tls_cert":   "$NAME-tls.crt" }

       …or, when the cert is not on the build host, paste the hash instead:

         { "name":       "$NAME",
           "domains":    ["$PROXY_HOST"],
           "attest_key": "$NAME-public.der",
           "tls_spki_sha384": "$SPKI_HASH_HEX" }

       "domains" is every hostname this proxy fronts; the pin applies to
       exactly those hosts and nothing else.

    2. Rebuild DenBrowser — build.sh bakes the pin into the proxy table.
    3. Restart the "$NAME" proxy with this cert/key
       ([proxy].tls_cert / [proxy].tls_key in proxy.toml).
    4. Any older build, or any TLS endpoint not presenting this exact
       public key, will fail the handshake before any request is sent.
EOF
