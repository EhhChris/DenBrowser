#!/usr/bin/env python3
"""
DenBrowser attestation roundtrip test (v3 protocol).

Replicates the DenBrowser browser's attestation token generation (patch 006:
ML-KEM-1024, HKDF-SHA-384, AES-256-GCM) and validates the full path:
test client → denbrowser-proxy (Pingora) → upstream.

Requirements:
    pip install "cryptography>=48" requests     (48 is the first with ML-KEM in OpenSSL 3.5+)
    Python whose ssl module is built on OpenSSL 3.5 or later
    curl built on OpenSSL 3.5 or later  (for the HTTP/2 cases; they are
                                         skipped when it is absent or older)

TLS:
    Requires OpenSSL 3.5+ under Python and curl for ML-KEM-1024 TLS groups.
    Python selects groups via openssl-cnsa.cnf (see ``_offer_cnsa_groups``);
    curl uses ``--curves``. Generated dev certs are RSA-4096 / SHA-384.

Usage (from repo root):
    scripts/gen-attest-key.sh
    scripts/gen-proxy-tls.sh --name compose-proxy --host proxy --san localhost
    scripts/gen-user-cert.sh
    scripts/gen-machine-cert.sh --cn machine-client
    docker compose -f test/minimal-proxy-stack/compose.yml up --build -d
    docker compose -f test/minimal-proxy-stack/compose.yml run --build --use-aliases --rm machine-client

mTLS:
    If the proxy is run with [mtls] enabled, it requires a client certificate.
    Generate one and point the proxy's client_ca at the CA (the minimal proxy
    Compose stack already does this):
        scripts/gen-user-cert.sh
        # proxy config: [mtls] enabled = true, client_ca = "build/user-ca.crt"
    This test auto-presents build/user-cert.{crt,key} when they exist (override
    with DENBROWSER_CLIENT_CERT / DENBROWSER_CLIENT_KEY).  With no mTLS on the
    proxy, presenting the cert is harmless — the server never asks for it.

Machine identity:
    If the proxy is run with [machine_identity] enabled, every request must also
    carry X-DenBrowser-Machine-Cert (base64 DER) naming the workstation:
        # Direct host run:
        scripts/gen-machine-cert.sh --cn localhost
        # Compose service run:
        scripts/gen-machine-cert.sh --cn machine-client
        # proxy config: [machine_identity] enabled = true,
        #               machine_ca = "build/machine-ca.crt"
    Set DENBROWSER_MACHINE_IDENTITY_ENABLED=1 to send the certificate and run
    the machine-identity cases.  Certificate-file existence alone is not used
    as a proxy for server configuration: a disabled proxy deliberately ignores
    this header, so negative cases expecting 403 would otherwise be misleading.
"""

import os
import sys

# The TLS groups the proxy's listener accepts, in OpenSSL's names.
TLS_GROUPS = "SecP384r1MLKEM1024:MLKEM1024"

# OpenSSL 3.5 is the first release with those groups.
MIN_OPENSSL = (3, 5)


_SCRIPT_SET_OPENSSL_CONF = False


def _offer_cnsa_groups():
    """Point OPENSSL_CONF at openssl-cnsa.cnf so Python ssl offers TLS_GROUPS.

    Must run before importing ``_hashlib`` or ``_ssl`` (OpenSSL reads the config
    once on first load). Leaves an existing OPENSSL_CONF untouched.
    """
    global _SCRIPT_SET_OPENSSL_CONF
    if os.environ.get("OPENSSL_CONF"):
        return
    loaded = [name for name in ("_hashlib", "_ssl") if name in sys.modules]
    if loaded:
        raise RuntimeError(
            f"OpenSSL was loaded (by {', '.join(loaded)}) before its "
            "configuration was chosen; import this module first"
        )
    here = os.path.dirname(os.path.abspath(__file__))
    conf = os.path.join(here, "openssl-cnsa.cnf")
    if not os.path.isfile(conf):
        sys.stderr.write(
            f"ERROR: {conf} not found.\n"
            "It tells OpenSSL to offer the proxy's TLS groups.  Run this script "
            "from a full checkout, or set OPENSSL_CONF to a copy of that file.\n"
        )
        sys.exit(2)
    os.environ["OPENSSL_CONF"] = conf
    _SCRIPT_SET_OPENSSL_CONF = True


_offer_cnsa_groups()

import base64  # noqa: E402
import hashlib  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import ssl  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import warnings  # noqa: E402
from urllib.parse import urlparse  # noqa: E402

import requests  # noqa: E402
from urllib3.exceptions import InsecureRequestWarning  # noqa: E402
from cryptography.exceptions import UnsupportedAlgorithm  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mlkem import (  # noqa: E402
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

# HKDF "info" for the token's AES-256-GCM key; the same bytes as patch 006 and
# proxy/src/attest.rs.
KDF_INFO = b"denbrowser-attest:v3 aes-256-gcm key"

PROXY_URL = os.environ.get("DENBROWSER_PROXY_URL", "https://localhost:8081").rstrip("/")
PUBLIC_KEY_PATH = os.environ.get("PUBLIC_KEY_PATH", "build/proxy-public.pem")
TLS_CERT_PATH = os.environ.get("DENBROWSER_TLS_CERT", "build/proxy-tls.crt")


def _env_flag(name):
    """Read a strict opt-in boolean from the environment."""
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


MACHINE_IDENTITY_ENABLED = _env_flag("DENBROWSER_MACHINE_IDENTITY_ENABLED")
MACHINE_MISMATCH_CN = os.environ.get(
    "DENBROWSER_MACHINE_MISMATCH_CN", "ws-4417.corp.example.com"
)

# When the proxy uses a self-signed dev cert, `requests` needs to be told to
# trust it.  Set VERIFY=False to skip TLS verification entirely (CI-only).
if TLS_CERT_PATH and os.path.exists(TLS_CERT_PATH):
    VERIFY = TLS_CERT_PATH
else:
    warnings.simplefilter("ignore", InsecureRequestWarning)
    VERIFY = False

# Client certificate for the proxy's [mtls] layer (scripts/gen-user-cert.sh).
# Presented only if both files exist; a proxy without mTLS simply never requests
# it, so this is safe to leave on by default.
CLIENT_CERT_PATH = os.environ.get("DENBROWSER_CLIENT_CERT", "build/user-cert.crt")
CLIENT_KEY_PATH = os.environ.get("DENBROWSER_CLIENT_KEY", "build/user-cert.key")
if os.path.exists(CLIENT_CERT_PATH) and os.path.exists(CLIENT_KEY_PATH):
    CLIENT_CERT = (CLIENT_CERT_PATH, CLIENT_KEY_PATH)
else:
    CLIENT_CERT = None

# Machine certificate for the proxy's [machine_identity] layer
# (scripts/gen-machine-cert.sh).  Unlike the client cert this never enters the
# TLS handshake — a handshake carries one client chain and the user cert already
# holds it — so it rides a header instead.  It is sent only when the explicit
# feature flag above is set; merely having test material on disk says nothing
# about whether the target proxy enabled the layer.
MACHINE_CERT_PATH = os.environ.get("DENBROWSER_MACHINE_CERT", "build/machine-cert.crt")
MACHINE_CA_PATH = os.environ.get("DENBROWSER_MACHINE_CA", "build/machine-ca.crt")
MACHINE_CA_KEY_PATH = os.environ.get("DENBROWSER_MACHINE_CA_KEY", "build/machine-ca.key")

# Sentinel distinguishing "caller said nothing, use the default cert" from
# "caller explicitly wants no machine header".
_DEFAULT = object()


def _der_b64(pem_path):
    """Load a PEM certificate and return its DER, base64 — the header format."""
    from cryptography.x509 import load_pem_x509_certificate

    with open(pem_path, "rb") as f:
        cert = load_pem_x509_certificate(f.read())
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


MACHINE_CERT = (
    _der_b64(MACHINE_CERT_PATH)
    if MACHINE_IDENTITY_ENABLED and os.path.exists(MACHINE_CERT_PATH)
    else None
)


def _load_public_key(path):
    with open(path, "rb") as f:
        data = f.read()
    try:
        key = serialization.load_pem_public_key(data)
    except UnsupportedAlgorithm as exc:
        raise SystemExit(
            f"ERROR: ML-KEM-1024 is not supported by this cryptography/OpenSSL build: {exc}\n"
            'Install cryptography>=48 linked against OpenSSL 3.5+.'
        )
    if not isinstance(key, MLKEM1024PublicKey):
        raise SystemExit(
            f"ERROR: {path} is not an ML-KEM-1024 public key "
            f"({type(key).__name__}).\n"
            "Attestation keys are ML-KEM-1024: run scripts/gen-attest-key.sh "
            "--force and restart the proxy with the new private key."
        )
    return key


def _make_attest(pub_key, *, nonce_b64, ts, host, method, path, body, unbound=False):
    """Mirror DenBrowserAttest.cpp::AddAttestHeaders (v3: kem_ct || iv || AES-256-GCM).

    When ``unbound`` is set, substitutes the ``unbound`` sentinel for the
    SHA-384 body hash so the proxy streams the body without buffering.
    """
    body_field = "unbound" if unbound else hashlib.sha384(body).hexdigest()
    plaintext = (
        f"denbrowser-attest:v3\n"
        f"{nonce_b64}\n{ts}\n{host}\n{method}\n{path}\n{body_field}"
    ).encode()

    shared, kem_ct = pub_key.encapsulate()
    aes_key = HKDF(algorithm=hashes.SHA384(), length=32, salt=None,
                   info=KDF_INFO).derive(shared)
    iv = os.urandom(12)
    ct_tag = AESGCM(aes_key).encrypt(iv, plaintext, None)
    token = base64.b64encode(kem_ct + iv + ct_tag).decode()
    return {
        "X-DenBrowser-Ts":    ts,
        "X-DenBrowser-Nonce": nonce_b64,
        "X-DenBrowser-Token": token,
    }


def _fresh_nonce_b64():
    return base64.b64encode(os.urandom(16)).decode()


def _mint_machine_cert(cn):
    """Mint a cert with the given CN, signed by the real machine CA.

    Lets the negative cases exercise a *validly issued* certificate that still
    must be refused — a name the proxy will not resolve to this client — which
    is the check standing in for proof of possession.  Returns None when the CA
    key is not available (a deployment-style run rather than a local one).
    """
    if not (os.path.exists(MACHINE_CA_PATH) and os.path.exists(MACHINE_CA_KEY_PATH)):
        return None

    import datetime

    from cryptography import x509
    from cryptography.x509.oid import NameOID

    with open(MACHINE_CA_PATH, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    with open(MACHINE_CA_KEY_PATH, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)

    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(
            rsa.generate_private_key(public_exponent=65537, key_size=4096).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(ca_key, hashes.SHA384())
    )
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def _run(pub_key):
    host = "localhost"
    passed = failed = 0

    def check(label, *, method, path, body, headers, expect, machine=_DEFAULT):
        nonlocal passed, failed
        full = {**headers, "Host": host}
        # Every request carries the machine certificate unless a case is
        # deliberately testing its absence or a bad value, so the existing
        # attestation cases keep passing with [machine_identity] enabled.
        if machine is _DEFAULT:
            cert = MACHINE_CERT if MACHINE_IDENTITY_ENABLED else None
        else:
            cert = machine
        if cert is not None:
            full["X-DenBrowser-Machine-Cert"] = cert
        try:
            r = requests.request(method, f"{PROXY_URL}{path}", data=body,
                                 headers=full, timeout=5, verify=VERIFY,
                                 cert=CLIENT_CERT)
            if r.status_code == expect:
                print(f"  PASS  {label}  (HTTP {r.status_code})")
                passed += 1
            else:
                print(f"  FAIL  {label}  (expected {expect}, got {r.status_code})")
                failed += 1
        except Exception as exc:
            print(f"  ERROR {label}: {exc}")
            failed += 1

    # ── Valid GET (no body) ─────────────────────────────────────────────────
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="GET", path="/", body=b"")
    check("Valid GET with no body",
          method="GET", path="/", body=None, headers=h, expect=200)

    # ── Valid POST (body bound by hash) ─────────────────────────────────────
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    body = b'{"hello":"world"}'
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="POST", path="/echo", body=body)
    check("Valid POST with hashed body",
          method="POST", path="/echo", body=body, headers=h, expect=200)

    # ── Replay rejected by nonce cache ──────────────────────────────────────
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="GET", path="/", body=b"")
    check("First use of nonce",
          method="GET", path="/", body=None, headers=h, expect=200)
    check("Replayed nonce rejected",
          method="GET", path="/", body=None, headers=h, expect=403)

    # ── Captured token re-used for a different path ─────────────────────────
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="GET", path="/legit", body=b"")
    # Same headers, different path — plaintext mismatch.
    check("Captured token cannot pivot to another path",
          method="GET", path="/admin", body=None, headers=h, expect=403)

    # ── Captured token re-used with a different method ──────────────────────
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="GET", path="/", body=b"")
    check("Captured token cannot switch method (GET→DELETE)",
          method="DELETE", path="/", body=None, headers=h, expect=403)

    # ── Tampered body rejected ──────────────────────────────────────────────
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="POST", path="/echo", body=b"original")
    check("Captured POST token cannot ship a different body",
          method="POST", path="/echo", body=b"tampered", headers=h, expect=403)

    # ── Bound body at the 64 KB cap streams through ──────────────────────────
    # The bound path buffers + hashes the whole body before contacting the
    # upstream, so it is capped at pingora's 64 KiB retry-buffer limit.  A body
    # exactly at the cap is still forwarded.
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    edge = b"z" * (64 * 1024)
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="POST", path="/echo", body=edge)  # bound (hashed)
    check("Bound body at 64 KB cap forwarded",
          method="POST", path="/echo", body=edge, headers=h, expect=200)

    # ── Large unbound upload streams through (no body hash) ──────────────────
    # 20 MB is far over the 64 KB bound-body cap; the unbound marker makes the
    # proxy stream it straight through instead of buffering + hashing.
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    big = b"x" * (20 * 1024 * 1024)
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="POST", path="/echo", body=big, unbound=True)
    check("Large unbound upload streams through (20 MB)",
          method="POST", path="/echo", body=big, headers=h, expect=200)

    # ── Bound body over the 64 KB cap is rejected ────────────────────────────
    # A hashed (bound) body larger than the retry-buffer cap cannot be replayed
    # to the upstream, so the proxy rejects it with 413 — the browser is
    # expected to send anything this large as an unbound upload instead.
    ts = str(int(time.time()))
    nonce = _fresh_nonce_b64()
    big = b"y" * (64 * 1024 + 1)
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                     method="POST", path="/echo", body=big)  # bound (hashed)
    check("Bound body over 64 KB cap rejected",
          method="POST", path="/echo", body=big, headers=h, expect=413)

    # ── Missing headers ─────────────────────────────────────────────────────
    check("Missing all attestation headers",
          method="GET", path="/", body=None, headers={}, expect=403)
    check("Missing X-DenBrowser-Nonce",
          method="GET", path="/", body=None,
          headers={"X-DenBrowser-Ts": ts, "X-DenBrowser-Token": "AAAA"},
          expect=403)

    # ── Stale timestamp ─────────────────────────────────────────────────────
    stale = str(int(time.time()) - 120)
    nonce = _fresh_nonce_b64()
    h = _make_attest(pub_key, nonce_b64=nonce, ts=stale, host=host,
                     method="GET", path="/", body=b"")
    check("Stale timestamp (120s ago, window is 30s)",
          method="GET", path="/", body=None, headers=h, expect=403)

    # ── Future timestamp within window ──────────────────────────────────────
    ahead = str(int(time.time()) + 10)
    nonce = _fresh_nonce_b64()
    h = _make_attest(pub_key, nonce_b64=nonce, ts=ahead, host=host,
                     method="GET", path="/", body=b"")
    check("Future timestamp within 30s window",
          method="GET", path="/", body=None, headers=h, expect=200)

    # ── Machine identity ────────────────────────────────────────────────────
    # Server configuration is explicit. A certificate may be present for a
    # different stack while this target has the layer disabled.
    if not MACHINE_IDENTITY_ENABLED:
        print("  SKIP  machine-identity cases (feature flag is off)")
    else:
        def machine_check(label, *, machine, expect):
            ts = str(int(time.time()))
            nonce = _fresh_nonce_b64()
            h = _make_attest(pub_key, nonce_b64=nonce, ts=ts, host=host,
                             method="GET", path="/", body=b"")
            check(label, method="GET", path="/", body=None, headers=h,
                  expect=expect, machine=machine)

        # A fully valid request — attestation *and* machine identity.
        machine_check("Valid machine certificate accepted",
                      machine=MACHINE_CERT, expect=200)

        machine_check("Missing machine certificate rejected",
                      machine=None, expect=403)

        machine_check("Malformed machine certificate header rejected",
                      machine="not-base64!!", expect=403)

        # Well-formed base64 that is not a certificate.
        machine_check("Non-certificate machine header rejected",
                      machine=base64.b64encode(b"hello").decode(), expect=403)

        # The user certificate is validly signed — by the wrong CA for this
        # layer.  This is what stops the two identities being interchangeable.
        if CLIENT_CERT:
            machine_check("Machine certificate from the wrong CA rejected",
                          machine=_der_b64(CLIENT_CERT_PATH), expect=403)
        else:
            print("  SKIP  wrong-CA machine cert case (no client cert)")

        # Issued by the *right* CA, but naming a machine this request did not
        # come from — the check that stands in for proof of possession.
        elsewhere = _mint_machine_cert(MACHINE_MISMATCH_CN)
        if elsewhere is None:
            print("  SKIP  wrong-host case (no build/machine-ca.key)")
        else:
            machine_check(
                "Valid machine certificate for another host rejected",
                machine=elsewhere, expect=403)

    print(f"\n  {passed} passed, {failed} failed")
    return failed == 0


def _curl_openssl(curl, env=None):
    """The (major, minor) of the OpenSSL that ``curl`` is built on, or None."""
    try:
        banner = subprocess.run([curl, "--version"], capture_output=True,
                                text=True, timeout=10, env=env).stdout
    except Exception:
        return None
    found = re.search(r"\bOpenSSL/(\d+)\.(\d+)", banner)
    return (int(found.group(1)), int(found.group(2))) if found else None


def _run_h2(pub_key):
    """The HTTP/2 path, driven by curl.

    ``requests`` speaks HTTP/1.1 only, but the proxy offers HTTP/2 first via
    ALPN, so a browser lands here.  Over HTTP/2 there is no Host header: curl
    derives ``:authority`` from the URL, which is also the host the token must
    bind, exactly as the browser does.  Every attestation check is the same code
    path as over HTTP/1.1; what these cases pin is that the negotiation happens,
    that the checks still fire, and that a rejection no longer costs the
    connection.
    """
    require_h2 = _env_flag("DENBROWSER_REQUIRE_H2")
    curl = shutil.which("curl")
    if curl is None:
        print(f"  {'FAIL' if require_h2 else 'SKIP'}  HTTP/2 cases (curl not found)")
        return not require_h2
    curl_env = None
    if _SCRIPT_SET_OPENSSL_CONF:
        curl_env = dict(os.environ)
        curl_env.pop("OPENSSL_CONF", None)
    built_on = _curl_openssl(curl, env=curl_env)
    if built_on is None or built_on < MIN_OPENSSL:
        found = ".".join(map(str, built_on)) if built_on else "another TLS library"
        print(f"  {'FAIL' if require_h2 else 'SKIP'}  HTTP/2 cases (curl is built on "
              f"{'OpenSSL ' if built_on else ''}{found}; the proxy's TLS groups "
              "need OpenSSL 3.5 or later)")
        return not require_h2
    host = urlparse(PROXY_URL).hostname
    passed = failed = 0

    def base(http):
        cmd = [curl, http, "--silent", "--output", os.devnull, "--max-time", "30",
               "--tlsv1.3", "--curves", TLS_GROUPS]
        cmd += ["--cacert", VERIFY] if isinstance(VERIFY, str) else ["--insecure"]
        if CLIENT_CERT:
            cmd += ["--cert", CLIENT_CERT[0], "--key", CLIENT_CERT[1]]
        return cmd

    def with_headers(cmd, headers):
        full = dict(headers)
        if MACHINE_IDENTITY_ENABLED and MACHINE_CERT is not None:
            full["X-DenBrowser-Machine-Cert"] = MACHINE_CERT
        for k, v in full.items():
            cmd += ["-H", f"{k}: {v}"]
        return cmd

    def check(label, *, method, path, body, headers, expect, http="--http2",
              version="2"):
        nonlocal passed, failed
        cmd = with_headers(base(http), headers)
        cmd += ["--request", method, "--write-out", "%{http_version} %{http_code}"]
        tmp = None
        if body is not None:
            tmp = tempfile.NamedTemporaryFile(delete=False)
            tmp.write(body)
            tmp.close()
            cmd += ["--data-binary", f"@{tmp.name}"]
        try:
            out = subprocess.run(cmd + [f"{PROXY_URL}{path}"], capture_output=True,
                                 text=True, timeout=60, env=curl_env).stdout.strip()
        except Exception as exc:
            print(f"  ERROR {label}: {exc}")
            failed += 1
            return
        finally:
            if tmp is not None:
                os.unlink(tmp.name)
        got_version, _, got_status = out.partition(" ")
        if got_status == str(expect) and got_version == version:
            print(f"  PASS  {label}  (HTTP/{got_version} {got_status})")
            passed += 1
        else:
            print(f"  FAIL  {label}  (expected HTTP/{version} {expect}, got {out!r})")
            failed += 1

    def attest(method, path, body=b"", unbound=False):
        return _make_attest(pub_key, nonce_b64=_fresh_nonce_b64(), ts=str(int(time.time())),
                            host=host, method=method, path=path, body=body, unbound=unbound)

    check("HTTP/2 negotiated: valid GET",
          method="GET", path="/", body=None, headers=attest("GET", "/"), expect=200)

    body = b'{"hello":"world"}'
    check("HTTP/2: valid POST with hashed body",
          method="POST", path="/echo", body=body,
          headers=attest("POST", "/echo", body), expect=200)

    edge = b"z" * (64 * 1024)
    check("HTTP/2: bound body at 64 KB cap forwarded",
          method="POST", path="/echo", body=edge,
          headers=attest("POST", "/echo", edge), expect=200)

    big = b"y" * (64 * 1024 + 1)
    check("HTTP/2: bound body over 64 KB cap rejected",
          method="POST", path="/echo", body=big,
          headers=attest("POST", "/echo", big), expect=413)

    upload = b"x" * (1024 * 1024)
    check("HTTP/2: unbound upload streams through (1 MB)",
          method="POST", path="/echo", body=upload,
          headers=attest("POST", "/echo", upload, unbound=True), expect=200)

    check("HTTP/2: missing attestation headers",
          method="GET", path="/", body=None, headers={}, expect=403)

    h = attest("GET", "/")
    check("HTTP/2: first use of nonce",
          method="GET", path="/", body=None, headers=h, expect=200)
    check("HTTP/2: replayed nonce rejected",
          method="GET", path="/", body=None, headers=h, expect=403)

    check("HTTP/1.1 still negotiated when the client insists",
          method="GET", path="/", body=None, headers=attest("GET", "/"),
          expect=200, http="--http1.1", version="1.1")

    # Two requests in one curl run share the connection.  Over HTTP/2 a 403
    # resets only its stream, so the second request must not reconnect.
    label = "HTTP/2: 403 resets the stream, connection stays usable"
    cmd = base("--http2") + ["--write-out", "%{http_code} %{num_connects}\n",
                             f"{PROXY_URL}/", "--next"]
    # `base()` starts with the program name; the second segment must not.
    cmd += with_headers(base("--http2")[1:], attest("GET", "/"))
    cmd += ["--write-out", "%{http_code} %{num_connects}\n", f"{PROXY_URL}/"]
    try:
        lines = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=60, env=curl_env).stdout.split()
    except Exception as exc:
        lines = [repr(exc)]
    if lines == ["403", "1", "200", "0"]:
        print(f"  PASS  {label}  (403 then 200 without reconnecting)")
        passed += 1
    else:
        print(f"  FAIL  {label}  (expected '403 1 200 0', got {' '.join(lines)!r})")
        failed += 1

    # Over HTTP/1.1 a 403 closes the connection, and curl's next transfer
    # reconnects offering the cached TLS session.  The proxy must resume it:
    # without a session-ID context OpenSSL refuses any resumption on a
    # client-authenticated listener and curl fails with exit code 35.
    label = "HTTP/1.1: reconnect after a 403 resumes the TLS session"
    cmd = base("--http1.1") + ["--write-out", "%{http_code} %{num_connects}\n",
                               f"{PROXY_URL}/", "--next"]
    cmd += with_headers(base("--http1.1")[1:], attest("GET", "/"))
    cmd += ["--write-out", "%{http_code} %{num_connects}\n", f"{PROXY_URL}/"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=curl_env)
        lines, code = proc.stdout.split(), proc.returncode
    except Exception as exc:
        lines, code = [repr(exc)], -1
    if lines == ["403", "1", "200", "1"] and code == 0:
        print(f"  PASS  {label}  (403, then 200 on a new connection)")
        passed += 1
    else:
        print(f"  FAIL  {label}  (expected '403 1 200 1' exit 0, got {' '.join(lines)!r} exit {code})")
        failed += 1

    print(f"\n  {passed} passed, {failed} failed  (HTTP/2)")
    return failed == 0


if __name__ == "__main__":
    if ssl.OPENSSL_VERSION_INFO[:2] < MIN_OPENSSL:
        print(f"ERROR: this Python's ssl module is built on {ssl.OPENSSL_VERSION}.")
        print("The proxy accepts only an ML-KEM-1024 TLS key exchange, which needs")
        print("OpenSSL 3.5 or later.  Run this with such a Python, for example the")
        print("client image of test/minimal-proxy-stack.")
        sys.exit(1)

    if not os.path.exists(PUBLIC_KEY_PATH):
        print(f"ERROR: public key not found at {PUBLIC_KEY_PATH}")
        print("Run scripts/gen-attest-key.sh first.")
        sys.exit(1)

    if MACHINE_IDENTITY_ENABLED and MACHINE_CERT is None:
        print(
            "ERROR: machine identity is enabled but no certificate exists at "
            f"{MACHINE_CERT_PATH}"
        )
        sys.exit(1)

    pub_key = _load_public_key(PUBLIC_KEY_PATH)
    try:
        pub_key.encapsulate()
    except UnsupportedAlgorithm as exc:
        print(f"ERROR: ML-KEM-1024 is not supported by this cryptography/OpenSSL build: {exc}")
        print('Install cryptography>=48 linked against OpenSSL 3.5+.')
        sys.exit(2)
    print(f"Public key  : {PUBLIC_KEY_PATH}")
    print(f"Proxy URL   : {PROXY_URL}")
    openssl_conf = os.environ.get("OPENSSL_CONF", "(unset)")
    groups_note = (
        f"groups {TLS_GROUPS}"
        if _SCRIPT_SET_OPENSSL_CONF
        else f"OPENSSL_CONF={openssl_conf}"
    )
    print(f"TLS         : {ssl.OPENSSL_VERSION}, {groups_note}")
    print(f"TLS verify  : {VERIFY!r}")
    print(f"Client cert : {CLIENT_CERT[0] if CLIENT_CERT else '(none)'}")
    print(f"Machine cert: {MACHINE_CERT_PATH if MACHINE_CERT else '(none)'}")
    print(
        "Machine identity tests: "
        f"{'enabled' if MACHINE_IDENTITY_ENABLED else 'disabled'}\n"
    )

    ok = _run(pub_key)
    print()
    ok = _run_h2(pub_key) and ok
    sys.exit(0 if ok else 1)
