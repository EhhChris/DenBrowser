# Minimal proxy Compose stack

This is the smallest runnable example of the DenBrowser proxy in front of a TLS
upstream. The stack builds the Rust proxy and starts it in front of a static
nginx site. Only the proxy is published to the host, on
`https://127.0.0.1:8081`. nginx has no host port and joins only the internal
`upstream` network, whose other member is the proxy.

Generate the development identity, attestation key, and mTLS user material once
from the repository root:

```bash
./scripts/gen-attest-key.sh
./scripts/gen-proxy-tls.sh --name compose-proxy --host proxy --san localhost
./scripts/gen-user-cert.sh
./scripts/gen-machine-cert.sh --cn machine-client
```

Material generated before the move to ML-KEM-1024 keys and RSA-4096
certificates has to be replaced. Run the four commands again, adding `--force`
to `gen-attest-key.sh` and `gen-proxy-tls.sh`, which otherwise refuse to
overwrite a key; the other two always replace their output. The proxy refuses
to start with an older (EC P-256) attestation key, and its listener no longer
accepts the P-256 user certificate the older script issued.

Every TLS hop in the stack runs the profile the proxy enforces: TLS 1.3,
`TLS_AES_256_GCM_SHA384`, and an ML-KEM-1024 key exchange. That needs OpenSSL
3.5 or later at each end, which is why the client image is built on Debian 13
and installs `cryptography` from PyPI, and why `nginx.conf` restricts the
upstream to the same profile (the proxy's default `upstream_tls_profile` is
`cnsa2`). If nginx exits naming its `ssl_ecdh_curve` line, the cached
`nginx:alpine` image predates OpenSSL 3.5; refresh it with
`docker compose -f test/minimal-proxy-stack/compose.yml pull upstream`.

Then build and start both services:

```bash
docker compose -f test/minimal-proxy-stack/compose.yml up --build -d
docker compose -f test/minimal-proxy-stack/compose.yml logs -f proxy
```

`config.toml` enables mTLS and machine identity. The integration client runs as
the one-shot `machine-client` Compose service on the proxy's `ingress` network,
and receives the user and machine certificates through Compose secrets. Run it
from the repository root:

```bash
docker compose -f test/minimal-proxy-stack/compose.yml run --build --use-aliases --rm machine-client
```

Stop and remove the stack with:

```bash
docker compose -f test/minimal-proxy-stack/compose.yml down
```

The upstream currently reuses the development proxy certificate so the stack
can be started from the existing generated files. Accordingly, the proxy uses
`--insecure-upstream` in this local-only stack. A production deployment must
give the upstream its own trusted identity and must not disable upstream TLS
verification.

## How the machine DNS check works here

Running the Python client on the host and reaching the published port would
cross Docker's NAT, so the proxy would see the bridge gateway rather than the
host process. The one-shot client avoids that path: it joins the same
user-defined `ingress` bridge as the proxy and connects to `proxy:8081`
directly. Docker DNS resolves the stable service name `machine-client` to the
client container's current bridge address, and that is also the TCP peer address
the proxy observes. The `--use-aliases` flag is required because Compose does
not otherwise apply the service's network aliases to containers created by
`docker compose run`. No static container addresses are needed.

The positive certificate is therefore generated with `CN=machine-client`. For
the deterministic mismatch case, the test mints a valid certificate with
`CN=upstream`: the proxy can resolve that name on its separate `upstream`
network, but its address cannot equal the client container's ingress address.

The stack uses a dedicated development TLS certificate whose primary name is
`proxy`, because that is the name the in-network client connects to. `localhost`
is included as an extra SAN for host-side diagnostics. If the dedicated
`build/compose-proxy-tls.{crt,key}` files already exist, regenerate them with:

```bash
./scripts/gen-proxy-tls.sh --name compose-proxy --host proxy --san localhost --force
```

This certificate is test-stack material and is not the `proxy-tls.crt` identity
referenced by a normal DenBrowser build.

The published `https://127.0.0.1:8081` port remains available for diagnostics,
but host-originated requests are expected to fail the enabled machine check.
This Compose test covers certificate verification, Docker DNS, and peer-address
matching; testing a real signed-binary firewall policy still requires a
domain-managed workstation or VM.
