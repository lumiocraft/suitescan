# suitescan

**TLS configuration and certificate hygiene scanner with CI exit codes. Zero dependencies.**

Point it at a host and get the certificate, expiry countdown, which TLS versions the server
accepts, whether HSTS is set, and a list of findings with a concrete fix for each. One Python
file, no OpenSSL binary, no pip install.

```sh
curl -LO https://github.com/lumiocraft/suitescan/releases/latest/download/suitescan.pyz && chmod +x suitescan.pyz
./suitescan.pyz example.com   # needs only Python 3.9+
```

**1. A server to check**

![openssl commands starting a TLS 1.2 server with a self-signed certificate](docs/step1-server.png)

**2. Scan it**

![suitescan showing certificate, TLS versions and three findings](docs/step2-scan.png)

**3. Gate a deploy**

![exit codes 1 and 2](docs/step3-gate.png)

Real hosts, from `scripts/make_demo.py`:

![suitescan on an expired certificate](docs/expired.png)

![suitescan on a healthy host](docs/healthy.png)

[![CI](https://github.com/lumiocraft/suitescan/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/suitescan/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumiocraft/suitescan?color=d97706)](https://github.com/lumiocraft/suitescan/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-d97706.svg)](https://www.python.org)

## Why suitescan

Inspired by [SSLyze](https://github.com/nabla-c0d3/sslyze) (3.3k+ stars), the standard fast TLS
scanner. SSLyze is thorough but is a package with native dependencies. suitescan covers the
checks most teams gate deploys on, in a file you can drop on any box or CI runner.

| | openssl s_client | SSLyze | suitescan |
|---|---|---|---|
| Cert expiry countdown | manual parsing | yes | yes |
| Per-protocol probe (1.0 to 1.3) | one flag per run | yes | one run |
| HSTS check | no | yes | yes |
| Findings with fix hints | no | no | yes |
| CI exit-code gates | no | partial | `--fail-if-days`, `--fail-if-old-tls`, `--fail-on-findings` |
| Install | system package | pip + native deps | one Python file |

## Install

```sh
curl -LO https://github.com/lumiocraft/suitescan/releases/latest/download/suitescan.pyz
chmod +x suitescan.pyz
```

Verify the download against the checksums published with the release:

```sh
curl -LO https://github.com/lumiocraft/suitescan/releases/latest/download/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Or copy `suitescan.py`. It is the whole program.

## Usage

```sh
suitescan example.com
suitescan example.com:8443 https://other.example.org
suitescan example.com --json
```

With multiple targets, `--json` prints one complete JSON object per target, concatenated
(not wrapped in an array); parse it as a JSON stream.

```sh
suitescan example.com --fail-if-days 21     # cron / CI: exit 1 when the cert expires soon
suitescan example.com --fail-if-old-tls     # exit 1 if TLS 1.0 or 1.1 is accepted
suitescan example.com --fail-on-findings    # strictest gate
```

Exit codes: `0` ok, `1` a gate tripped, `2` unreachable host or handshake failure.

Protocol probes depend on what your local Python/OpenSSL build allows. A protocol shown as
`-` is not offered or cannot be tested from this client.

## Scope and limits

- The HSTS probe is a verified HTTPS request to the host: on a 443 host whose certificate
  chain is broken, the probe cannot complete and HSTS reports as not set, even if the
  header is present. Check the certificate finding first in that case.
- If a handshake succeeds but the certificate cannot be decoded, suitescan refuses to print
  empty "?" fields and reports an error (exit 2) instead.
- Tests run offline against local fixture servers (generated self-signed certificates);
  no public-network sweep runs in CI.

## Development

```sh
python3 -m unittest discover -s tests   # 15 tests, local TLS server with generated certs
python3 scripts/make_demo.py            # regenerate docs/ captures (needs network)
```

The images in `docs/` are renders of real `suitescan` runs (github.com and expired.badssl.com)
captured by `scripts/make_demo.py`.

Contributions are welcome: open an issue first for anything bigger than a bug fix, keep the
tool dependency-free, and add a test with each change.

## License

MIT - see [LICENSE](LICENSE).

---

Made by Lumiocraft - https://github.com/lumiocraft
