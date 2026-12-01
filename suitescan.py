#!/usr/bin/env python3
"""lumio-suitescan: TLS configuration and certificate hygiene scanner.

Connects to TLS services, reports certificate chain details and expiry,
probes which protocol versions the server still accepts, checks HSTS, and
gates CI on the results. Standard library only, Python 3.9+.
"""
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import argparse
import json
import math
import os
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone

VERSION = "1.1.0"

PROTOCOLS = [
    ("TLS 1.0", ssl.TLSVersion.TLSv1, False),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1, False),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2, True),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3, True),
]


class ScanError(Exception):
    pass


def parse_target(text):
    text = text.strip()
    if text.startswith("https://"):
        text = text[len("https://"):].split("/")[0]
    if ":" in text and text.rsplit(":", 1)[1].isdigit():
        host, port = text.rsplit(":", 1)
        return host, int(port)
    return text, 443


def probe_protocol(host, port, version, timeout):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except ValueError:
        return None  # this OpenSSL build cannot speak it at all
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return tls.version()
    except (ssl.SSLError, OSError):
        return False


def fetch_cert(host, port, timeout):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
            cipher = tls.cipher()
            negotiated = tls.version()
    return cert, cipher, negotiated


def fetch_cert_unverified(host, port, timeout):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher()
            negotiated = tls.version()
    return decode_der_cert(der), cipher, negotiated


def decode_der_cert(der):
    """Decode a DER certificate into getpeercert()-style data (stdlib only).

    An unverified handshake returns an empty dict from getpeercert(), so the
    DER bytes are written to a temp PEM and decoded with ssl's own parser.
    """
    import tempfile
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        path = fh.name
    try:
        return ssl._ssl._test_decode_cert(path)
    except Exception:
        return {}
    finally:
        os.unlink(path)


def parse_cert_time(text):
    return datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def cert_facts(cert):
    """Extract display facts from a getpeercert() dict (verified or not)."""
    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    not_before = parse_cert_time(cert["notBefore"]) if "notBefore" in cert else None
    not_after = parse_cert_time(cert["notAfter"]) if "notAfter" in cert else None
    now = datetime.now(timezone.utc)
    return {
        "subject_cn": subject.get("commonName", "?"),
        "issuer_cn": issuer.get("commonName", "?"),
        "sans": sans,
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "days_left": (not_after - now).days if not_after else None,
        "expired": bool(not_after and not_after < now),
        "not_yet_valid": bool(not_before and not_before > now),
        "self_signed": subject == issuer and bool(subject),
        "serial": cert.get("serialNumber"),
    }


def check_hsts(host, timeout):
    url = "https://%s/" % host
    req = urllib.request.Request(url, method="HEAD",
                                 headers={"User-Agent": "lumio-suitescan/" + VERSION})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.headers.get("Strict-Transport-Security")
    except Exception:
        return None


def scan(target, timeout=6.0, do_hsts=True, verify=True):
    host, port = parse_target(target)
    try:
        if verify:
            cert, cipher, negotiated = fetch_cert(host, port, timeout)
            verify_error = None
        else:
            raise ssl.SSLError("skipped")
    except ssl.SSLError as exc:
        verify_error = str(exc)
        try:
            cert, cipher, negotiated = fetch_cert_unverified(host, port, timeout)
        except (ssl.SSLError, OSError) as exc2:
            raise ScanError("%s: handshake failed with this client's TLS floor (%s). "
                            "The server may only offer TLS 1.0/1.1 or weak ciphers" % (target, exc2))
    except OSError as exc:
        raise ScanError("%s: %s" % (target, exc))

    if not cert:
        raise ScanError("%s: handshake succeeded but the certificate could "
                        "not be decoded; refusing to report empty fields" % target)

    facts = cert_facts(cert)
    protocols = {}
    for name, version, _modern in PROTOCOLS:
        result = probe_protocol(host, port, version, timeout)
        protocols[name] = result
    findings = []

    def add(sev, title, detail, fix):
        findings.append({"severity": sev, "title": title,
                         "detail": detail, "fix": fix})

    if verify_error:
        add("high", "certificate chain does not verify",
            verify_error[:120],
            "fix the chain, hostname match, or expiry; do not deploy unverifiable certs")
    if facts["expired"]:
        add("high", "certificate expired",
            "notAfter was %s" % facts["not_after"], "renew the certificate now")
    elif facts["days_left"] is not None and facts["days_left"] <= 14:
        add("medium", "certificate expires in %d days" % facts["days_left"],
            "notAfter is %s" % facts["not_after"],
            "renew soon; automate with ACME if possible")
    if facts["not_yet_valid"]:
        add("high", "certificate not yet valid", "notBefore is %s" % facts["not_before"],
            "check the server clock and the certificate")
    if facts["self_signed"]:
        add("medium", "self-signed certificate",
            "subject equals issuer (%s)" % facts["subject_cn"],
            "use a CA-issued certificate for anything clients must trust")
    for name, _v, modern in PROTOCOLS:
        if not modern and protocols.get(name):
            add("high" if name == "TLS 1.0" else "medium",
                "%s is enabled" % name,
                "the server completed a %s handshake" % name,
                "disable %s; TLS 1.2+ is the modern floor" % name)
    if not any(protocols.get(n) for n, _v, m in PROTOCOLS if m):
        add("high", "no modern TLS version works",
            "TLS 1.2 and 1.3 handshakes both failed",
            "enable TLS 1.2 or 1.3")
    hsts = check_hsts(host, timeout) if do_hsts and port == 443 else None
    if do_hsts and port == 443 and hsts is None:
        add("low", "no HSTS header",
            "Strict-Transport-Security missing on https://%s/" % host,
            "serve Strict-Transport-Security: max-age=31536000; includeSubDomains")
    return {
        "target": target, "host": host, "port": port,
        "negotiated": negotiated, "cipher": cipher[0] if cipher else None,
        "cert": facts, "protocols": {k: (True if v else v)
                                     for k, v in protocols.items()},
        "hsts": hsts, "findings": findings,
        "verify_error": verify_error,
    }


# ------------------------------------------------------------------ output

class Palette:
    def __init__(self, enabled):
        self.enabled = enabled

    def _w(self, code, t):
        return "\x1b[%sm%s\x1b[0m" % (code, t) if self.enabled else t

    def red(self, t): return self._w("31", t)
    def yellow(self, t): return self._w("33", t)
    def green(self, t): return self._w("32", t)
    def accent(self, t): return self._w("1;33", t)
    def dim(self, t): return self._w("90", t)
    def bold(self, t): return self._w("1", t)


def render(result, pal):
    lines = []
    cert = result["cert"]
    lines.append(pal.bold("lumio-suitescan: %s" % result["target"]))
    exp = "%s (%s days left)" % ((cert["not_after"] or "?")[:10], cert["days_left"])
    if cert["expired"]:
        exp = pal.red(exp)
    elif cert["days_left"] is not None and cert["days_left"] <= 14:
        exp = pal.yellow(exp)
    lines.append("  cert:     %s issued by %s" % (pal.accent(cert["subject_cn"]),
                                                  cert["issuer_cn"]))
    lines.append("  expires:  %s" % exp)
    if cert["sans"]:
        shown = ", ".join(cert["sans"][:4])
        if len(cert["sans"]) > 4:
            shown += " +%d more" % (len(cert["sans"]) - 4)
        lines.append("  SANs:     %s" % pal.dim(shown))
    lines.append("  session:  %s with %s" % (result["negotiated"], result["cipher"]))
    proto_cells = []
    for name, _v, modern in PROTOCOLS:
        state = result["protocols"].get(name)
        label = name.replace("TLS ", "TLS")
        if state:
            proto_cells.append(pal.green(label + " ✓") if modern
                               else pal.red(label + " ✗ enabled"))
        elif state is False:
            proto_cells.append(pal.dim(label + " —") if not modern
                               else pal.yellow(label + " refused"))
        else:
            proto_cells.append(pal.dim(label + " n/a"))
    lines.append("  TLS:      " + "   ".join(proto_cells))
    if result["port"] == 443:
        if result["hsts"]:
            lines.append("  HSTS:     " + pal.green("present"))
        else:
            lines.append("  HSTS:     " + pal.yellow("missing"))
    if result["findings"]:
        lines.append("")
        for f in result["findings"]:
            tag = {"high": pal.red("[HIGH]  "), "medium": pal.yellow("[MED]   "),
                   "low": pal.dim("[LOW]   ")}[f["severity"]]
            lines.append("  %s %s" % (tag, f["title"]))
            lines.append("           %s" % pal.dim(f["detail"]))
            lines.append("           fix: %s" % f["fix"])
    else:
        lines.append("")
        lines.append("  " + pal.green("no findings - TLS posture looks good"))
    return "\n".join(lines)


# ------------------------------------------------------------------ cli

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="suitescan",
        description="TLS configuration and certificate hygiene scanner. "
                    "Zero dependencies.")
    p.add_argument("--version", action="version", version="suitescan " + VERSION)
    p.add_argument("targets", nargs="+", help="host[:port] or https://host")
    p.add_argument("--timeout", type=float, default=6.0)
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-hsts", action="store_true", help="skip the HSTS check")
    p.add_argument("--fail-if-days", type=int, default=None, metavar="N",
                   help="exit 1 if any certificate expires within N days")
    p.add_argument("--fail-if-old-tls", action="store_true",
                   help="exit 1 if TLS 1.0 or 1.1 is enabled")
    p.add_argument("--fail-on-findings", action="store_true",
                   help="exit 1 on any finding")
    p.add_argument("--no-color", dest="color", action="store_false")
    args = p.parse_args(argv)

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("suitescan: --timeout must be a positive finite number, got %r"
              % args.timeout, file=sys.stderr)
        return 2

    tty = sys.stdout.isatty() if hasattr(sys.stdout, "isatty") else False
    pal = Palette(args.color and (tty or os.environ.get("SUITESCAN_FORCE_COLOR") == "1"))

    results = []
    rc = 0
    for target in args.targets:
        try:
            result = scan(target, args.timeout, do_hsts=not args.no_hsts)
        except ScanError as exc:
            print("suitescan: %s" % exc, file=sys.stderr)
            rc = 2
            continue
        results.append(result)
        if args.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            print(render(result, pal))
            if target != args.targets[-1]:
                print("")

    if rc == 2:
        return 2
    for r in results:
        days = r["cert"]["days_left"]
        if args.fail_if_days is not None and days is not None and days <= args.fail_if_days:
            return 1
        if args.fail_if_old_tls:
            for name, _v, modern in PROTOCOLS:
                if not modern and r["protocols"].get(name):
                    return 1
        if args.fail_on_findings and r["findings"]:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
