import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import suitescan

HAVE_OPENSSL = shutil.which("openssl") is not None


def make_cert(days=30, cn="test.local"):
    d = tempfile.mkdtemp()
    key = os.path.join(d, "key.pem")
    crt = os.path.join(d, "crt.pem")
    base = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
            "-out", crt, "-days", str(days), "-subj", "/CN=" + cn]
    # LibreSSL (macOS system openssl) has no -addext; the SAN is not needed by these tests
    san = ["-addext", "subjectAltName=DNS:" + cn]
    if subprocess.run(base + san, capture_output=True).returncode != 0:
        subprocess.run(base, check=True, capture_output=True)
    return crt, key


def tls_server(crt, key, min_v=ssl.TLSVersion.TLSv1_2, max_v=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    ctx.minimum_version = min_v
    if max_v:
        ctx.maximum_version = max_v
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                tls = ctx.wrap_socket(conn, server_side=True)
                tls.close()
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=loop, daemon=True).start()
    return port


class TestParseTarget(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(suitescan.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(suitescan.parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(suitescan.parse_target("https://example.com/path"), ("example.com", 443))


class TestCertFacts(unittest.TestCase):
    def test_days_and_flags(self):
        future = datetime.now(timezone.utc) + timedelta(days=10)
        past = datetime.now(timezone.utc) - timedelta(days=10)
        cert = {
            "subject": ((("commonName", "a.test"),),),
            "issuer": ((("commonName", "CA"),),),
            "subjectAltName": (("DNS", "a.test"), ("DNS", "www.a.test")),
            "notBefore": past.strftime("%b %d %H:%M:%S %Y GMT"),
            "notAfter": future.strftime("%b %d %H:%M:%S %Y GMT"),
            "serialNumber": "AB12",
        }
        facts = suitescan.cert_facts(cert)
        self.assertEqual(facts["subject_cn"], "a.test")
        self.assertEqual(facts["issuer_cn"], "CA")
        self.assertIn(facts["days_left"], (9, 10))
        self.assertFalse(facts["expired"])
        self.assertFalse(facts["self_signed"])
        self.assertEqual(len(facts["sans"]), 2)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class TestLiveScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.crt, cls.key = make_cert(days=30, cn="localhost")
        cls.port = tls_server(cls.crt, cls.key)

    def test_scan_self_signed_flags(self):
        result = suitescan.scan("localhost:%d" % self.port, timeout=4, do_hsts=False)
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any("does not verify" in t or "self-signed" in t for t in titles))
        self.assertIn("TLS 1.2", result["protocols"])
        self.assertEqual(result["cert"]["subject_cn"], "localhost")
        self.assertIn(result["cert"]["days_left"], (29, 30))
        self.assertFalse(result["cert"]["expired"])

    def test_protocol_refusal(self):
        result = suitescan.scan("localhost:%d" % self.port, timeout=4, do_hsts=False)
        # server only speaks 1.2+; 1.0/1.1 must be refused or unsupported
        for old in ("TLS 1.0", "TLS 1.1"):
            self.assertIn(result["protocols"][old], (False, None))
        self.assertTrue(result["protocols"]["TLS 1.2"] in (True, "TLSv1.2"))

    def test_old_tls_server_flagged(self):
        try:
            port = tls_server(self.crt, self.key,
                              min_v=ssl.TLSVersion.TLSv1_2,
                              max_v=ssl.TLSVersion.TLSv1_2)
        except ssl.SSLError:
            self.skipTest("build cannot restrict to 1.2 only")
        result = suitescan.scan("localhost:%d" % port, timeout=4, do_hsts=False)
        # modern floor still satisfied (1.2 allowed); no "no modern TLS" finding
        self.assertFalse(any(f["title"].startswith("no modern") for f in result["findings"]))

    def test_cli_exit_codes(self):
        rc = suitescan.main(["--no-color", "--no-hsts", "localhost:%d" % self.port])
        self.assertEqual(rc, 0)  # findings exist but no gate given
        rc = suitescan.main(["--no-color", "--no-hsts", "--fail-on-findings",
                           "localhost:%d" % self.port])
        self.assertEqual(rc, 1)  # self-signed is a finding
        rc = suitescan.main(["--no-color", "--no-hsts", "--fail-if-days", "10",
                           "localhost:%d" % self.port])
        self.assertEqual(rc, 0)  # 30-day cert is fine
        rc = suitescan.main(["--no-color", "--no-hsts", "--fail-if-days", "60",
                           "localhost:%d" % self.port])
        self.assertEqual(rc, 1)

    def test_cli_json(self):
        rc = suitescan.main(["--json", "--no-hsts", "localhost:%d" % self.port])
        self.assertEqual(rc, 0)

    def test_unreachable(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
        rc = suitescan.main(["--no-color", "127.0.0.1:%d" % p])
        self.assertEqual(rc, 2)

    def test_render(self):
        result = suitescan.scan("localhost:%d" % self.port, timeout=4, do_hsts=False)
        text = suitescan.render(result, suitescan.Palette(True))
        self.assertIn("\x1b[", text)
        self.assertIn("TLS", text)


class TestHandshakeFailure(unittest.TestCase):
    def test_non_tls_port_is_clean_error(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(4)
        port = srv.getsockname()[1]
        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                c.sendall(b"HTTP/1.0 200 OK\r\n\r\nhi"); c.close()
        threading.Thread(target=loop, daemon=True).start()
        rc = suitescan.main(["--no-color", "--timeout", "3", "127.0.0.1:%d" % port])
        srv.close()
        self.assertEqual(rc, 2)


class TestInputValidation(unittest.TestCase):
    def test_timeout_nan_exits_2_without_traceback(self):
        import io
        from contextlib import redirect_stderr
        err = io.StringIO()
        with redirect_stderr(err):
            rc = suitescan.main(["--no-color", "--timeout", "nan", "example.com"])
        self.assertEqual(rc, 2)
        self.assertIn("--timeout", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_timeout_negative_and_inf_exit_2(self):
        import io
        from contextlib import redirect_stderr
        for val in ("-1", "0", "inf", "-inf"):
            err = io.StringIO()
            with redirect_stderr(err):
                # = form so argparse accepts negative-looking values
                rc = suitescan.main(["--no-color", "--timeout=" + val, "example.com"])
            self.assertEqual(rc, 2, val)
            self.assertNotIn("Traceback", err.getvalue())


class TestCertDecodeGuard(unittest.TestCase):
    def test_undecodable_cert_after_handshake_is_error_not_empty_fields(self):
        def fake_fetch(host, port, timeout):
            return {}, ("TLS_AES_256_GCM_SHA384", "TLSv1.3"), "TLSv1.3"
        orig = suitescan.fetch_cert
        suitescan.fetch_cert = fake_fetch
        try:
            try:
                suitescan.scan("example.com", timeout=1, do_hsts=False)
                raise AssertionError("scan should have raised ScanError")
            except suitescan.ScanError as exc:
                self.assertIn("could not be decoded", str(exc))
        finally:
            suitescan.fetch_cert = orig


class AccentColorTest(unittest.TestCase):
    """The highlight color is amber; blue, purple and cyan ANSI codes are never used."""

    def test_accent_is_amber(self):
        self.assertEqual(suitescan.Palette(True).accent("x"), "\x1b[1;33mx\x1b[0m")
        self.assertEqual(suitescan.Palette(False).accent("x"), "x")
        self.assertFalse(hasattr(suitescan.Palette, "cyan"))

    def test_no_blue_family_codes_in_source(self):
        with open(suitescan.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIsNone(re.search(r'_(?:w|wrap)\("(?:34|35|36|94|95|96)"', src))


if __name__ == "__main__":
    unittest.main()
