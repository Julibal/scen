"""Tests for SCEN. Run with:  python -m unittest discover -s tests"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from scen.scanner import scan_path, scan_text  # noqa: E402
from scen.cbom import build_cbom  # noqa: E402
from scen.report import readiness_score, render_html  # noqa: E402

SAMPLES = os.path.join(HERE, "samples")


def found(findings, location, family):
    return [f for f in findings if f.location == location and f.family == family]


class CodeDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings, cls.files = scan_path(SAMPLES)

    def test_python(self):
        rsa = found(self.findings, "app.py", "RSA")
        self.assertEqual(len(rsa), 1, "commented-out code must be ignored")
        self.assertEqual(rsa[0].size, 1024)
        self.assertEqual(rsa[0].severity, "critical")
        self.assertTrue(found(self.findings, "app.py", "EC"))
        self.assertTrue(found(self.findings, "app.py", "MD5"))
        self.assertTrue(found(self.findings, "app.py", "RSA-SIG"), "JWT RS256")

    def test_typescript(self):
        self.assertEqual(found(self.findings, "server.ts", "RSA")[0].size, 2048)
        self.assertTrue(found(self.findings, "server.ts", "ECDH"))
        self.assertTrue(found(self.findings, "server.ts", "SHA1"))
        self.assertTrue(found(self.findings, "server.ts", "ECDSA"))

    def test_java_reads_size_from_next_line(self):
        self.assertEqual(found(self.findings, "Crypto.java", "RSA")[0].size, 3072)
        self.assertTrue(found(self.findings, "Crypto.java", "ML-KEM"), "quantum-safe use is reported as info")

    def test_go_c_rust_csharp(self):
        self.assertEqual(found(self.findings, "main.go", "RSA")[0].size, 2048)
        self.assertEqual(found(self.findings, "tls.c", "RSA")[0].size, 2048)
        self.assertEqual(found(self.findings, "lib.rs", "RSA")[0].size, 2048)
        self.assertEqual(found(self.findings, "Program.cs", "RSA")[0].size, 2048)
        self.assertTrue(found(self.findings, "Program.cs", "ECDH"))

    def test_go_import_deduplicated(self):
        rsa = found(self.findings, "main.go", "RSA")
        self.assertEqual([f.function for f in rsa], ["keygen"])

    def test_config(self):
        self.assertTrue(found(self.findings, "nginx.conf", "OLD-TLS"))
        self.assertTrue(found(self.findings, "nginx.conf", "RSA-ENC"))

    def test_plain_words_do_not_trigger(self):
        self.assertFalse([f for f in self.findings if f.location == "README.md"])

    def test_no_false_positive_on_modern_tls(self):
        out = scan_text("ok.conf", "ssl_protocols TLSv1.2 TLSv1.3;", "config")
        self.assertFalse([f for f in out if f.family == "OLD-TLS"])


@unittest.skipUnless(shutil.which("openssl"), "openssl command not available")
class KeyAndCertificateDetection(unittest.TestCase):
    """Keys are generated at test time so no private key is ever committed."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        run = lambda *a: subprocess.run(a, cwd=cls.tmp, check=True, capture_output=True)  # noqa: E731
        run("openssl", "genrsa", "-out", "rsa_private.pem", "2048")
        run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ec_private.pem")
        run("openssl", "pkey", "-in", "ec_private.pem", "-pubout", "-out", "ec_public.pem")
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "cert_key.pem",
            "-out", "cert.pem", "-days", "30", "-subj", "/CN=demo.example/O=Demo Co")
        run("openssl", "x509", "-in", "cert.pem", "-outform", "der", "-out", "cert.der")
        cls.findings, _ = scan_path(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_private_keys_are_critical(self):
        rsa = found(self.findings, "rsa_private.pem", "RSA")[0]
        self.assertEqual((rsa.severity, rsa.size), ("critical", 2048))
        ec = found(self.findings, "ec_private.pem", "EC")[0]
        self.assertEqual((ec.severity, ec.extra["curve"]), ("critical", "P-256"))

    def test_public_key(self):
        self.assertEqual(found(self.findings, "ec_public.pem", "EC")[0].extra["curve"], "P-256")

    def test_certificates_pem_and_der(self):
        for name in ("cert.pem", "cert.der"):
            cert = [f for f in self.findings if f.location == name and f.rule_id == "cert-key"][0]
            self.assertEqual(cert.size, 2048)
            self.assertIn("CN=demo.example", cert.extra["subject"])


class Outputs(unittest.TestCase):
    def test_cbom_and_report(self):
        findings, files = scan_path(SAMPLES)
        bom = build_cbom(findings, "samples", readiness_score(findings))
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        types = {c["cryptoProperties"]["assetType"] for c in bom["components"]}
        self.assertIn("algorithm", types)
        json.dumps(bom)
        page = render_html(findings, "samples", files)
        self.assertIn("Quantum-readiness report", page)

    def test_demo_reads_no_user_files(self):
        with tempfile.TemporaryDirectory() as out:
            from scen.demo import run_demo
            run_demo(out, open_browser=False)
            self.assertTrue(os.path.exists(os.path.join(out, "scen-report.html")))

    def test_score_bounds(self):
        self.assertEqual(readiness_score([]), 100)

    def test_cli_fail_on(self):
        with tempfile.TemporaryDirectory() as out:
            code = subprocess.run([sys.executable, "-m", "scen", "scan", SAMPLES, "--out", out, "-q",
                                   "--fail-on", "high"], cwd=os.path.dirname(HERE)).returncode
            self.assertEqual(code, 1)
            self.assertTrue(os.path.exists(os.path.join(out, "scen-cbom.json")))


if __name__ == "__main__":
    unittest.main()
