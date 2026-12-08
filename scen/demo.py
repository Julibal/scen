"""`scen demo`: scan a small fake project so people can see SCEN work before using real code.

Nothing on the user's machine is read. The demo writes a throwaway sample project
into a temporary folder, scans it, saves the reports in ./scen-demo and opens the
HTML report in the browser.
"""

import os
import pathlib
import shutil
import tempfile
import webbrowser

SAMPLE_FILES = {
    "payments/keys.py": (
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "import hashlib\n\n"
        "signing_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "session_key = ec.generate_private_key(ec.SECP256R1())\n"
        "checksum = hashlib.md5(b'invoice').hexdigest()\n"
    ),
    "web/auth.ts": (
        "import { generateKeyPairSync, createECDH } from 'crypto';\n"
        "const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
        "const ecdh = createECDH('prime256v1');\n"
        "export const jwtOptions = { algorithm: 'RS256' };\n"
    ),
    "services/Signer.java": (
        "import java.security.*;\n"
        "class Signer {\n"
        "  Signature sig() throws Exception { return Signature.getInstance(\"SHA256withECDSA\"); }\n"
        "  KeyPairGenerator pq() throws Exception { return KeyPairGenerator.getInstance(\"ML-KEM\"); }\n"
        "}\n"
    ),
    "infra/nginx.conf": (
        "server {\n"
        "  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n"
        "  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA;\n"
        "}\n"
    ),
}


def run_demo(out_dir="scen-demo", open_browser=True):
    from .cli import _run

    tmp = tempfile.mkdtemp(prefix="scen-demo-")
    project = os.path.join(tmp, "demo-project")
    try:
        for rel, text in SAMPLE_FILES.items():
            path = os.path.join(project, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        print("SCEN demo: scanning a fake sample project. None of your own files are read.")
        code = _run([project], [], out_dir, "all", None, False, False)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    report = os.path.abspath(os.path.join(out_dir, "scen-report.html"))
    if open_browser and os.path.exists(report):
        try:
            webbrowser.open(pathlib.Path(report).as_uri())
        except Exception:
            pass
    print(f"Open the report any time: {report}")
    return code
