"""Walk a project folder and collect cryptography findings from code, keys and certificates."""

import base64
import os
from dataclasses import dataclass, field, asdict

from . import der
from .algorithms import FAMILIES, OID_NAMES, SEVERITY_ORDER
from .rules import language_for, rules_for

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
             ".tox", ".idea", ".vscode", "target", ".next", ".nuxt", "coverage", ".gradle", ".terraform",
             "Pods", "DerivedData", ".pytest_cache", ".mypy_cache"}
KEY_EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".key", ".p8", ".pk8", ".csr"}
KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
OUTPUT_NAMES = {"scen-report.html", "scen-cbom.json", "scen-findings.json"}
MAX_BYTES = 2_000_000
COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", ";", "<!--")


@dataclass
class Finding:
    family: str
    severity: str
    source: str                 # code, key, certificate, tls
    location: str
    line: int
    detail: str
    function: str
    rule_id: str = ""
    evidence: str = ""
    size: int = None
    extra: dict = field(default_factory=dict)

    @property
    def info(self):
        return FAMILIES[self.family]

    def to_dict(self):
        d = asdict(self)
        fam = self.info
        d.update({"algorithm": fam.name, "primitive": fam.primitive, "quantum": fam.quantum,
                  "why": fam.why, "fix": fam.fix})
        return d


def _adjust(f: Finding) -> Finding:
    if f.family in ("RSA", "RSA-ENC", "RSA-SIG") and f.size and f.size < 2048:
        f.severity = "critical"
        f.detail += f"; a {f.size}-bit key is already too small today"
    return f


def _is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk[:8192]


def scan_text(path_label: str, text: str, language: str):
    findings = []
    rules = rules_for(language)
    if not rules:
        return findings
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or len(stripped) > 2000:
            continue
        if language != "text" and stripped.startswith(COMMENT_PREFIXES):
            continue
        low = line.lower()
        for rule in rules:
            if rule.kw and rule.kw not in low:
                continue
            if rule.pattern.search(line):
                size = None
                if rule.size:
                    m = rule.size.search(line)
                    if not m:  # key size is often set on the next few lines
                        for nxt in lines[lineno:lineno + 3]:
                            m = rule.size.search(nxt)
                            if m:
                                break
                    if m:
                        try:
                            size = int(m.group(1))
                        except ValueError:
                            size = None
                fam = FAMILIES[rule.family]
                findings.append(_adjust(Finding(
                    family=rule.family, severity=fam.severity, source="code", location=path_label,
                    line=lineno, detail=rule.detail, function=rule.function, rule_id=rule.rule_id,
                    evidence=stripped[:200], size=size)))
    return findings


def _key_finding(label, info, path_label, line, private):
    family = OID_NAMES.get(info.get("oid"), ("", ""))[0]
    if not family:
        return None
    fam = FAMILIES[family]
    severity = "critical" if private else fam.severity
    detail = ("Private key stored in the project" if private else "Public key") + f" ({label})"
    if info.get("curve"):
        detail += f", curve {info['curve']}"
    return _adjust(Finding(family=family, severity=severity, source="key", location=path_label, line=line,
                           detail=detail, function="key", rule_id="key-file", size=info.get("bits"),
                           extra={"private": private, "curve": info.get("curve", "")}))


def cert_findings(cert: dict, location: str, line: int, source="certificate"):
    out = []
    key_family = cert.get("key_family")
    base_extra = {"subject": cert["subject"], "issuer": cert["issuer"], "not_before": cert["not_before"],
                  "not_after": cert["not_after"], "serial": cert["serial"],
                  "signature_algorithm": cert["signature_name"], "key_algorithm": cert["key_name"],
                  "curve": cert["key"].get("curve", "")}
    if key_family:
        fam_key = {"RSA": "RSA-SIG", "EC": "ECDSA"}.get(key_family, key_family)
        out.append(_adjust(Finding(
            family=fam_key, severity=FAMILIES[fam_key].severity, source=source, location=location, line=line,
            detail=f"Certificate key: {cert['key_name']}" + (f" {cert['key']['bits']}-bit" if cert['key'].get('bits') else ""),
            function="authentication", rule_id="cert-key", size=cert["key"].get("bits"), extra=dict(base_extra))))
    sig_family = cert.get("signature_family")
    if sig_family and sig_family != {"RSA": "RSA-SIG", "EC": "ECDSA"}.get(key_family, key_family):
        out.append(Finding(
            family=sig_family, severity=FAMILIES[sig_family].severity, source=source, location=location, line=line,
            detail=f"Certificate signed with {cert['signature_name']}", function="sign", rule_id="cert-signature",
            extra=dict(base_extra)))
    if "SHA1" in cert["signature_name"].upper().replace("-", ""):
        out.append(Finding(family="SHA1", severity="medium", source=source, location=location, line=line,
                           detail="Certificate signature uses SHA-1", function="sign", rule_id="cert-sha1",
                           extra=dict(base_extra)))
    return out


def scan_key_material(path_label: str, data: bytes):
    findings = []
    blocks = list(der.pem_blocks(data))
    if not blocks and data[:1] == b"\x30":
        blocks = [("CERTIFICATE", data, 1)]  # raw DER, most often a certificate
    for label, blob, line in blocks:
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                findings.extend(cert_findings(der.parse_certificate(blob), path_label, line))
            elif label == "PRIVATE KEY":
                findings.append(_key_finding("PKCS#8", der.parse_pkcs8(blob), path_label, line, True))
            elif label == "RSA PRIVATE KEY":
                findings.append(_key_finding("PKCS#1", der.parse_pkcs1_private(blob), path_label, line, True))
            elif label == "EC PRIVATE KEY":
                findings.append(_key_finding("SEC1", der.parse_sec1_private(blob), path_label, line, True))
            elif label == "DSA PRIVATE KEY":
                findings.append(_key_finding("DSA", {"oid": "1.2.840.10040.4.1"}, path_label, line, True))
            elif label == "OPENSSH PRIVATE KEY":
                ktype = der.parse_openssh_private(blob)
                oid = {"ssh-rsa": "1.2.840.113549.1.1.1", "ssh-ed25519": "1.3.101.112",
                       "ssh-dss": "1.2.840.10040.4.1"}.get(ktype, "1.2.840.10045.2.1" if ktype.startswith("ecdsa") else "")
                findings.append(_key_finding(f"OpenSSH {ktype}", {"oid": oid}, path_label, line, True))
            elif label == "PUBLIC KEY":
                _, s, e = der.tlv(blob, 0)
                findings.append(_key_finding("SubjectPublicKeyInfo", der.parse_spki(blob, s, e), path_label, line, False))
            elif label == "RSA PUBLIC KEY":
                findings.append(_key_finding("PKCS#1", {"oid": "1.2.840.113549.1.1.1"}, path_label, line, False))
        except (der.DERError, IndexError, ValueError, base64.binascii.Error):
            continue
    return [f for f in findings if f]


def _dedupe(findings):
    """Drop import-only findings when the same file already has a concrete finding of that family."""
    concrete = {(f.location, f.family) for f in findings if f.function != "import"}
    seen, out = set(), []
    for f in findings:
        if f.function == "import" and (f.location, f.family) in concrete:
            continue
        key = (f.location, f.line, f.family, f.rule_id)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def scan_path(root: str, include_vendor=False, progress=None):
    root = os.path.abspath(root)
    findings, files_scanned = [], 0
    skip = set(SKIP_DIRS)
    if not include_vendor:
        skip.add("vendor")
    if os.path.isfile(root):
        walker = [(os.path.dirname(root), [], [os.path.basename(root)])]
        base = os.path.dirname(root)
    else:
        walker = os.walk(root)
        base = root
    for dirpath, dirnames, filenames in walker:
        dirnames[:] = sorted(d for d in dirnames if d not in skip and not d.startswith(".cache"))
        for name in sorted(filenames):
            if name in OUTPUT_NAMES:
                continue
            path = os.path.join(dirpath, name)
            label = os.path.relpath(path, base)
            try:
                if os.path.getsize(path) > MAX_BYTES or os.path.islink(path):
                    continue
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            ext = os.path.splitext(name)[1].lower()
            is_key_file = ext in KEY_EXTENSIONS or name in KEY_NAMES
            if b"-----BEGIN " in data or (is_key_file and data[:1] == b"\x30"):
                findings.extend(scan_key_material(label, data))
                files_scanned += 1
                if is_key_file:
                    continue
            if _is_binary(data):
                continue
            language = language_for(name)
            if not language:
                continue
            files_scanned += 1
            text = data.decode("utf-8", "replace")
            findings.extend(scan_text(label, text, language))
            if progress:
                progress(files_scanned)
    findings = _dedupe(findings)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.location, f.line))
    return findings, files_scanned
