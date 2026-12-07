"""Check a live server's TLS connection: protocol, cipher suite, key exchange and certificate."""

import socket
import ssl

from . import der
from .algorithms import FAMILIES
from .scanner import Finding, cert_findings


def parse_target(target: str):
    target = target.strip()
    for prefix in ("https://", "http://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    target = target.split("/", 1)[0]
    if target.startswith("[") and "]" in target:          # [IPv6]:port
        host, _, rest = target[1:].partition("]")
        port = int(rest.lstrip(":") or 443)
    elif target.count(":") == 1:
        host, port = target.split(":")
        port = int(port)
    else:
        host, port = target, 443
    return host, port


def scan_tls(target: str, timeout: float = 8.0):
    host, port = parse_target(target)
    label = f"{host}:{port}"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ValueError, AttributeError):
        pass
    findings = []
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as sock:
            version = sock.version() or ""
            cipher_name, _, cipher_bits = sock.cipher() or ("", "", 0)
            peer_der = sock.getpeercert(binary_form=True)
            group = getattr(sock, "group", None)
            group = group() if callable(group) else None

    summary = {"protocol": version, "cipher": cipher_name, "cipher_bits": cipher_bits, "group": group or ""}

    def add(family, detail, function="tls", severity=None):
        findings.append(Finding(family=family, severity=severity or FAMILIES[family].severity, source="tls",
                                location=label, line=0, detail=detail, function=function,
                                rule_id="tls", extra=dict(summary)))

    if version in ("SSLv3", "TLSv1", "TLSv1.1"):
        add("OLD-TLS", f"Server negotiated {version}")

    if version == "TLSv1.3":
        if group and "MLKEM" in group.upper():
            add("HYBRID-KEM", f"TLS 1.3 key exchange uses {group}")
        elif group:
            fam = "X25519" if "25519" in group or "448" in group else "ECDH"
            add(fam, f"TLS 1.3 key exchange uses {group} (no ML-KEM)")
        else:
            add("X25519", "TLS 1.3 key exchange group could not be read by this Python version. "
                "Servers without the hybrid X25519MLKEM768 group usually use X25519 or P-256, "
                "both quantum-vulnerable. Confirm the group with your server configuration.",
                severity="medium")
    elif cipher_name:
        if "ECDHE" in cipher_name:
            add("ECDH", f"TLS key exchange ECDHE ({cipher_name})")
        elif cipher_name.startswith(("DHE", "EDH")):
            add("DH", f"TLS key exchange DHE ({cipher_name})")
        else:
            add("RSA-ENC", f"TLS key exchange uses static RSA ({cipher_name}); no forward secrecy")

    if "3DES" in cipher_name or "DES-CBC3" in cipher_name:
        add("3DES", f"Cipher suite uses Triple DES ({cipher_name})")
    if "RC4" in cipher_name:
        add("RC4", f"Cipher suite uses RC4 ({cipher_name})")
    if cipher_bits == 128 and "AES" in cipher_name:
        add("AES-128", f"Cipher suite uses 128-bit AES ({cipher_name})")

    if peer_der:
        try:
            cert = der.parse_certificate(peer_der)
            for f in cert_findings(cert, label, 0, source="tls"):
                f.extra.update(summary)
                findings.append(f)
        except (der.DERError, IndexError, ValueError):
            pass
    return findings, summary
