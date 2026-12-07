"""Minimal DER/ASN.1 reader for X.509 certificates, public keys and private keys.

Only the fields SCEN needs are decoded: algorithm OIDs, curve, key size,
subject, issuer and validity dates. No third-party packages are required.
"""

import base64
import re
import struct

from .algorithms import OID_NAMES, CURVE_OIDS

SEQ, SET, INT, BITSTR, OCTSTR, NULL, OID = 0x30, 0x31, 0x02, 0x03, 0x04, 0x05, 0x06
UTCTIME, GENTIME = 0x17, 0x18
NAME_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C"}


class DERError(ValueError):
    pass


def tlv(data, pos):
    """Return (tag, value_start, value_end) for the element at pos."""
    if pos + 2 > len(data):
        raise DERError("truncated")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise DERError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise DERError("truncated value")
    return tag, pos, end


def children(data, start, end):
    out, pos = [], start
    while pos < end:
        tag, s, e = tlv(data, pos)
        out.append((tag, s, e))
        pos = e
    return out


def decode_oid(raw):
    if not raw:
        return ""
    first = raw[0]
    parts = [str(first // 40), str(first % 40)] if first < 80 else ["2", str(first - 80)]
    value = 0
    for b in raw[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _time(data, tag, s, e):
    text = data[s:e].decode("ascii", "replace")
    if tag == UTCTIME and len(text) >= 12:
        year = int(text[:2])
        year += 2000 if year < 50 else 1900
        return f"{year:04d}-{text[2:4]}-{text[4:6]}T{text[6:8]}:{text[8:10]}:{text[10:12]}Z"
    if tag == GENTIME and len(text) >= 14:
        return f"{text[:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z"
    return text


def _name(data, s, e):
    parts = []
    for tag, rs, re_ in children(data, s, e):
        if tag != SET:
            continue
        for t2, as_, ae in children(data, rs, re_):
            if t2 != SEQ:
                continue
            items = children(data, as_, ae)
            if len(items) >= 2 and items[0][0] == OID:
                key = NAME_OIDS.get(decode_oid(data[items[0][1]:items[0][2]]))
                if key:
                    val = data[items[1][1]:items[1][2]].decode("utf-8", "replace")
                    parts.append(f"{key}={val}")
    return ", ".join(parts)


def _int_bits(raw):
    return int.from_bytes(raw, "big").bit_length()


def parse_algorithm_identifier(data, s, e):
    items = children(data, s, e)
    oid = decode_oid(data[items[0][1]:items[0][2]]) if items and items[0][0] == OID else ""
    param = ""
    if len(items) > 1 and items[1][0] == OID:
        param = decode_oid(data[items[1][1]:items[1][2]])
    return oid, param


def parse_spki(data, s, e):
    """SubjectPublicKeyInfo -> dict(oid, curve, bits)."""
    items = children(data, s, e)
    oid, param = parse_algorithm_identifier(data, items[0][1], items[0][2])
    info = {"oid": oid, "curve": CURVE_OIDS.get(param, param), "bits": None}
    if oid == "1.2.840.113549.1.1.1" and len(items) > 1 and items[1][0] == BITSTR:
        bs, be = items[1][1] + 1, items[1][2]  # skip unused-bits byte
        try:
            _, rs, re_ = tlv(data, bs)
            parts = children(data, rs, re_)
            if parts and parts[0][0] == INT:
                info["bits"] = _int_bits(data[parts[0][1]:parts[0][2]])
        except DERError:
            pass
    elif oid == "1.2.840.10045.2.1":
        info["bits"] = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}.get(info["curve"])
    elif oid in ("1.3.101.110", "1.3.101.112"):
        info["bits"] = 256
    elif oid in ("1.3.101.111", "1.3.101.113"):
        info["bits"] = 448
    return info


def parse_certificate(der):
    _, cs, ce = tlv(der, 0)
    cert = children(der, cs, ce)
    _, ts, te = cert[0]
    tbs = children(der, ts, te)
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0
    serial = der[tbs[i][1]:tbs[i][2]].hex()
    sig_oid, _ = parse_algorithm_identifier(der, tbs[i + 1][1], tbs[i + 1][2])
    issuer = _name(der, tbs[i + 2][1], tbs[i + 2][2])
    validity = children(der, tbs[i + 3][1], tbs[i + 3][2])
    not_before = _time(der, *validity[0])
    not_after = _time(der, *validity[1])
    subject = _name(der, tbs[i + 4][1], tbs[i + 4][2])
    spki = parse_spki(der, tbs[i + 5][1], tbs[i + 5][2])
    return {
        "serial": serial,
        "signature_oid": sig_oid,
        "signature_name": OID_NAMES.get(sig_oid, ("", sig_oid))[1],
        "signature_family": OID_NAMES.get(sig_oid, ("", ""))[0],
        "issuer": issuer,
        "subject": subject,
        "not_before": not_before,
        "not_after": not_after,
        "key": spki,
        "key_family": OID_NAMES.get(spki["oid"], ("", ""))[0],
        "key_name": OID_NAMES.get(spki["oid"], ("", spki["oid"]))[1],
    }


def parse_pkcs8(der):
    """PrivateKeyInfo -> dict(oid, curve)."""
    _, s, e = tlv(der, 0)
    items = children(der, s, e)
    oid, param = parse_algorithm_identifier(der, items[1][1], items[1][2])
    bits = None
    if oid == "1.2.840.113549.1.1.1" and len(items) > 2 and items[2][0] == OCTSTR:
        try:
            bits = parse_pkcs1_private(der[items[2][1]:items[2][2]])["bits"]
        except (DERError, IndexError):
            bits = None
    return {"oid": oid, "curve": CURVE_OIDS.get(param, param), "bits": bits}


def parse_pkcs1_private(der):
    _, s, e = tlv(der, 0)
    items = children(der, s, e)
    return {"oid": "1.2.840.113549.1.1.1", "curve": "", "bits": _int_bits(der[items[1][1]:items[1][2]])}


def parse_sec1_private(der):
    _, s, e = tlv(der, 0)
    curve = ""
    for tag, cs, ce in children(der, s, e):
        if tag == 0xA0:
            _, os_, oe = tlv(der, cs)
            curve = CURVE_OIDS.get(decode_oid(der[os_:oe]), "")
    return {"oid": "1.2.840.10045.2.1", "curve": curve, "bits": None}


def parse_openssh_private(raw):
    """Return the key type string (e.g. 'ssh-rsa', 'ssh-ed25519') from an OpenSSH private key."""
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        return ""
    pos = len(magic)

    def string(p):
        (n,) = struct.unpack(">I", raw[p:p + 4])
        return raw[p + 4:p + 4 + n], p + 4 + n

    _, pos = string(pos)          # cipher name
    _, pos = string(pos)          # kdf name
    _, pos = string(pos)          # kdf options
    pos += 4                      # number of keys
    blob, pos = string(pos)       # first public key blob
    (n,) = struct.unpack(">I", blob[:4])
    return blob[4:4 + n].decode("ascii", "replace")


PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\s+(.*?)-----END \1-----", re.S)


def pem_blocks(text_bytes):
    for m in PEM_RE.finditer(text_bytes):
        label = m.group(1).decode("ascii")
        body = re.sub(rb"[^A-Za-z0-9+/=]", b"", m.group(2))
        try:
            der = base64.b64decode(body)
        except Exception:
            continue
        line = text_bytes.count(b"\n", 0, m.start()) + 1
        yield label, der, line
