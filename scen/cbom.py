"""Write findings as a CycloneDX 1.6 Cryptography Bill of Materials (CBOM)."""

import datetime as _dt
import uuid

from . import __version__, TOOL_NAME
from .algorithms import FAMILIES

FUNCTION_MAP = {"keygen": "keygen", "key": "keygen", "encrypt": "encrypt", "decrypt": "decrypt",
                "sign": "sign", "verify": "verify", "authentication": "verify", "key-agree": "keyderive",
                "digest": "digest", "tls": "other", "import": "unknown"}


def _algo_ref(family, size=None, curve=None):
    suffix = f"-{size}" if size else (f"-{curve}" if curve else "")
    return f"crypto/algorithm/{family.lower()}{suffix.lower()}"


def _algo_name(family, size=None, curve=None):
    fam = FAMILIES[family]
    if size and family.startswith("RSA"):
        return f"RSA-{size}"
    if curve:
        return f"{fam.name} {curve}"
    return fam.name


def build_cbom(findings, project_name, readiness=None):
    algorithms, certs, keys, protocols = {}, {}, [], {}

    for f in findings:
        curve = f.extra.get("curve") or None
        ref = _algo_ref(f.family, f.size, curve)
        fam = FAMILIES[f.family]
        if ref not in algorithms:
            props = {"primitive": fam.primitive, "cryptoFunctions": [],
                     "nistQuantumSecurityLevel": fam.nist_level}
            if f.size:
                props["parameterSetIdentifier"] = str(f.size)
            if curve:
                props["curve"] = curve
            comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": _algo_name(f.family, f.size, curve),
                    "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                    "properties": [{"name": "scen:quantum", "value": fam.quantum},
                                   {"name": "scen:severity", "value": f.severity}],
                    "evidence": {"occurrences": []}}
            if fam.oid:
                comp["cryptoProperties"]["oid"] = fam.oid
            algorithms[ref] = comp
        comp = algorithms[ref]
        func = FUNCTION_MAP.get(f.function, "other")
        if func not in comp["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]:
            comp["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"].append(func)
        occ = {"location": f.location, "additionalContext": f.detail}
        if f.line:
            occ["line"] = f.line
        comp["evidence"]["occurrences"].append(occ)

        if f.source in ("certificate", "tls") and f.rule_id == "cert-key":
            serial = f.extra.get("serial", "")
            cref = f"crypto/certificate/{serial or len(certs)}"
            if cref not in certs:
                certs[cref] = {
                    "type": "cryptographic-asset", "bom-ref": cref,
                    "name": f.extra.get("subject") or "certificate",
                    "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                        "subjectName": f.extra.get("subject", ""), "issuerName": f.extra.get("issuer", ""),
                        "notValidBefore": f.extra.get("not_before", ""), "notValidAfter": f.extra.get("not_after", ""),
                        "subjectPublicKeyRef": ref, "certificateFormat": "X.509"}},
                    "evidence": {"occurrences": [{"location": f.location, **({"line": f.line} if f.line else {})}]}}
        if f.source == "key":
            keys.append({
                "type": "cryptographic-asset", "bom-ref": f"crypto/key/{len(keys) + 1}",
                "name": f.detail,
                "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                    "type": "private-key" if f.extra.get("private") else "public-key",
                    "algorithmRef": ref, **({"size": f.size} if f.size else {})}},
                "evidence": {"occurrences": [{"location": f.location, "line": f.line}]}})
        if f.source == "tls" and f.extra.get("protocol"):
            pref = f"crypto/protocol/tls/{f.location}"
            if pref not in protocols:
                protocols[pref] = {
                    "type": "cryptographic-asset", "bom-ref": pref, "name": f"TLS at {f.location}",
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                        "type": "tls", "version": f.extra.get("protocol", "").replace("TLSv", ""),
                        "cipherSuites": [{"name": f.extra.get("cipher", "")}]}}}

    meta_props = []
    if readiness is not None:
        meta_props.append({"name": "scen:readiness-score", "value": str(readiness)})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": __version__,
                                      "publisher": "BuildON Inc"}]},
            "component": {"type": "application", "bom-ref": "project", "name": project_name},
            "properties": meta_props,
        },
        "components": list(algorithms.values()) + list(certs.values()) + keys + list(protocols.values()),
    }
