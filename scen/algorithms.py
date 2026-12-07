"""Catalog of cryptographic algorithm families and how quantum computing affects them.

Each family carries:
  primitive   CycloneDX primitive name (pke, signature, key-agree, kem, hash, block-cipher, ...)
  quantum     "vulnerable"  - broken by Shor's algorithm on a large quantum computer
              "weakened"    - security roughly halved by Grover's algorithm (use larger sizes)
              "classical"   - already weak today, before any quantum computer
              "safe"        - a NIST post-quantum standard (or hash-based signature)
  severity    critical / high / medium / low / info
  nist_level  CycloneDX nistQuantumSecurityLevel (0 = no quantum security)
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Family:
    key: str
    name: str
    primitive: str
    quantum: str
    severity: str
    nist_level: int
    oid: str
    why: str
    fix: str


_KEX_FIX = (
    "Move key exchange to hybrid ML-KEM (NIST FIPS 203), e.g. the X25519MLKEM768 TLS group. "
    "OpenSSL 3.5+, Go 1.24+ (crypto/mlkem), Java 24+ and recent BoringSSL builds support ML-KEM."
)
_SIG_FIX = (
    "Plan a move to ML-DSA (NIST FIPS 204) or SLH-DSA (FIPS 205) for signatures; "
    "use hybrid or dual signatures during the transition."
)

FAMILIES = {
    f.key: f
    for f in [
        Family("RSA-ENC", "RSA encryption", "pke", "vulnerable", "high", 0, "1.2.840.113549.1.1.1",
               "RSA encryption is broken by Shor's algorithm. Data encrypted today can be recorded "
               "now and decrypted later (harvest now, decrypt later).",
               _KEX_FIX),
        Family("RSA", "RSA", "pke", "vulnerable", "high", 0, "1.2.840.113549.1.1.1",
               "RSA keys are broken by Shor's algorithm, whether used to encrypt or to sign.",
               _KEX_FIX + " For signatures, p" + _SIG_FIX[1:]),
        Family("RSA-SIG", "RSA signature", "signature", "vulnerable", "medium", 0, "1.2.840.113549.1.1.11",
               "RSA signatures can be forged once a large quantum computer exists.",
               _SIG_FIX),
        Family("ECDSA", "ECDSA", "signature", "vulnerable", "medium", 0, "1.2.840.10045.2.1",
               "Elliptic-curve signatures can be forged with Shor's algorithm.",
               _SIG_FIX),
        Family("EC", "Elliptic-curve key", "pke", "vulnerable", "high", 0, "1.2.840.10045.2.1",
               "Elliptic-curve keys are broken by Shor's algorithm, whether used for key exchange or signing.",
               _KEX_FIX + " For signatures, p" + _SIG_FIX[1:]),
        Family("ECDH", "ECDH key agreement", "key-agree", "vulnerable", "high", 0, "1.3.132.1.12",
               "Elliptic-curve key exchange is broken by Shor's algorithm; recorded traffic can be "
               "decrypted later.",
               _KEX_FIX),
        Family("EDDSA", "EdDSA (Ed25519/Ed448)", "signature", "vulnerable", "medium", 0, "1.3.101.112",
               "Ed25519 and Ed448 are elliptic-curve signatures and are broken by Shor's algorithm.",
               _SIG_FIX),
        Family("X25519", "X25519/X448 key agreement", "key-agree", "vulnerable", "high", 0, "1.3.101.110",
               "X25519 and X448 key exchange are broken by Shor's algorithm on their own; "
               "pair them with ML-KEM.",
               _KEX_FIX),
        Family("DH", "Diffie-Hellman", "key-agree", "vulnerable", "high", 0, "1.2.840.113549.1.3.1",
               "Finite-field Diffie-Hellman is broken by Shor's algorithm; recorded traffic can be "
               "decrypted later.",
               _KEX_FIX),
        Family("DSA", "DSA", "signature", "vulnerable", "high", 0, "1.2.840.10040.4.1",
               "DSA is broken by Shor's algorithm and is already deprecated for new signatures.",
               _SIG_FIX),
        Family("ELGAMAL", "ElGamal", "pke", "vulnerable", "high", 0, "",
               "ElGamal relies on discrete logarithms, which Shor's algorithm solves.",
               _KEX_FIX),
        Family("AES-128", "AES-128", "block-cipher", "weakened", "low", 1, "2.16.840.1.101.3.4.1.2",
               "Grover's algorithm roughly halves symmetric key strength; 128-bit keys keep a smaller margin.",
               "Prefer AES-256 for data that must stay secret for many years."),
        Family("3DES", "Triple DES", "block-cipher", "classical", "high", 0, "1.2.840.113549.3.7",
               "Triple DES is already deprecated by NIST, quantum or not.",
               "Replace with AES-256-GCM."),
        Family("RC4", "RC4", "stream-cipher", "classical", "high", 0, "1.2.840.113549.3.4",
               "RC4 is broken today and prohibited in TLS.",
               "Replace with AES-256-GCM or ChaCha20-Poly1305."),
        Family("OLD-TLS", "SSLv3 / TLS 1.0 / TLS 1.1", "protocol", "classical", "high", 0, "",
               "These protocol versions are deprecated and lack modern key exchange.",
               "Allow only TLS 1.2 and TLS 1.3, and enable the hybrid X25519MLKEM768 group on TLS 1.3."),
        Family("MD5", "MD5", "hash", "classical", "medium", 0, "1.2.840.113549.2.5",
               "MD5 collisions are practical today; it must not be used for security.",
               "Use SHA-256, SHA-384 or SHA-3."),
        Family("SHA1", "SHA-1", "hash", "classical", "medium", 0, "1.3.14.3.2.26",
               "SHA-1 collisions are practical today; it is deprecated for signatures.",
               "Use SHA-256, SHA-384 or SHA-3."),
        Family("ML-KEM", "ML-KEM (Kyber)", "kem", "safe", "info", 3, "2.16.840.1.101.3.4.4.2",
               "ML-KEM is the NIST post-quantum key-encapsulation standard (FIPS 203).",
               "No change needed. Keep it hybrid with X25519 during the transition if required."),
        Family("ML-DSA", "ML-DSA (Dilithium)", "signature", "safe", "info", 3, "2.16.840.1.101.3.4.3.18",
               "ML-DSA is the NIST post-quantum signature standard (FIPS 204).",
               "No change needed."),
        Family("SLH-DSA", "SLH-DSA (SPHINCS+)", "signature", "safe", "info", 1, "2.16.840.1.101.3.4.3.20",
               "SLH-DSA is a NIST hash-based post-quantum signature standard (FIPS 205).",
               "No change needed."),
        Family("FALCON", "Falcon (FN-DSA)", "signature", "safe", "info", 1, "",
               "Falcon is selected by NIST for standardization as FN-DSA.",
               "No change needed; track the final FN-DSA standard."),
        Family("HYBRID-KEM", "Hybrid X25519 + ML-KEM", "kem", "safe", "info", 3, "",
               "Hybrid key exchange combines X25519 with ML-KEM and is quantum-safe.",
               "No change needed."),
    ]
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_WEIGHT = {"critical": 25, "high": 8, "medium": 4, "low": 1, "info": 0}

# DER object identifiers used when parsing keys and certificates.
OID_NAMES = {
    "1.2.840.113549.1.1.1": ("RSA", "rsaEncryption"),
    "1.2.840.113549.1.1.5": ("RSA-SIG", "sha1WithRSAEncryption"),
    "1.2.840.113549.1.1.11": ("RSA-SIG", "sha256WithRSAEncryption"),
    "1.2.840.113549.1.1.12": ("RSA-SIG", "sha384WithRSAEncryption"),
    "1.2.840.113549.1.1.13": ("RSA-SIG", "sha512WithRSAEncryption"),
    "1.2.840.113549.1.1.10": ("RSA-SIG", "RSASSA-PSS"),
    "1.2.840.10045.2.1": ("EC", "id-ecPublicKey"),
    "1.2.840.10045.4.3.2": ("ECDSA", "ecdsa-with-SHA256"),
    "1.2.840.10045.4.3.3": ("ECDSA", "ecdsa-with-SHA384"),
    "1.2.840.10045.4.3.4": ("ECDSA", "ecdsa-with-SHA512"),
    "1.2.840.10045.4.1": ("ECDSA", "ecdsa-with-SHA1"),
    "1.3.101.110": ("X25519", "X25519"),
    "1.3.101.111": ("X25519", "X448"),
    "1.3.101.112": ("EDDSA", "Ed25519"),
    "1.3.101.113": ("EDDSA", "Ed448"),
    "1.2.840.10040.4.1": ("DSA", "dsa"),
    "1.2.840.10040.4.3": ("DSA", "dsa-with-sha1"),
    "1.2.840.113549.1.3.1": ("DH", "dhKeyAgreement"),
    "1.2.840.10046.2.1": ("DH", "dhpublicnumber"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM", "ML-KEM-512"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM", "ML-KEM-768"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM", "ML-KEM-1024"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", "ML-DSA-87"),
}

CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}
