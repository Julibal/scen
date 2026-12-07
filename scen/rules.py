"""Detection rules for cryptography in source code and configuration files.

A rule matches one line of text. Rules are grouped by language and keyed to an
algorithm family in algorithms.FAMILIES. Patterns are deliberately specific to
library calls, so plain words such as "rsa" in a comment do not trigger them.
"""

import re
from dataclasses import dataclass, field


@dataclass
class Rule:
    rule_id: str
    family: str
    function: str          # keygen, encrypt, decrypt, sign, verify, key-agree, digest, tls, import
    detail: str
    pattern: re.Pattern
    size: re.Pattern = None  # optional: captures a key size on the same line
    languages: tuple = field(default_factory=tuple)


def _r(rule_id, langs, family, function, detail, pattern, size=None, flags=0):
    return Rule(rule_id, family, function, detail, re.compile(pattern, flags),
                re.compile(size) if size else None, tuple(langs))


PY = ("python",)
JS = ("javascript",)
JAVA = ("java",)
GO = ("go",)
C = ("c",)
RS = ("rust",)
CS = ("csharp",)
PHP = ("php",)
RB = ("ruby",)
SW = ("swift",)
CONF = ("config",)
ANY = ("any",)

RULES = [
    # ---------------- Python ----------------
    _r("py-rsa-gen", PY, "RSA", "keygen", "RSA key generation (cryptography)",
       r"\brsa\.generate_private_key\s*\(", size=r"key_size\s*=\s*(\d+)"),
    _r("py-ec-gen", PY, "EC", "keygen", "Elliptic-curve key generation (cryptography)",
       r"\bec\.generate_private_key\s*\("),
    _r("py-ecdh", PY, "ECDH", "key-agree", "ECDH key exchange (cryptography)", r"\bec\.ECDH\s*\("),
    _r("py-ecdsa", PY, "ECDSA", "sign", "ECDSA signing (cryptography)", r"\bec\.ECDSA\s*\("),
    _r("py-dsa-gen", PY, "DSA", "keygen", "DSA key generation (cryptography)", r"\bdsa\.generate_private_key\s*\("),
    _r("py-dh", PY, "DH", "key-agree", "Diffie-Hellman parameters (cryptography)", r"\bdh\.generate_parameters\s*\("),
    _r("py-ed25519", PY, "EDDSA", "keygen", "Ed25519/Ed448 key (cryptography)",
       r"\bEd(25519|448)PrivateKey\.(generate|from_private_bytes)\b"),
    _r("py-x25519", PY, "X25519", "key-agree", "X25519/X448 key exchange (cryptography)",
       r"\bX(25519|448)PrivateKey\.(generate|from_private_bytes)\b"),
    _r("py-rsa-padding", PY, "RSA-ENC", "encrypt", "RSA encryption padding (OAEP/PKCS1v15)",
       r"\bpadding\.(OAEP|PKCS1v15)\s*\("),
    _r("py-pycryptodome-rsa", PY, "RSA", "keygen", "RSA key (PyCryptodome)",
       r"\bRSA\.(generate|import_key|importKey|construct)\s*\(", size=r"generate\s*\(\s*(\d+)"),
    _r("py-pycryptodome-ecc", PY, "EC", "keygen", "Elliptic-curve key (PyCryptodome)",
       r"\bECC\.(generate|import_key|construct)\s*\("),
    _r("py-pycryptodome-dsa", PY, "DSA", "keygen", "DSA key (PyCryptodome)", r"\bDSA\.(generate|import_key|construct)\s*\("),
    _r("py-pkcs1-oaep", PY, "RSA-ENC", "encrypt", "RSA OAEP cipher (PyCryptodome)", r"\bPKCS1_(OAEP|v1_5)\.new\s*\("),
    _r("py-python-rsa", PY, "RSA", "keygen", "RSA key generation (python-rsa)", r"\brsa\.newkeys\s*\(",
       size=r"newkeys\s*\(\s*(\d+)"),
    _r("py-paramiko-rsa", PY, "RSA", "keygen", "SSH RSA key (paramiko)", r"\bRSAKey\.(generate|from_private_key)"),
    _r("py-md5", PY, "MD5", "digest", "MD5 hash (hashlib)", r"\bhashlib\.md5\s*\("),
    _r("py-sha1", PY, "SHA1", "digest", "SHA-1 hash (hashlib)", r"\bhashlib\.sha1\s*\("),
    _r("py-des3", PY, "3DES", "encrypt", "Triple DES cipher", r"\b(DES3\.new|algorithms\.TripleDES)\s*\("),
    _r("py-arc4", PY, "RC4", "encrypt", "RC4 cipher", r"\b(ARC4\.new|algorithms\.ARC4)\s*\("),
    _r("py-oqs", PY, "ML-KEM", "key-agree", "Post-quantum KEM (liboqs-python)",
       r"\boqs\.KeyEncapsulation\s*\(\s*['\"](ML-KEM|Kyber)"),
    _r("py-oqs-sig", PY, "ML-DSA", "sign", "Post-quantum signature (liboqs-python)",
       r"\boqs\.Signature\s*\(\s*['\"](ML-DSA|Dilithium)"),

    # ---------------- JavaScript / TypeScript ----------------
    _r("js-keypair-rsa", JS, "RSA", "keygen", "RSA key pair (Node crypto)",
       r"generateKeyPair(Sync)?\s*\(\s*['\"](rsa|rsa-pss)['\"]", size=r"modulusLength\s*:\s*(\d+)"),
    _r("js-keypair-ec", JS, "EC", "keygen", "Elliptic-curve key pair (Node crypto)",
       r"generateKeyPair(Sync)?\s*\(\s*['\"]ec['\"]"),
    _r("js-keypair-ed", JS, "EDDSA", "keygen", "Ed25519/Ed448 key pair (Node crypto)",
       r"generateKeyPair(Sync)?\s*\(\s*['\"]ed(25519|448)['\"]"),
    _r("js-keypair-x", JS, "X25519", "key-agree", "X25519/X448 key pair (Node crypto)",
       r"generateKeyPair(Sync)?\s*\(\s*['\"]x(25519|448)['\"]"),
    _r("js-keypair-dsa", JS, "DSA", "keygen", "DSA key pair (Node crypto)", r"generateKeyPair(Sync)?\s*\(\s*['\"]dsa['\"]"),
    _r("js-keypair-dh", JS, "DH", "key-agree", "Diffie-Hellman key pair (Node crypto)",
       r"generateKeyPair(Sync)?\s*\(\s*['\"]dh['\"]"),
    _r("js-ecdh", JS, "ECDH", "key-agree", "ECDH (Node crypto)", r"\bcreateECDH\s*\("),
    _r("js-dh", JS, "DH", "key-agree", "Diffie-Hellman (Node crypto)", r"\b(createDiffieHellman|getDiffieHellman)\s*\("),
    _r("js-public-encrypt", JS, "RSA-ENC", "encrypt", "RSA public-key encryption (Node crypto)",
       r"\b(publicEncrypt|privateDecrypt)\s*\("),
    _r("js-sign-rsa", JS, "RSA-SIG", "sign", "RSA signature (Node crypto)", r"createSign\s*\(\s*['\"]RSA-SHA"),
    _r("js-webcrypto-rsa", JS, "RSA", "keygen", "RSA via Web Crypto",
       r"name\s*:\s*['\"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS)['\"]", size=r"modulusLength\s*:\s*(\d+)"),
    _r("js-webcrypto-ecdsa", JS, "ECDSA", "sign", "ECDSA via Web Crypto", r"name\s*:\s*['\"]ECDSA['\"]"),
    _r("js-webcrypto-ecdh", JS, "ECDH", "key-agree", "ECDH via Web Crypto", r"name\s*:\s*['\"]ECDH['\"]"),
    _r("js-webcrypto-ed", JS, "EDDSA", "sign", "Ed25519 via Web Crypto", r"name\s*:\s*['\"]Ed25519['\"]"),
    _r("js-forge-rsa", JS, "RSA", "keygen", "RSA key pair (node-forge)", r"\bpki\.rsa\.generateKeyPair\s*\(",
       size=r"bits\s*:\s*(\d+)"),
    _r("js-elliptic", JS, "EC", "keygen", "Elliptic curve (elliptic library)", r"new\s+(EC|elliptic\.ec)\s*\(\s*['\"]"),
    _r("js-nacl-sign", JS, "EDDSA", "sign", "Ed25519 (tweetnacl/libsodium)", r"\bnacl\.sign(\.keyPair|\.detached)?\s*\("),
    _r("js-nacl-box", JS, "X25519", "key-agree", "X25519 box (tweetnacl)", r"\bnacl\.box(\.keyPair)?\s*\("),
    _r("js-md5", JS, "MD5", "digest", "MD5 hash (Node crypto)", r"createHash\s*\(\s*['\"]md5['\"]"),
    _r("js-sha1", JS, "SHA1", "digest", "SHA-1 hash (Node crypto)", r"createHash\s*\(\s*['\"]sha1['\"]"),
    _r("js-mlkem", JS, "ML-KEM", "key-agree", "ML-KEM key pair", r"['\"]ml-kem-(512|768|1024)['\"]", flags=re.I),

    # ---------------- Java / Kotlin ----------------
    _r("java-kpg-rsa", JAVA, "RSA", "keygen", "RSA KeyPairGenerator",
       r"KeyPairGenerator\.getInstance\s*\(\s*\"RSA\"", size=r"initialize\s*\(\s*(\d+)"),
    _r("java-kpg-ec", JAVA, "EC", "keygen", "EC KeyPairGenerator", r"KeyPairGenerator\.getInstance\s*\(\s*\"EC\""),
    _r("java-kpg-dsa", JAVA, "DSA", "keygen", "DSA KeyPairGenerator", r"KeyPairGenerator\.getInstance\s*\(\s*\"DSA\""),
    _r("java-kpg-dh", JAVA, "DH", "key-agree", "Diffie-Hellman KeyPairGenerator",
       r"KeyPairGenerator\.getInstance\s*\(\s*\"(DH|DiffieHellman)\""),
    _r("java-kpg-ed", JAVA, "EDDSA", "keygen", "EdDSA KeyPairGenerator",
       r"KeyPairGenerator\.getInstance\s*\(\s*\"(Ed25519|Ed448|EdDSA)\""),
    _r("java-kpg-x", JAVA, "X25519", "key-agree", "XDH KeyPairGenerator",
       r"KeyPairGenerator\.getInstance\s*\(\s*\"(X25519|X448|XDH)\""),
    _r("java-cipher-rsa", JAVA, "RSA-ENC", "encrypt", "RSA Cipher", r"Cipher\.getInstance\s*\(\s*\"RSA"),
    _r("java-sig-rsa", JAVA, "RSA-SIG", "sign", "RSA Signature", r"Signature\.getInstance\s*\(\s*\"\w*with(RSA|RSA/PSS)\""),
    _r("java-sig-ecdsa", JAVA, "ECDSA", "sign", "ECDSA Signature", r"Signature\.getInstance\s*\(\s*\"\w*withECDSA\""),
    _r("java-ka-ecdh", JAVA, "ECDH", "key-agree", "ECDH KeyAgreement", r"KeyAgreement\.getInstance\s*\(\s*\"ECDH\""),
    _r("java-ka-dh", JAVA, "DH", "key-agree", "DH KeyAgreement", r"KeyAgreement\.getInstance\s*\(\s*\"DH\""),
    _r("java-md5", JAVA, "MD5", "digest", "MD5 MessageDigest", r"MessageDigest\.getInstance\s*\(\s*\"MD5\""),
    _r("java-sha1", JAVA, "SHA1", "digest", "SHA-1 MessageDigest", r"MessageDigest\.getInstance\s*\(\s*\"SHA-?1\""),
    _r("java-3des", JAVA, "3DES", "encrypt", "Triple DES Cipher", r"Cipher\.getInstance\s*\(\s*\"DESede"),
    _r("java-mlkem", JAVA, "ML-KEM", "key-agree", "ML-KEM (Java)", r"getInstance\s*\(\s*\"ML-KEM"),
    _r("java-mldsa", JAVA, "ML-DSA", "sign", "ML-DSA (Java)", r"getInstance\s*\(\s*\"ML-DSA"),

    # ---------------- Go ----------------
    _r("go-import-rsa", GO, "RSA", "import", "crypto/rsa imported", r"\"crypto/rsa\""),
    _r("go-import-ecdsa", GO, "ECDSA", "import", "crypto/ecdsa imported", r"\"crypto/ecdsa\""),
    _r("go-import-ecdh", GO, "ECDH", "import", "crypto/ecdh imported", r"\"crypto/ecdh\""),
    _r("go-import-dsa", GO, "DSA", "import", "crypto/dsa imported", r"\"crypto/dsa\""),
    _r("go-import-ed25519", GO, "EDDSA", "import", "crypto/ed25519 imported", r"\"crypto/ed25519\""),
    _r("go-import-curve25519", GO, "X25519", "import", "curve25519 imported", r"\"golang\.org/x/crypto/curve25519\""),
    _r("go-rsa-gen", GO, "RSA", "keygen", "RSA key generation", r"\brsa\.GenerateKey\s*\(",
       size=r"GenerateKey\s*\([^,]+,\s*(\d+)"),
    _r("go-rsa-enc", GO, "RSA-ENC", "encrypt", "RSA encryption", r"\brsa\.(EncryptOAEP|EncryptPKCS1v15)\s*\("),
    _r("go-ecdsa-gen", GO, "ECDSA", "keygen", "ECDSA key generation", r"\becdsa\.GenerateKey\s*\("),
    _r("go-md5", GO, "MD5", "import", "crypto/md5 imported", r"\"crypto/md5\""),
    _r("go-sha1", GO, "SHA1", "import", "crypto/sha1 imported", r"\"crypto/sha1\""),
    _r("go-mlkem", GO, "ML-KEM", "import", "crypto/mlkem imported", r"\"crypto/mlkem\""),
    _r("go-hybrid", GO, "HYBRID-KEM", "tls", "Hybrid X25519MLKEM768 TLS group", r"\bX25519MLKEM768\b"),

    # ---------------- C / C++ (OpenSSL, libsodium, liboqs) ----------------
    _r("c-rsa-gen", C, "RSA", "keygen", "RSA key generation (OpenSSL)",
       r"\b(RSA_generate_key(_ex)?|EVP_RSA_gen)\s*\(", size=r"(?:RSA_generate_key(?:_ex)?|EVP_RSA_gen)\s*\(\s*(?:[^,()]*,\s*)?(\d{3,5})"),
    _r("c-evp-rsa", C, "RSA", "keygen", "RSA key (OpenSSL EVP)", r"\bEVP_PKEY_RSA\b"),
    _r("c-evp-ec", C, "EC", "keygen", "Elliptic-curve key (OpenSSL EVP)", r"\b(EVP_PKEY_EC|EC_KEY_new_by_curve_name)\b"),
    _r("c-evp-ed", C, "EDDSA", "keygen", "Ed25519/Ed448 key (OpenSSL)", r"\bEVP_PKEY_ED(25519|448)\b"),
    _r("c-evp-x", C, "X25519", "key-agree", "X25519/X448 key (OpenSSL)", r"\bEVP_PKEY_X(25519|448)\b"),
    _r("c-dh", C, "DH", "key-agree", "Diffie-Hellman (OpenSSL)", r"\b(DH_new|DH_generate_parameters(_ex)?|EVP_PKEY_DH)\b"),
    _r("c-dsa", C, "DSA", "keygen", "DSA (OpenSSL)", r"\b(DSA_new|DSA_generate_parameters(_ex)?|EVP_PKEY_DSA)\b"),
    _r("c-ecdh", C, "ECDH", "key-agree", "ECDH (OpenSSL)", r"\bECDH_compute_key\s*\("),
    _r("c-md5", C, "MD5", "digest", "MD5 (OpenSSL)", r"\b(MD5\s*\(|EVP_md5\s*\()"),
    _r("c-sha1", C, "SHA1", "digest", "SHA-1 (OpenSSL)", r"\b(SHA1\s*\(|EVP_sha1\s*\()"),
    _r("c-3des", C, "3DES", "encrypt", "Triple DES (OpenSSL)", r"\bEVP_des_ede3"),
    _r("c-sodium-sign", C, "EDDSA", "sign", "Ed25519 (libsodium)", r"\bcrypto_sign_(keypair|detached)\s*\("),
    _r("c-sodium-box", C, "X25519", "key-agree", "X25519 (libsodium)", r"\bcrypto_(box|kx)_keypair\s*\("),
    _r("c-oqs-kem", C, "ML-KEM", "key-agree", "Post-quantum KEM (liboqs)", r"\bOQS_KEM_new\s*\("),
    _r("c-oqs-sig", C, "ML-DSA", "sign", "Post-quantum signature (liboqs)", r"\bOQS_SIG_new\s*\("),

    # ---------------- Rust ----------------
    _r("rs-rsa", RS, "RSA", "keygen", "RSA key (rsa crate)", r"\bRsaPrivateKey::new\s*\(", size=r"new\s*\([^,]+,\s*(\d+)"),
    _r("rs-rsa-use", RS, "RSA", "import", "rsa crate imported", r"^\s*use\s+rsa::"),
    _r("rs-p256", RS, "EC", "import", "NIST curve crate (p256/p384)", r"^\s*use\s+p(256|384|521)::"),
    _r("rs-k256", RS, "EC", "import", "secp256k1 crate (k256)", r"^\s*use\s+k256::"),
    _r("rs-ed25519", RS, "EDDSA", "import", "ed25519-dalek imported", r"^\s*use\s+ed25519_dalek::"),
    _r("rs-x25519", RS, "X25519", "import", "x25519-dalek imported", r"^\s*use\s+x25519_dalek::"),
    _r("rs-ring-rsa", RS, "RSA-SIG", "sign", "RSA signature (ring)", r"\bsignature::RSA_"),
    _r("rs-ring-ecdsa", RS, "ECDSA", "sign", "ECDSA signature (ring)", r"\bsignature::ECDSA_"),
    _r("rs-ring-x25519", RS, "X25519", "key-agree", "X25519 agreement (ring)", r"\bagreement::X25519\b"),
    _r("rs-mlkem", RS, "ML-KEM", "import", "ML-KEM crate", r"^\s*use\s+(ml_kem|pqcrypto_kyber|pqcrypto_mlkem)::"),

    # ---------------- C# / .NET ----------------
    _r("cs-rsa", CS, "RSA", "keygen", "RSA (.NET)", r"\b(RSA\.Create\s*\(|new\s+RSACryptoServiceProvider\s*\()",
       size=r"(?:RSA\.Create|RSACryptoServiceProvider)\s*\(\s*(\d+)"),
    _r("cs-ecdsa", CS, "ECDSA", "sign", "ECDSA (.NET)", r"\bECDsa\.Create\s*\("),
    _r("cs-ecdh", CS, "ECDH", "key-agree", "ECDH (.NET)", r"\bECDiffieHellman\.Create\s*\("),
    _r("cs-dsa", CS, "DSA", "keygen", "DSA (.NET)", r"\bDSA\.Create\s*\("),
    _r("cs-md5", CS, "MD5", "digest", "MD5 (.NET)", r"\bMD5\.(Create|HashData)\s*\("),
    _r("cs-sha1", CS, "SHA1", "digest", "SHA-1 (.NET)", r"\bSHA1\.(Create|HashData)\s*\("),
    _r("cs-mlkem", CS, "ML-KEM", "key-agree", "ML-KEM (.NET)", r"\bMLKem\b"),
    _r("cs-mldsa", CS, "ML-DSA", "sign", "ML-DSA (.NET)", r"\bMLDsa\b"),

    # ---------------- PHP ----------------
    _r("php-pkey-rsa", PHP, "RSA", "keygen", "RSA key (openssl_pkey_new)", r"OPENSSL_KEYTYPE_RSA",
       size=r"private_key_bits['\"]\s*=>\s*(\d+)"),
    _r("php-pkey-ec", PHP, "EC", "keygen", "EC key (openssl_pkey_new)", r"OPENSSL_KEYTYPE_EC"),
    _r("php-pkey-dsa", PHP, "DSA", "keygen", "DSA key (openssl_pkey_new)", r"OPENSSL_KEYTYPE_DSA"),
    _r("php-pkey-dh", PHP, "DH", "key-agree", "DH key (openssl_pkey_new)", r"OPENSSL_KEYTYPE_DH"),
    _r("php-public-encrypt", PHP, "RSA-ENC", "encrypt", "RSA encryption (PHP OpenSSL)", r"\bopenssl_(public_encrypt|private_decrypt)\s*\("),
    _r("php-md5", PHP, "MD5", "digest", "MD5 (PHP)", r"\bmd5\s*\("),
    _r("php-sha1", PHP, "SHA1", "digest", "SHA-1 (PHP)", r"\bsha1\s*\("),

    # ---------------- Ruby ----------------
    _r("rb-rsa", RB, "RSA", "keygen", "RSA (Ruby OpenSSL)", r"OpenSSL::PKey::RSA\.(new|generate)",
       size=r"RSA\.(?:new|generate)\s*\(?\s*(\d+)"),
    _r("rb-ec", RB, "EC", "keygen", "EC (Ruby OpenSSL)", r"OpenSSL::PKey::EC\.(new|generate)"),
    _r("rb-dsa", RB, "DSA", "keygen", "DSA (Ruby OpenSSL)", r"OpenSSL::PKey::DSA\.(new|generate)"),
    _r("rb-dh", RB, "DH", "key-agree", "DH (Ruby OpenSSL)", r"OpenSSL::PKey::DH\.(new|generate)"),
    _r("rb-md5", RB, "MD5", "digest", "MD5 (Ruby)", r"Digest::MD5"),
    _r("rb-sha1", RB, "SHA1", "digest", "SHA-1 (Ruby)", r"Digest::SHA1"),

    # ---------------- Swift ----------------
    _r("sw-seckey-rsa", SW, "RSA", "keygen", "RSA key (Security framework)", r"\bkSecAttrKeyTypeRSA\b",
       size=r"kSecAttrKeySizeInBits\s*(?:as\s+String)?\s*:\s*(\d+)"),
    _r("sw-seckey-ec", SW, "EC", "keygen", "EC key (Security framework)", r"\bkSecAttrKeyTypeECSECPrimeRandom\b"),
    _r("sw-cryptokit-p", SW, "ECDSA", "sign", "NIST curve (CryptoKit)", r"\bP(256|384|521)\.(Signing|KeyAgreement)\b"),
    _r("sw-cryptokit-25519-sign", SW, "EDDSA", "sign", "Ed25519 (CryptoKit)", r"\bCurve25519\.Signing\b"),
    _r("sw-cryptokit-25519-ka", SW, "X25519", "key-agree", "X25519 (CryptoKit)", r"\bCurve25519\.KeyAgreement\b"),
    _r("sw-md5", SW, "MD5", "digest", "MD5 (CryptoKit Insecure)", r"\bInsecure\.MD5\b"),
    _r("sw-sha1", SW, "SHA1", "digest", "SHA-1 (CryptoKit Insecure)", r"\bInsecure\.SHA1\b"),
    _r("sw-mlkem", SW, "ML-KEM", "key-agree", "ML-KEM (CryptoKit)", r"\bMLKEM(768|1024)\b"),
    _r("sw-xwing", SW, "HYBRID-KEM", "key-agree", "X-Wing hybrid KEM (CryptoKit)", r"\bXWingMLKEM768X25519\b"),

    # ---------------- Configuration (TLS, SSH, web servers) ----------------
    _r("conf-ssl-ciphers-rsa", CONF, "RSA-ENC", "tls", "TLS cipher list allows RSA key exchange",
       r"(ssl_ciphers|SSLCipherSuite|ciphers?)\s*[=:\s].*\b(AES\d*-SHA|AES\d*-GCM-SHA\d*|TLS_RSA_WITH|kRSA)\b", flags=re.I),
    _r("conf-ssl-ecdhe", CONF, "ECDH", "tls", "TLS cipher list uses ECDHE key exchange",
       r"(ssl_ciphers|SSLCipherSuite|ciphers?)\s*[=:\s].*\bECDHE", flags=re.I),
    _r("conf-ssl-old-proto", CONF, "OLD-TLS", "tls", "Old TLS/SSL protocol enabled",
       r"(ssl_protocols|SSLProtocol)\s+.*\b(SSLv3|TLSv1|TLSv1\.1)\b(?!\.[23])", flags=re.I),
    _r("conf-ssh-rsa", CONF, "RSA-SIG", "sign", "SSH ssh-rsa algorithm enabled",
       r"(HostKeyAlgorithms|PubkeyAcceptedKeyTypes|PubkeyAcceptedAlgorithms)\s+.*ssh-rsa", flags=re.I),
    _r("conf-hybrid-group", CONF, "HYBRID-KEM", "tls", "Hybrid X25519MLKEM768 group configured",
       r"X25519MLKEM768", flags=re.I),

    # ---------------- Any file: JWT algorithms, SSH public keys ----------------
    _r("any-jwt-rsa", ANY, "RSA-SIG", "sign", "JWT signed with RSA (RS/PS algorithm)",
       r"""(alg|algorithm|algorithms)['"]?\s*[:=]\s*\[?\s*['"](RS|PS)(256|384|512)['"]"""),
    _r("any-jwt-ec", ANY, "ECDSA", "sign", "JWT signed with ECDSA (ES algorithm)",
       r"""(alg|algorithm|algorithms)['"]?\s*[:=]\s*\[?\s*['"]ES(256|384|512)['"]"""),
    _r("any-jwt-eddsa", ANY, "EDDSA", "sign", "JWT signed with EdDSA",
       r"""(alg|algorithm|algorithms)['"]?\s*[:=]\s*\[?\s*['"]EdDSA['"]"""),
    _r("any-ssh-rsa-key", ANY, "RSA", "import", "SSH RSA public key", r"^\s*ssh-rsa\s+AAAA[0-9A-Za-z+/]{20,}"),
    _r("any-ssh-ecdsa-key", ANY, "EC", "import", "SSH ECDSA public key", r"^\s*ecdsa-sha2-nistp\d+\s+AAAA[0-9A-Za-z+/]{20,}"),
    _r("any-ssh-ed25519-key", ANY, "EDDSA", "import", "SSH Ed25519 public key", r"^\s*ssh-ed25519\s+AAAA[0-9A-Za-z+/]{20,}"),
]

EXTENSIONS = {
    "python": {".py", ".pyw"},
    "javascript": {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"},
    "java": {".java", ".kt", ".kts", ".scala", ".groovy"},
    "go": {".go"},
    "c": {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm"},
    "rust": {".rs"},
    "csharp": {".cs", ".vb", ".fs"},
    "php": {".php"},
    "ruby": {".rb"},
    "swift": {".swift"},
    "config": {".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties", ".env", ".xml"},
}
CONFIG_NAMES = {"nginx.conf", "httpd.conf", "apache2.conf", "ssl.conf", "sshd_config", "ssh_config",
                "openssl.cnf", "haproxy.cfg", "Caddyfile", "envoy.yaml"}
TEXT_EXTRA = {".json", ".md", ".txt", ".pub", ".sh", ".dockerfile", ""}


def language_for(filename: str) -> str:
    name = filename.rsplit("/", 1)[-1]
    if name in CONFIG_NAMES or name.endswith("_config"):
        return "config"
    dot = name.rfind(".")
    ext = name[dot:].lower() if dot > 0 else ""
    for lang, exts in EXTENSIONS.items():
        if ext in exts:
            return lang
    if ext in TEXT_EXTRA:
        return "text"
    return ""


_CACHE = {}


def _keyword(pattern: str):
    """Longest plain word that every match of the pattern must contain, lower-cased.

    Used as a cheap substring check before running the regular expression. Returns None
    when no such word can be found, in which case the rule always runs."""
    depth, top = 0, []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            top.append(" ")
            i += 2
            continue
        if ch == "[":
            j = pattern.find("]", i + 1)
            top.append(" ")
            i = (j + 1) if j > 0 else i + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            top.append(" ")
            i += 1
            if i < len(pattern) and pattern[i] in "?*":
                i += 1
            continue
        if depth == 0:
            top.append(ch)
        i += 1
    text = "".join(top)
    # a word followed by ? or * is optional
    text = re.sub(r"\w[?*]", " ", text)
    words = [w for w in re.findall(r"[A-Za-z0-9_]{3,}", text)]
    return max(words, key=len).lower() if words else None


def rules_for(language: str):
    if language not in _CACHE:
        rules = [r for r in RULES if language in r.languages or "any" in r.languages]
        for r in rules:
            if not hasattr(r, "kw"):
                r.kw = _keyword(r.pattern.pattern)
        _CACHE[language] = rules
    return _CACHE[language]
