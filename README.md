# SCEN

**Find the cryptography that quantum computers will break, before the deadline does.**

SCEN scans your code, keys, certificates, configuration files and live servers for quantum-vulnerable
cryptography (RSA, elliptic curves, Diffie-Hellman, DSA) and for algorithms that are already weak today
(MD5, SHA-1, Triple DES, old TLS). In one command you get:

- a **readiness score** from 0 to 100,
- an **HTML report** that ranks what to fix first and explains how,
- a **CycloneDX 1.6 CBOM** (cryptography bill of materials) you can hand to auditors and customers.

It runs entirely on your machine. Nothing is uploaded, and it needs only Python 3.8 or newer, with no other dependencies.

Built by [BuildON Inc](https://scen.buildonhq.org).

## Why now

A June 2026 US executive order requires federal contractors to comply with NIST's post-quantum
cryptography standards by the end of 2030, and agencies are already filing migration plans. The first
step of every migration is an inventory of where cryptography is used. SCEN builds that inventory.

## Install (one line)

**Mac and Linux** (in Terminal):

```bash
curl -fsSL https://scen.buildonhq.org/install.sh | sh
```

**Windows** (in PowerShell):

```powershell
irm https://scen.buildonhq.org/install.ps1 | iex
```

The installer downloads one file into a `.scen` folder in your home folder, adds the `scen` command and
runs a safe demo. It needs only Python 3.8 or newer: no pip, no git, no admin rights. If Python is missing,
it tells you how to get it.

**Any computer with Python:** download [scen.pyz](https://scen.buildonhq.org/scen.pyz) and run
`python3 scen.pyz demo` (on Windows: `py scen.pyz demo`).

**Developers:** `python3 -m pip install git+https://github.com/Julibal/scen`

## Try it safely first

```bash
scen demo
```

This scans a small fake project that SCEN creates in a temporary folder, saves the reports in `./scen-demo`
and opens the report in your browser. None of your own files are read, nothing is uploaded, and SCEN never
asks for passwords, keys or accounts.

## Where the results appear

- **In your Terminal:** a short summary with the score and the top items to fix.
- **In your folder:** `scen-report.html` (open it in any browser), `scen-cbom.json` and `scen-findings.json`.
- **On GitHub:** open the run in your repository's **Actions** tab and download the `scen-results` artifact.

## Use

```bash
scen scan .                                   # scan the current folder
scen scan ./my-app --tls api.example.com      # also check a live server's TLS
scen scan /etc /opt/my-app                    # several folders at once (for servers)
scen tls example.com:443                      # check servers only
scen scan . --fail-on high                    # exit code 1 if high or critical findings exist (for CI)
scen scan . --out reports --format cbom       # only write the CBOM, into ./reports
```

Reports are written as `scen-report.html`, `scen-cbom.json` and `scen-findings.json`.

## What it detects

| Where | What |
| --- | --- |
| Code | Python, JavaScript/TypeScript, Java/Kotlin, Go, C/C++, Rust, C#, PHP, Ruby, Swift: key generation, encryption, signatures and key exchange through the common libraries (OpenSSL, cryptography, PyCryptodome, Node crypto, Web Crypto, JCA, Go crypto, ring, dalek, .NET, CryptoKit, libsodium) |
| Keys | PEM and DER private and public keys, OpenSSH keys, SSH public keys. A private key inside a project is always reported as critical |
| Certificates | X.509 certificates: key algorithm and size, signature algorithm, subject, issuer, validity |
| Configuration | nginx, Apache and other TLS cipher lists, old TLS versions, SSH algorithm settings, JWT algorithms |
| Live servers | TLS version, cipher suite, key exchange and the server certificate |
| Already quantum-safe | ML-KEM, ML-DSA, SLH-DSA and hybrid X25519MLKEM768 are reported as good news |

## Severity

| Severity | Meaning |
| --- | --- |
| Critical | Private keys stored in the project, or RSA keys under 2048 bits |
| High | Quantum-vulnerable key exchange or encryption. Traffic recorded today can be decrypted later ("harvest now, decrypt later") |
| Medium | Quantum-vulnerable signatures, and hashes that are weak today |
| Low | Symmetric choices with a smaller quantum margin, such as AES-128 |
| Info | Quantum-safe algorithms already in use |

The readiness score is `100 / (1 + penalty / 40)`, where the penalty adds 25 per critical,
8 per high, 4 per medium and 1 per low finding.

## Use in GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: Julibal/scen@main
  with:
    path: .
    fail-on: high
```

The reports are uploaded as the `scen-results` build artifact.

## Limits

SCEN reads code with pattern rules, so it finds direct library calls, not every indirect use, and it cannot
see cryptography inside compiled binaries. On TLS 1.3, current Python versions cannot read the negotiated
key-exchange group, so SCEN tells you to confirm it in your server configuration. Treat the report as the
start of an inventory, not a certificate of compliance.

## Paid plans

Teams that need a dashboard, scan history, automatic fix pull requests or a readiness report mapped to the
federal deadlines can see plans at [scen.buildonhq.org](https://scen.buildonhq.org).

## Development

```bash
python -m unittest discover -s tests -v
python tools/build_pyz.py        # rebuilds docs/scen.pyz after code changes
```

## License

MIT, copyright BuildON Inc.
