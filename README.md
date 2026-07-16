<div align="center">

<h1>🔐 SyrCrypt</h1>

<p><strong>Post-quantum encryption for the modern developer.</strong><br>
Local. Open-source. Quantum-safe. No servers. No API keys. No compromise.</p>

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-70%20passed-brightgreen.svg)]()
[![Algorithm](https://img.shields.io/badge/KEM-ML--KEM--768%20%28FIPS%20203%29-blueviolet.svg)]()
[![Symmetric](https://img.shields.io/badge/Symmetric-AES--256--GCM-blueviolet.svg)]()
[![Status](https://img.shields.io/badge/status-Community%20Edition-orange.svg)]()

<br/>

<img src="docs/demo.svg" alt="SyrCrypt CLI demo — genkey, encrypt, decrypt" width="680"/>

</div>

---

## What is SyrCrypt?

SyrCrypt is a **local, open-source Post-Quantum Cryptography SDK** for developers who want to protect their data against both classical and quantum computer attacks — today, not someday.

> **Quantum computers will break RSA, ECDSA, and Diffie-Hellman.**  
> NIST finalized post-quantum standards in 2024.  
> SyrCrypt is the simplest way to adopt them.

**Everything runs on your machine.** No cloud. No API. No data leaves your system.

---

## Why SyrCrypt?

| Problem | SyrCrypt Solution |
|---|---|
| RSA/ECC will be broken by quantum computers | Uses **ML-KEM-768** (NIST FIPS 203) |
| Most crypto SDKs require cloud APIs | **100% local** — runs entirely on your machine |
| Encrypted file formats are fragile | Self-contained **`.pqc` format** bundles everything needed to decrypt |
| Crypto libraries are hard to use | **3-method Python API** — generate, encrypt, decrypt |
| No CLI for quick use | Full **`pqc` CLI** — one command to encrypt any file |

---

## Quick Start

> **Prerequisite:** `liboqs` must be available. Install from [Open Quantum Safe](https://github.com/open-quantum-safe/liboqs-python) before installing SyrCrypt:
> ```bash
> pip install git+https://github.com/open-quantum-safe/liboqs-python.git
> ```

### Option 1: Install direct from GitHub (Recommended for now)

No need to clone, just install directly from the source:

```bash
pip install git+https://github.com/omkoli3114/SyrCrypt.git
```

### Option 2: Clone & Install locally (Developer Mode)

```bash
git clone https://github.com/omkoli3114/SyrCrypt.git
cd SyrCrypt
pip install -e .
```

### Option 3: PyPI (Coming soon)

Once published to PyPI, you will be able to install it globally:

```bash
pip install syrcrypt
```

### Python API

```python
from syrcrypt import Client

client = Client()

# 1. Generate a quantum-safe keypair (one-time)
client.generate_keys(output_dir="./keys", name="alice")
# → keys/alice_public.key
# → keys/alice_private.key

# 2. Encrypt any file (share the .pqc, keep the private key safe)
client.encrypt_file("contract.pdf", "contract.pqc", "keys/alice_public.key")

# 3. Decrypt anywhere (only the private key is needed)
client.decrypt_file("contract.pqc", "contract_recovered.pdf", "keys/alice_private.key")
```

### JavaScript API (Node.js & TypeScript)

```javascript
import { Client } from 'syrcrypt';

const client = new Client();

// 1. Generate a quantum-safe keypair (one-time)
await client.generateKeys({ outputDir: './keys', name: 'alice' });
// → keys/alice_public.key
// → keys/alice_private.key

// 2. Encrypt any file
await client.encryptFile('contract.pdf', 'contract.pqc', 'keys/alice_public.key');

// 3. Decrypt anywhere
await client.decryptFile('contract.pqc', 'contract_recovered.pdf', 'keys/alice_private.key');
```

### CLI

```bash
# Generate a keypair
pqc genkey --output-dir ./keys --name alice

# Encrypt any file
pqc encrypt contract.pdf contract.pqc keys/alice_public.key

# Decrypt
pqc decrypt contract.pqc contract_recovered.pdf keys/alice_private.key
```

---

## How It Works

```
┌─────────────────────────────────────────────────────────────┐
│                       ENCRYPTION                            │
│                                                             │
│  Public Key ──→ ML-KEM-768 Encapsulate ──→ Shared Secret   │
│                         │                        │          │
│                    KEM Ciphertext         AES-256-GCM       │
│                         │                   Encrypt         │
│                         │                        │          │
│                         └──────────┬─────────────┘          │
│                                    ↓                        │
│                            ┌──────────────┐                 │
│                            │  .pqc file   │                 │
│                            │  (one file,  │                 │
│                            │  self-       │                 │
│                            │  contained)  │                 │
│                            └──────────────┘                 │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                       DECRYPTION                            │
│                                                             │
│  Private Key + KEM CT ──→ ML-KEM-768 Decapsulate           │
│                                    │                        │
│                             Shared Secret                   │
│                                    │                        │
│                              AES-256-GCM Decrypt            │
│                                    │                        │
│                           Original Plaintext ✓              │
└─────────────────────────────────────────────────────────────┘
```

---

## The `.pqc` File Format

A single self-describing binary container replaces the old 3-file approach (`kem.bin` + `encrypted.bin` + `nonce`). Everything needed for decryption is bundled — except the private key.

```
Offset  Size       Field
──────  ─────────  ──────────────────────────────────────────
0       4 bytes    Magic: PQC\x01
4       1 byte     Format version (1)
5       16 bytes   Algorithm name (e.g. "ML-KEM-768")
21      4 bytes    KEM ciphertext length (uint32, big-endian)
25      1088 B     ML-KEM-768 ciphertext
1113    12 bytes   AES-GCM nonce
1125    variable   AES-GCM ciphertext + 16-byte auth tag
```

Total overhead per file: **1,141 bytes** regardless of file size.

See [`docs/file_format.md`](docs/file_format.md) for the full specification.

---

## Error Handling

```python
from syrcrypt import (
    Client,
    PQCDecryptionError,   # Wrong key or tampered file
    PQCFormatError,       # Invalid .pqc file
    PQCKeyError,          # Key file missing or corrupt
    PQCError,             # Base class — catches everything
)

client = Client()
try:
    client.decrypt_file("data.pqc", "data.txt", "private.key")
except PQCDecryptionError:
    print("Wrong key or the file was tampered with.")
except PQCFormatError:
    print("Not a valid .pqc file.")
except PQCKeyError as e:
    print(f"Key problem: {e}")
```

---

## Algorithms

| Layer | Algorithm | Standard | Key Size |
|---|---|---|---|
| Key Encapsulation | **ML-KEM-768** | NIST FIPS 203 | Public: 1184 B / Private: 2400 B |
| Symmetric Encryption | **AES-256-GCM** | NIST SP 800-38D | 32 B (shared secret) |

Both are **NIST-standardized**. No custom cryptography. No experimental algorithms.

---

## Project Structure

```
pqc-secure/
├── syrcrypt/             # Python SDK
│   ├── client.py           # Public API: Client class
│   ├── exceptions.py       # Typed exception hierarchy
│   ├── crypto/
│   │   ├── kem.py          # ML-KEM-768 operations
│   │   └── symmetric.py    # AES-256-GCM operations
│   ├── formats/
│   │   └── pqc_file.py     # .pqc binary format
│   ├── keys/
│   │   └── manager.py      # Key file I/O
│   └── cli/
│       └── main.py         # pqc CLI (Typer)
├── tests/                  # 70 tests, 100% passing
├── examples/               # Runnable demos
├── docs/                   # API reference, CLI, file format spec
└── js-sdk/                 # JavaScript SDK (v0.2 ESM/TypeScript)
```

---

## Running Tests

```bash
pip install -e ".[dev]"
pytest
# 70 passed in 1.78s ✓
```

---

## CLI Reference

```bash
pqc --help              # All commands
pqc genkey --help       # Keypair generation options
pqc encrypt --help      # Encryption options
pqc decrypt --help      # Decryption options
pqc --version           # Show version
```

Full reference: [`docs/cli.md`](docs/cli.md)

---

## Roadmap

- [x] **v0.1** — Python SDK (ML-KEM-768 + AES-256-GCM + `.pqc` format + CLI)
- [x] **v0.2** — JavaScript SDK (Node.js First, browser-compatible architecture)
- [x] **v0.3** — Cross-language `.pqc` interop (Python ↔ JS validation tests)
- [ ] **v0.4** — File streaming for large files (multi-GB)
- [ ] **v0.5** — Key derivation (HKDF) and key rotation
- [ ] **v1.0** — Stable API, audit-ready

---

## Security

- **No custom cryptography.** All primitives come from [liboqs](https://github.com/open-quantum-safe/liboqs) (Open Quantum Safe) and [cryptography.io](https://cryptography.io/) (PyCA).
- **No network calls.** The SDK never connects to the internet.
- **No telemetry.** Nothing is logged or sent externally.
- **Authentication built-in.** AES-GCM detects tampering automatically.

**Found a vulnerability?** Please open a private GitHub Security Advisory — do not file a public issue.

---

## Contributing

Contributions are welcome!

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Install dev dependencies: `pip install -e ".[dev]"`
4. Run tests: `pytest`
5. Open a Pull Request

Areas where help is especially welcome:
- **Go / Rust SDK** bindings
- **Benchmarks** and performance analysis
- **Documentation** improvements

---

## License

MIT © SyrCrypt Contributors

---

<div align="center">

**Encrypt today. Survive tomorrow's quantum threat.**

[Documentation](docs/) · [Examples](examples/) · [File Format Spec](docs/file_format.md) · [CLI Reference](docs/cli.md)

</div>
