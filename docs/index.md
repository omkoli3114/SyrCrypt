# PQC Secure — Documentation

Welcome to the PQC Secure SDK documentation.

## Contents

| Document | Description |
|---|---|
| [API Reference](api_reference.md) | Python `Client` class and exceptions |
| [File Format Specification](file_format.md) | `.pqc` binary container format |
| [CLI Reference](cli.md) | `pqc` command-line interface |

## Overview

PQC Secure is a local, open-source Post-Quantum Cryptography SDK. All encryption happens on the developer's machine — no API keys, no servers, no telemetry.

### Algorithms

| Layer | Algorithm | Standard |
|---|---|---|
| Key Encapsulation | ML-KEM-768 | NIST FIPS 203 |
| Symmetric Encryption | AES-256-GCM | NIST SP 800-38D |

### Design Principles

1. **Local-first** — zero network calls
2. **Developer-friendly** — 3-method API surface
3. **Standard algorithms only** — no custom crypto
4. **Self-describing file format** — everything needed for decryption is in the `.pqc` file

## Contributing

Contributions are welcome. Please open a GitHub issue or pull request.
See the repository root README for setup instructions.
