# `.pqc` File Format Specification

Version: **1**  
Status: **Stable**

---

## Overview

The `.pqc` container is a self-describing binary format that bundles all data
required for decryption — except the recipient's private key.

A single `.pqc` file replaces the three separate files (`kem.bin`, `encrypted.bin`,
`private.key`) used in the original prototype.

---

## Binary Layout

All multi-byte integers are **big-endian**.

```
Offset  Size       Field
------  ---------  ----------------------------------------
0       4 bytes    Magic: PQC\x01
4       1 byte     Format version (uint8) — currently: 1
5       16 bytes   Algorithm name (null-padded ASCII)
21      4 bytes    KEM ciphertext length (uint32)
25      variable   KEM ciphertext bytes
25+n    12 bytes   AES-GCM nonce
37+n    remaining  AES-GCM ciphertext + 16-byte auth tag
```

Where `n` = KEM ciphertext length.

---

## Fields

### Magic (`bytes 0–3`)
`PQC\x01` (hex: `50 51 43 01`)

Fixed identifier. If these bytes are not present, the file is not a valid `.pqc` container.

### Version (`byte 4`)
Current value: `1`

Allows future format revisions while maintaining backward compatibility.

### Algorithm (`bytes 5–20`)
16-byte null-padded ASCII string identifying the KEM algorithm.

Currently always `ML-KEM-768\x00\x00\x00\x00\x00\x00`.

### KEM Ciphertext Length (`bytes 21–24`)
Big-endian `uint32`. For ML-KEM-768 this is always **1088**.

### KEM Ciphertext (`bytes 25 … 25+n-1`)
Raw ML-KEM-768 ciphertext bytes (`n` bytes, where `n` = KEM CT Length).

### AES-GCM Nonce (`12 bytes`, after KEM CT)
A fresh 12-byte random nonce generated during encryption.

### Payload (remaining bytes)
AES-256-GCM ciphertext of the original file, with the 16-byte authentication
tag appended (as produced by Python's `cryptography.hazmat.primitives.ciphers.aead.AESGCM`).

---

## Total Overhead (ML-KEM-768)

| Component | Size |
|---|---|
| Header (magic + version + algorithm + CT len) | 25 bytes |
| KEM ciphertext | 1,088 bytes |
| AES-GCM nonce | 12 bytes |
| AES-GCM auth tag | 16 bytes |
| **Total overhead** | **1,141 bytes** |

The resulting `.pqc` file will be `original_size + 1,141 bytes`.

---

## Decryption Procedure

1. Read and validate magic bytes `PQC\x01`
2. Read and validate version byte
3. Read and decode algorithm name (16 bytes)
4. Read KEM CT length (4 bytes, big-endian uint32)
5. Read KEM ciphertext (`n` bytes)
6. Read nonce (12 bytes)
7. Read payload (all remaining bytes)
8. Use recipient's private key to decapsulate the shared secret from KEM CT
9. Use shared secret + nonce to AES-GCM decrypt the payload
10. Verify authentication tag (raises error if tampered)
11. Write plaintext to output

---

## Versioning

If the format version byte is not in the set of supported versions, the SDK
raises `PQCFormatError`. New versions of the SDK will always be able to read
version 1 files.
