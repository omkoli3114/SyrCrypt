# `.pqc` File Format Specification

Version: **3**  
Status: **Stable**

---

## Overview

The `.pqc` container is a self-describing binary format that bundles all data
required for decryption — except the recipient's private key.

There are three versions of the `.pqc` file format:
- **Version 1**: Legacy single-block format (direct AES-GCM using KEM shared secret).
- **Version 2**: Legacy chunked-streaming format for files > 10 MB.
- **Version 3**: Modern unified format utilizing key derivation (HKDF) and an encrypted Data Encryption Key (DEK) envelope. This version is required for and supports **Key Rotation** without payload re-encryption.

---

## Binary Layout

All multi-byte integers are **big-endian**.

### Version 1: Single-Block Layout
```
Offset  Size       Field
──────  ─────────  ──────────────────────────────────────────
0       4 bytes    Magic: PQC\x01
4       1 byte     Format version (1)
5       16 bytes   Algorithm name (null-padded ASCII)
21      4 bytes    KEM ciphertext length (uint32)
25      variable   KEM ciphertext bytes (n bytes)
25+n    12 bytes   AES-GCM nonce
37+n    remaining  AES-GCM ciphertext + 16-byte auth tag
```
Where `n` = KEM ciphertext length (1088 bytes for ML-KEM-768).

### Version 2: Chunked-Streaming Layout
```
Offset  Size       Field
──────  ─────────  ──────────────────────────────────────────
0       4 bytes    Magic: PQC\x01
4       1 byte     Format version (2)
5       16 bytes   Algorithm name (null-padded ASCII)
21      4 bytes    KEM ciphertext length (uint32)
25      4 bytes    Chunk Size (uint32, e.g. 1048576)
29      variable   KEM ciphertext bytes (n bytes)
29+n    12 bytes   AES-GCM Base Nonce
41+n    remaining  Sequenced payload chunks:
                     - 4 bytes: Chunk Payload Length (uint32)
                     - variable: AES-GCM ciphertext + 16-byte tag
```
Where `n` = KEM ciphertext length.

### Version 3: HKDF + Encrypted DEK Envelope Layout
Version 3 supports both single-block (`chunk_size = 0`) and chunked-streaming (`chunk_size > 0`) modes.
```
Offset  Size       Field
──────  ─────────  ──────────────────────────────────────────
0       4 bytes    Magic: PQC\x01
4       1 byte     Format version (3)
5       16 bytes   Algorithm name (null-padded ASCII)
21      4 bytes    KEM ciphertext length (uint32)
25      4 bytes    Chunk Size (uint32, 0 = single-block, >0 = streaming)
29      variable   KEM ciphertext bytes (n bytes)
29+n    12 bytes   AES-GCM Nonce / Base Nonce
41+n    48 bytes   Encrypted DEK envelope (32-byte encrypted DEK + 16-byte tag)
89+n    remaining  Payload (single-block or sequenced payload chunks)
```
Where `n` = KEM ciphertext length.

---

## Fields

### Magic (`bytes 0–3`)
`PQC\x01` (hex: `50 51 43 01`)
Fixed identifier. If these bytes are not present, the file is not a valid `.pqc` container.

### Version (`byte 4`)
Format version byte (`1`, `2`, or `3`).

### Algorithm (`bytes 5–20`)
16-byte null-padded ASCII string identifying the KEM algorithm. Currently always `ML-KEM-768\x00\x00\x00\x00\x00\x00`.

### KEM Ciphertext Length (`bytes 21–24`)
Big-endian `uint32`. For ML-KEM-768 this is always **1088**.

### Chunk Size (`bytes 25–28`, Version 2 and 3 only)
Big-endian `uint32` specifying the size of each decrypted chunk. For Version 3, a chunk size of `0` denotes single-block mode, and `>0` (typically `1,048,576` for 1 MB) denotes chunked-streaming mode.

### KEM Ciphertext
Raw KEM ciphertext bytes (`n` bytes, where `n` = KEM CT Length).

### AES-GCM Nonce / Base Nonce (`12 bytes`, after KEM CT)
A fresh 12-byte random nonce generated during encryption. In streaming mode (versions 2/3), the first 8 bytes serve as a base nonce salt, and the chunk index is appended to derive the nonce for each chunk.

### Encrypted DEK (`48 bytes`, Version 3 only)
The 32-byte Data Encryption Key (DEK) encrypted with the derived Key Encryption Key (KEK) using AES-256-GCM, along with a 16-byte authentication tag.
- The KEK is derived from the ML-KEM-768 shared secret using HKDF-SHA256 with the nonce as salt and info `b"SyrCrypt KEK Derivation"`.

### Payload (remaining bytes)
- In single-block modes, the AES-256-GCM ciphertext + 16-byte auth tag.
- In chunked-streaming modes, a series of sequenced chunks, each prefixed by a big-endian `uint32` payload length.

---

## Total Overhead (ML-KEM-768)

### Version 3 (Single-Block)
| Component | Size |
|---|---|
| Header (magic + version + algorithm + CT len + chunk size) | 29 bytes |
| KEM ciphertext | 1,088 bytes |
| AES-GCM nonce | 12 bytes |
| Encrypted DEK envelope | 48 bytes |
| AES-GCM auth tag | 16 bytes |
| **Total overhead** | **1,193 bytes** |

---

## Decryption Procedure (Version 3)

1. Read and validate magic bytes `PQC\x01`.
2. Read and validate version byte (value `3`).
3. Read and decode algorithm name (16 bytes).
4. Read KEM CT length (4 bytes, big-endian uint32).
5. Read Chunk Size (4 bytes, big-endian uint32).
6. Read KEM ciphertext (`n` bytes).
7. Read nonce (12 bytes).
8. Read Encrypted DEK envelope (48 bytes).
9. Use recipient's private key to decapsulate the **shared secret** from KEM ciphertext.
10. Derive the **Key Encryption Key (KEK)** from the shared secret using HKDF-SHA256 with:
    - `salt` = nonce
    - `info` = `b"SyrCrypt KEK Derivation"`
    - `length` = 32 bytes
11. Decrypt the **Data Encryption Key (DEK)** from the Encrypted DEK envelope using AES-256-GCM with:
    - `key` = KEK
    - `nonce` = nonce
    - `associated_data` = `b"SyrCrypt DEK Envelope"`
12. Use the recovered **DEK** to decrypt the payload (either directly in single-block mode or chunk-by-chunk in streaming mode).

---

## Versioning

If the format version byte is not in the set of supported versions, the SDK raises `PQCFormatError`. New versions of the SDK will always be backward compatible with version 1 and 2 files.
