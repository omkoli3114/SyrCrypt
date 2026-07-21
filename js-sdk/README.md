# BroadEncrypt JavaScript SDK (v0.2)

> **Node.js-first (TypeScript), Browser-compatible architecture.**

BroadEncrypt JS is the official JavaScript counterpart to the [BroadEncrypt Python SDK](../README.md). It implements the exact same `.pqc` binary container format. 

Files encrypted with the Python SDK can be decrypted with the JS SDK, and vice versa.

---

## Prerequisite

BroadEncrypt JS relies on `@noble/post-quantum` for standard ML-KEM-768.

## Installation

Install via npm:

```bash
npm install broadencrypt
```

For developer setup (to build and test locally):

```bash
git clone https://github.com/omkoli3114/BroadEncrypt.git
cd BroadEncrypt/js-sdk
npm install
npm run build
```

---

## Quick Start

### 1. Initialize Client
```javascript
import { Client } from 'broadencrypt';

const client = new Client();
```

### 2. Generate Keypair
Generate a new ML-KEM-768 keypair. This writes `<name>_public.key` (1184 bytes) and `<name>_private.key` (2400 bytes) to disk:
```javascript
await client.generateKeys({
  outputDir: './keys',
  name: 'alice'
});
```

### 3. Encrypt a File
Encrypt any file using the recipient's public key. This bundles the KEM ciphertext, nonce, and AES-256-GCM encrypted payload into a self-contained `.pqc` file:
```javascript
await client.encryptFile(
  'secret.pdf',
  'secret.pdf.pqc',
  './keys/alice_public.key'
);
```

### 4. Decrypt a File
Decrypt the `.pqc` container back to plaintext using the private key:
```javascript
await client.decryptFile(
  'secret.pdf.pqc',
  'secret_recovered.pdf',
  './keys/alice_private.key'
);
```

---

## Error Handling

All errors raised by the SDK inherit from `PQCError` for easy catching:

```javascript
import { Client, PQCDecryptionError, PQCFormatError, PQCKeyError } from 'broadencrypt';

const client = new Client();

try {
  await client.decryptFile('data.pqc', 'data.txt', './keys/alice_private.key');
} catch (err) {
  if (err instanceof PQCDecryptionError) {
    console.error('Decryption failed: wrong key or file was tampered with.');
  } else if (err instanceof PQCFormatError) {
    console.error('Not a valid .pqc file.');
  } else if (err instanceof PQCKeyError) {
    console.error('Key file is missing, invalid size, or corrupt.');
  } else {
    console.error('General error:', err.message);
  }
}
```

---

## Security

* **No Custom Cryptography**: Uses `@noble/post-quantum` for ML-KEM-768 and Node's built-in `node:crypto` module for authenticated AES-256-GCM.
* **Owner-Only Key Permissions (SEC-01)**: Key files are written with `0o600` permissions (read/write by owner only) on POSIX.
* **Memory Zeroing (SEC-02)**: Private key byte arrays are zeroed out (`.fill(0)`) in memory immediately after use.
* **Atomic Writes (SEC-04)**: During decryption, the plaintext is written to a temporary file first, and renamed atomically only on success. If decryption fails, no partial plaintext is left on disk.
* **OOM Prevention (SEC-05)**: Files larger than `512 MB` (default limit, configurable via `maxFileSize` in constructor) are rejected before loading to prevent heap exhaustion.

---

## Compatibility

BroadEncrypt utilizes the standardized **ML-KEM-768 (FIPS 203)** and **AES-256-GCM** algorithms. The `.pqc` format matches the Python version byte-for-byte:

* **Header (25 bytes)**: Magic (`PQC\x01`), Version (`1`), Algorithm (`ML-KEM-768` padded to 16 bytes), KEM Ciphertext Length (4 bytes Big-Endian).
* **KEM Ciphertext**: 1088 bytes.
* **Symmetric Nonce**: 12 bytes.
* **Payload**: Variable length ciphertext + 16-byte GCM authentication tag.

---

## Running Tests

Run the test suite using Jest:

```bash
npm run test
```
