# PQC Secure JS SDK

> **⚠️ Encryption not yet implemented — coming soon.**

This package is the JavaScript counterpart of the [PQC Secure Python SDK](../README.md).

The Python SDK is the reference implementation. The JS SDK will provide the same API surface:

```javascript
import { PQCClient } from 'pqc-secure-js';

const client = new PQCClient();

// Coming soon:
await client.generateKeys({ outputDir: './keys', name: 'alice' });
await client.encryptFile('input.txt', 'output.pqc', 'keys/alice_public.key');
await client.decryptFile('output.pqc', 'recovered.txt', 'keys/alice_private.key');
```

## Planned Implementation

- **KEM**: ML-KEM-768 via [liboqs-node](https://github.com/open-quantum-safe/liboqs-node) or WebAssembly build
- **Symmetric**: AES-256-GCM via Web Crypto API / Node.js `crypto` module
- **File format**: Compatible `.pqc` container (same binary format as the Python SDK)

## Contributing

Interested in implementing the JS SDK? See the [Python implementation](../pqc_secure/) as the reference and open a PR!
