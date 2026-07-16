import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { generateKeyPair, encapsulate, decapsulate } from './crypto/kem.js';
import { aesGcmEncrypt, aesGcmDecrypt, hkdfDerive } from './crypto/symmetric.js';
import { serialize, deserialize, serializeHeader, parseHeader } from './formats/pqc_file.js';
import { KeyManager } from './keys/manager.js';
import { PQCEncryptionError, PQCDecryptionError, PQCFormatError } from './errors.js';

export const MAX_FILE_SIZE = 512 * 1024 * 1024; // 512 MB

export function zeroBytes(data: Uint8Array): void {
  // SEC-02: Overwrite key memory with zeros before garbage collection
  try {
    data.fill(0);
  } catch (_err) {
    // best-effort mitigation
  }
}

export interface ClientOptions {
  keyName?: string;
  maxFileSize?: number;
  streamThreshold?: number;
}

export class Client {
  private keyName: string;
  private maxFileSize: number;
  private streamThreshold: number;

  constructor(options: ClientOptions = {}) {
    this.keyName = options.keyName || 'key';
    this.maxFileSize = options.maxFileSize !== undefined ? options.maxFileSize : MAX_FILE_SIZE;
    this.streamThreshold = options.streamThreshold !== undefined ? options.streamThreshold : 10 * 1024 * 1024;
  }

  /**
   * Generate an ML-KEM-768 keypair and write it to outputDir.
   */
  async generateKeys(
    options: { outputDir?: string; name?: string } = {},
  ): Promise<{ publicKeyPath: string; privateKeyPath: string }> {
    const outputDir = options.outputDir || '.';
    const name = options.name || this.keyName;

    const keys = generateKeyPair();
    const manager = new KeyManager(outputDir);
    try {
      return await manager.saveKeyPair(keys.publicKey, keys.privateKey, name);
    } finally {
      zeroBytes(keys.privateKey);
    }
  }

  /**
   * Encrypt a file using a recipient's public key.
   */
  /**
   * Encrypt a file using a recipient's public key.
   */
  async encryptFile(
    inputPath: string,
    outputPath: string,
    publicKeyPath: string,
  ): Promise<string> {
    if (!fs.existsSync(inputPath)) {
      throw new Error(`Input file not found: ${inputPath}`);
    }

    const file_size = fs.statSync(inputPath).size;
    const useStreaming = file_size > this.streamThreshold;

    // SEC-05: Guard against loading huge files into memory (only for Version 1/3 single-block mode)
    if (!useStreaming && file_size > this.maxFileSize) {
      throw new PQCEncryptionError(
        `Input file is too large (${file_size} B > ${this.maxFileSize} B). ` +
          'Adjust Client({ maxFileSize: ... }) if this is intentional.',
      );
    }

    const manager = new KeyManager();
    const publicKey = manager.loadPublicKey(publicKeyPath);

    // 1. KEM encapsulation
    const { kemCiphertext, sharedSecret } = encapsulate(publicKey);

    // 2. Generate random DEK (32 bytes) and Base Nonce (12 bytes)
    const dek = crypto.randomBytes(32);
    const baseNonce = crypto.randomBytes(12);

    // 3. Derive KEK via HKDF-SHA256
    const info = Buffer.from('SyrCrypt KEK Derivation', 'ascii');
    const kek = hkdfDerive(sharedSecret, baseNonce, info, 32);

    try {
      // 4. Encrypt DEK with KEK
      const adDek = Buffer.from('SyrCrypt DEK Envelope', 'ascii');
      const { ciphertext: encryptedDek } = aesGcmEncrypt(kek, dek, baseNonce, adDek);

      const destDir = path.dirname(outputPath);
      if (!fs.existsSync(destDir)) {
        fs.mkdirSync(destDir, { recursive: true });
      }

      if (useStreaming) {
        const chunkSize = 1 * 1024 * 1024; // 1 MB chunk size
        const headerBytes = serializeHeader(kemCiphertext, baseNonce, chunkSize, 'ML-KEM-768', 3, encryptedDek);

        const outFd = fs.openSync(outputPath, 'w');
        fs.writeSync(outFd, headerBytes);

        const inFd = fs.openSync(inputPath, 'r');
        try {
          let chunkIndex = 0;
          const buffer = Buffer.alloc(chunkSize);
          let bytesRead = fs.readSync(inFd, buffer, 0, chunkSize, null);

          while (true) {
            const nextBuffer = Buffer.alloc(chunkSize);
            const nextBytesRead = fs.readSync(inFd, nextBuffer, 0, chunkSize, null);
            const isLast = nextBytesRead === 0 ? 1 : 0;

            const currentChunk = buffer.subarray(0, bytesRead);

            const ad = Buffer.alloc(5);
            ad.writeUInt32BE(chunkIndex, 0);
            ad.writeUInt8(isLast, 4);

            const chunkNonce = Buffer.alloc(12);
            Buffer.from(baseNonce).copy(chunkNonce, 0, 0, 8);
            chunkNonce.writeUInt32BE(chunkIndex, 8);

            const { ciphertext: encryptedChunk } = aesGcmEncrypt(
              dek,
              currentChunk,
              chunkNonce,
              ad,
            );

            const lenBuf = Buffer.alloc(4);
            lenBuf.writeUInt32BE(encryptedChunk.length, 0);

            fs.writeSync(outFd, lenBuf);
            fs.writeSync(outFd, encryptedChunk);

            if (isLast) {
              break;
            }

            nextBuffer.copy(buffer, 0, 0, nextBytesRead);
            bytesRead = nextBytesRead;
            chunkIndex++;
          }
        } finally {
          fs.closeSync(inFd);
          fs.closeSync(outFd);
        }
      } else {
        // Single Block Mode (Version 3)
        const plaintext = fs.readFileSync(inputPath);
        const { ciphertext: encryptedPayload } = aesGcmEncrypt(dek, plaintext, baseNonce);

        const headerBytes = serializeHeader(kemCiphertext, baseNonce, 0, 'ML-KEM-768', 3, encryptedDek);
        const blob = Buffer.concat([Buffer.from(headerBytes), Buffer.from(encryptedPayload)]);
        fs.writeFileSync(outputPath, blob);
      }
    } finally {
      zeroBytes(sharedSecret);
      zeroBytes(dek);
      zeroBytes(kek);
    }

    return path.resolve(outputPath);
  }

  /**
   * Decrypt a .pqc file using a private key.
   */
  async decryptFile(
    inputPath: string,
    outputPath: string,
    privateKeyPath: string,
  ): Promise<string> {
    if (!fs.existsSync(inputPath)) {
      throw new Error(`Encrypted file not found: ${inputPath}`);
    }

    const manager = new KeyManager();
    const privateKey = manager.loadPrivateKey(privateKeyPath);

    const size = fs.statSync(inputPath).size;

    // Read plenty of bytes to cover header
    const prefixBuf = Buffer.alloc(1177 + 4096);
    const inFd = fs.openSync(inputPath, 'r');
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(inFd, prefixBuf, 0, prefixBuf.length, 0);
    } catch (err: any) {
      fs.closeSync(inFd);
      zeroBytes(privateKey);
      throw new PQCFormatError(`Failed to read file prefix: ${err.message}`);
    }

    let parsed;
    try {
      parsed = parseHeader(prefixBuf.subarray(0, bytesRead));
    } catch (err) {
      fs.closeSync(inFd);
      zeroBytes(privateKey);
      throw err;
    }

    const { version, kemCiphertext, nonce, chunkSize, headerOffset, encryptedDek } = parsed;

    const isStreaming = (version === 2) || (version === 3 && chunkSize > 0);

    if (!isStreaming && size > this.maxFileSize) {
      fs.closeSync(inFd);
      zeroBytes(privateKey);
      throw new PQCEncryptionError(
        `Encrypted file is too large (${size} B > ${this.maxFileSize} B). ` +
          'Adjust Client({ maxFileSize: ... }) if this is intentional.',
      );
    }

    const destDir = path.dirname(outputPath);
    if (!fs.existsSync(destDir)) {
      fs.mkdirSync(destDir, { recursive: true });
    }

    const randomSuffix = crypto.randomBytes(6).toString('hex');
    const tmpPath = path.join(destDir, `.pqc_decrypt_tmp_${randomSuffix}`);
    let outFd: number | null = null;

    let sharedSecret: Uint8Array | null = null;
    let kek: Uint8Array | null = null;
    let symKey: Uint8Array | null = null;

    try {
      sharedSecret = decapsulate(kemCiphertext, privateKey);

      if (version === 1 || version === 2) {
        symKey = sharedSecret;
      } else if (version === 3) {
        const info = Buffer.from('SyrCrypt KEK Derivation', 'ascii');
        kek = hkdfDerive(sharedSecret, nonce, info, 32);
        const adDek = Buffer.from('SyrCrypt DEK Envelope', 'ascii');
        symKey = aesGcmDecrypt(kek, nonce, encryptedDek, adDek);
      } else {
        throw new PQCFormatError(`Unsupported format version ${version}`);
      }

      if (isStreaming) {
        outFd = fs.openSync(tmpPath, 'w', 0o600);
        let filePos = headerOffset;

        const lenBuf = Buffer.alloc(4);
        let readLen = fs.readSync(inFd, lenBuf, 0, 4, filePos);
        filePos += readLen;

        if (readLen === 0) {
          throw new PQCDecryptionError('Empty file or missing chunk payload.');
        }

        let chunkIndex = 0;
        while (true) {
          if (readLen < 4) {
            throw new PQCDecryptionError('Truncated chunk length prefix.');
          }
          const payloadLen = lenBuf.readUInt32BE(0);

          const payload = Buffer.alloc(payloadLen);
          const readPayloadLen = fs.readSync(inFd, payload, 0, payloadLen, filePos);
          filePos += readPayloadLen;

          if (readPayloadLen < payloadLen) {
            throw new PQCDecryptionError('Truncated chunk payload.');
          }

          const nextLenBuf = Buffer.alloc(4);
          const nextReadLen = fs.readSync(inFd, nextLenBuf, 0, 4, filePos);
          filePos += nextReadLen;

          const isLast = nextReadLen === 0 ? 1 : 0;

          const ad = Buffer.alloc(5);
          ad.writeUInt32BE(chunkIndex, 0);
          ad.writeUInt8(isLast, 4);

          const chunkNonce = Buffer.alloc(12);
          Buffer.from(nonce).copy(chunkNonce, 0, 0, 8);
          chunkNonce.writeUInt32BE(chunkIndex, 8);

          const plaintextChunk = aesGcmDecrypt(symKey, chunkNonce, payload, ad);
          fs.writeSync(outFd, plaintextChunk);

          if (isLast) {
            const extraBuf = Buffer.alloc(1);
            const extraRead = fs.readSync(inFd, extraBuf, 0, 1, filePos);
            if (extraRead > 0) {
              throw new PQCDecryptionError('Extra data found after the final authenticated chunk.');
            }
            break;
          }

          nextLenBuf.copy(lenBuf);
          readLen = nextReadLen;
          chunkIndex++;
        }
      } else {
        // Single Block Mode
        const payload = Buffer.concat([
          prefixBuf.subarray(headerOffset, bytesRead),
          fs.readFileSync(inputPath).subarray(bytesRead),
        ]);
        const plaintext = aesGcmDecrypt(symKey, nonce, payload);
        fs.writeFileSync(tmpPath, plaintext, { mode: 0o600 });
      }

      fs.renameSync(tmpPath, outputPath);
    } catch (err: any) {
      if (fs.existsSync(tmpPath)) {
        try {
          fs.unlinkSync(tmpPath);
        } catch (_e) {}
      }
      throw err;
    } finally {
      fs.closeSync(inFd);
      if (outFd !== null) {
        fs.closeSync(outFd);
      }
      zeroBytes(privateKey);
      if (sharedSecret !== null) {
        zeroBytes(sharedSecret);
      }
      if (kek !== null) {
        zeroBytes(kek);
      }
      if (symKey !== null && symKey !== sharedSecret) {
        zeroBytes(symKey);
      }
    }

    return path.resolve(outputPath);
  }

  /**
   * Rotate the recipient key of a Version 3 .pqc file.
   */
  async rotateKey(
    inputPath: string,
    outputPath: string,
    oldPrivateKeyPath: string,
    newPublicKeyPath: string,
  ): Promise<string> {
    if (!fs.existsSync(inputPath)) {
      throw new Error(`Encrypted file not found: ${inputPath}`);
    }

    const manager = new KeyManager();
    const oldPrivateKey = manager.loadPrivateKey(oldPrivateKeyPath);
    const newPublicKey = manager.loadPublicKey(newPublicKeyPath);

    // Read the file header prefix
    const prefixBuf = Buffer.alloc(1177 + 4096);
    const inFd = fs.openSync(inputPath, 'r');
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(inFd, prefixBuf, 0, prefixBuf.length, 0);
    } catch (err: any) {
      fs.closeSync(inFd);
      zeroBytes(oldPrivateKey);
      throw new PQCFormatError(`Failed to read file prefix: ${err.message}`);
    }

    const destDir = path.dirname(outputPath);
    if (!fs.existsSync(destDir)) {
      fs.mkdirSync(destDir, { recursive: true });
    }

    const randomSuffix = crypto.randomBytes(6).toString('hex');
    const tmpPath = path.join(destDir, `.pqc_rotate_tmp_${randomSuffix}`);
    let outFd: number | null = null;

    let oldSharedSecret: Uint8Array | null = null;
    let oldKek: Uint8Array | null = null;
    let dek: Uint8Array | null = null;
    let newSharedSecret: Uint8Array | null = null;
    let newKek: Uint8Array | null = null;

    try {
      const parsed = parseHeader(prefixBuf.subarray(0, bytesRead));
      const { version, kemCiphertext, nonce, chunkSize, headerOffset, encryptedDek } = parsed;

      if (version !== 3) {
        throw new PQCFormatError('Key rotation is only supported for Version 3 .pqc files.');
      }

      // 1. Recover DEK
      oldSharedSecret = decapsulate(kemCiphertext, oldPrivateKey);
      const info = Buffer.from('SyrCrypt KEK Derivation', 'ascii');
      oldKek = hkdfDerive(oldSharedSecret, nonce, info, 32);
      const adDek = Buffer.from('SyrCrypt DEK Envelope', 'ascii');
      dek = aesGcmDecrypt(oldKek, nonce, encryptedDek, adDek);

      // 2. Encapsulate for new public key
      const { kemCiphertext: newKemCiphertext, sharedSecret: ss } = encapsulate(newPublicKey);
      newSharedSecret = ss;

      // 3. Derive new KEK and encrypt the same DEK using existing nonce
      newKek = hkdfDerive(newSharedSecret, nonce, info, 32);
      const { ciphertext: newEncryptedDek } = aesGcmEncrypt(newKek, dek, nonce, adDek);

      // 4. Serialize the new Version 3 header
      const newHeader = serializeHeader(
        newKemCiphertext,
        nonce,
        chunkSize,
        'ML-KEM-768',
        3,
        newEncryptedDek,
      );

      // 6. Write new header and copy the payload from input to output
      outFd = fs.openSync(tmpPath, 'w', 0o600);
      fs.writeSync(outFd, newHeader);

      let filePos = headerOffset;
      const copyBuf = Buffer.alloc(1 * 1024 * 1024); // 1 MB buffer
      while (true) {
        const readBytes = fs.readSync(inFd, copyBuf, 0, copyBuf.length, filePos);
        if (readBytes === 0) {
          break;
        }
        fs.writeSync(outFd, copyBuf, 0, readBytes);
        filePos += readBytes;
      }

      fs.closeSync(inFd);
      fs.closeSync(outFd);
      outFd = null;

      fs.renameSync(tmpPath, outputPath);
    } catch (err: any) {
      if (outFd !== null) {
        try {
          fs.closeSync(outFd);
        } catch (_e) {}
      }
      try {
        fs.closeSync(inFd);
      } catch (_e) {}
      if (fs.existsSync(tmpPath)) {
        try {
          fs.unlinkSync(tmpPath);
        } catch (_e) {}
      }
      throw err;
    } finally {
      zeroBytes(oldPrivateKey);
      if (oldSharedSecret !== null) {
        zeroBytes(oldSharedSecret);
      }
      if (oldKek !== null) {
        zeroBytes(oldKek);
      }
      if (dek !== null) {
        zeroBytes(dek);
      }
      if (newSharedSecret !== null) {
        zeroBytes(newSharedSecret);
      }
      if (newKek !== null) {
        zeroBytes(newKek);
      }
    }

    return path.resolve(outputPath);
  }
}
