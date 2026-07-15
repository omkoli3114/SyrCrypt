import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { generateKeyPair, encapsulate, decapsulate } from './crypto/kem.js';
import { aesGcmEncrypt, aesGcmDecrypt } from './crypto/symmetric.js';
import { serialize, deserialize } from './formats/pqc_file.js';
import { KeyManager } from './keys/manager.js';
import { PQCEncryptionError, PQCDecryptionError } from './errors.js';

export const MAX_FILE_SIZE = 512 * 1024 * 1024; // 512 MB

function zeroBytes(data: Uint8Array): void {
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
}

export class Client {
  private keyName: string;
  private maxFileSize: number;

  constructor(options: ClientOptions = {}) {
    this.keyName = options.keyName || 'key';
    this.maxFileSize = options.maxFileSize !== undefined ? options.maxFileSize : MAX_FILE_SIZE;
  }

  /**
   * Generate an ML-KEM-768 keypair and write it to outputDir.
   *
   * @param {object} options
   * @param {string} [options.outputDir='.'] - Directory to write key files into.
   * @param {string} [options.name] - Base name for the key files (defaults to constructor keyName).
   * @returns {Promise<{ publicKeyPath: string, privateKeyPath: string }>} Written file paths.
   * @throws {PQCKeyError} On generation or IO failures.
   */
  async generateKeys(
    options: { outputDir?: string; name?: string } = {},
  ): Promise<{ publicKeyPath: string; privateKeyPath: string }> {
    const outputDir = options.outputDir || '.';
    const name = options.name || this.keyName;

    const keys = generateKeyPair();
    const manager = new KeyManager(outputDir);
    return manager.saveKeyPair(keys.publicKey, keys.privateKey, name);
  }

  /**
   * Encrypt a file using a recipient's public key.
   *
   * @param {string} inputPath - Plaintext file to encrypt.
   * @param {string} outputPath - Destination .pqc output file.
   * @param {string} publicKeyPath - Recipient's public key file.
   * @returns {Promise<string>} Resolved output path.
   * @throws {PQCKeyError} If public key cannot be read.
   * @throws {PQCEncryptionError} If encryption fails or input size exceeds limit.
   */
  async encryptFile(
    inputPath: string,
    outputPath: string,
    publicKeyPath: string,
  ): Promise<string> {
    if (!fs.existsSync(inputPath)) {
      throw new Error(`Input file not found: ${inputPath}`); // matches python's FileNotFoundError behaviour
    }

    // SEC-05: Guard against loading huge files into memory
    const size = fs.statSync(inputPath).size;
    if (size > this.maxFileSize) {
      throw new PQCEncryptionError(
        `Input file is too large (${size} B > ${this.maxFileSize} B). ` +
          'Adjust Client({ maxFileSize: ... }) if this is intentional.',
      );
    }

    const manager = new KeyManager();
    const publicKey = manager.loadPublicKey(publicKeyPath);

    // KEM encapsulation
    const { kemCiphertext, sharedSecret } = encapsulate(publicKey);

    // Read plaintext
    const plaintext = fs.readFileSync(inputPath);

    // Symmetric encryption
    const { nonce, ciphertext } = aesGcmEncrypt(sharedSecret, plaintext);

    // Serialize container
    const blob = serialize(kemCiphertext, nonce, ciphertext);

    // Write to disk
    const destDir = path.dirname(outputPath);
    if (!fs.existsSync(destDir)) {
      fs.mkdirSync(destDir, { recursive: true });
    }
    fs.writeFileSync(outputPath, blob);

    return path.resolve(outputPath);
  }

  /**
   * Decrypt a .pqc file using a private key.
   *
   * @param {string} inputPath - The .pqc encrypted file.
   * @param {string} outputPath - Destination file for recovered plaintext.
   * @param {string} privateKeyPath - Recipient's private key file.
   * @returns {Promise<string>} Resolved output path.
   * @throws {PQCKeyError} If private key cannot be read.
   * @throws {PQCFormatError} If container is invalid or corrupt.
   * @throws {PQCDecryptionError} If decapsulation/decryption fails.
   */
  async decryptFile(
    inputPath: string,
    outputPath: string,
    privateKeyPath: string,
  ): Promise<string> {
    if (!fs.existsSync(inputPath)) {
      throw new Error(`Encrypted file not found: ${inputPath}`);
    }

    // SEC-05: Guard against loading huge files into memory
    const size = fs.statSync(inputPath).size;
    if (size > this.maxFileSize) {
      throw new PQCEncryptionError(
        `Encrypted file is too large (${size} B > ${this.maxFileSize} B). ` +
          'Adjust Client({ maxFileSize: ... }) if this is intentional.',
      );
    }

    const manager = new KeyManager();
    const privateKey = manager.loadPrivateKey(privateKeyPath);

    let plaintext: Uint8Array;
    try {
      const blob = fs.readFileSync(inputPath);
      const container = deserialize(blob);

      // KEM decapsulation
      const sharedSecret = decapsulate(container.kemCiphertext, privateKey);

      // Symmetric decryption
      plaintext = aesGcmDecrypt(sharedSecret, container.nonce, container.payload);
    } finally {
      // SEC-02: Zero private key memory before GC regardless of success/failure
      zeroBytes(privateKey);
    }

    // SEC-04: Atomic write using temp file, rename on success
    const destDir = path.dirname(outputPath);
    if (!fs.existsSync(destDir)) {
      fs.mkdirSync(destDir, { recursive: true });
    }

    const randomSuffix = crypto.randomBytes(6).toString('hex');
    const tmpPath = path.join(destDir, `.pqc_decrypt_tmp_${randomSuffix}`);

    try {
      fs.writeFileSync(tmpPath, plaintext);
      fs.renameSync(tmpPath, outputPath);
    } catch (err: unknown) {
      if (fs.existsSync(tmpPath)) {
        try {
          fs.unlinkSync(tmpPath);
        } catch (_e) {
          // ignore cleanup failures
        }
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new PQCDecryptionError(
        `Failed to write decrypted output to "${outputPath}": ${msg}`,
      );
    }

    return path.resolve(outputPath);
  }
}
