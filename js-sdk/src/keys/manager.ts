import fs from 'node:fs';
import path from 'node:path';
import { PQCKeyError } from '../errors.js';

const SAFE_NAME_RE = /^[a-zA-Z0-9_-]+$/;
const MAX_KEY_FILE_SIZE = 8192; // 8 KB

function validateName(name: string): void {
  if (!SAFE_NAME_RE.test(name)) {
    throw new PQCKeyError(
      `Key name "${name}" contains invalid characters. ` +
        'Only alphanumeric characters, hyphens, and underscores are allowed.',
    );
  }
}

export class KeyManager {
  private outputDir: string;

  constructor(outputDir = '.') {
    this.outputDir = outputDir;
  }

  /**
   * Write a keypair to outputDir.
   *
   * @param {Uint8Array} publicKey - Raw public key bytes.
   * @param {Uint8Array} privateKey - Raw private key bytes.
   * @param {string} [name="key"] - Base name prefix for the generated files.
   * @returns {{ publicKeyPath: string, privateKeyPath: string }} Saved paths.
   * @throws {PQCKeyError} On invalid name or IO failures.
   */
  saveKeyPair(
    publicKey: Uint8Array,
    privateKey: Uint8Array,
    name = 'key',
  ): { publicKeyPath: string; privateKeyPath: string } {
    validateName(name);

    try {
      if (!fs.existsSync(this.outputDir)) {
        fs.mkdirSync(this.outputDir, { recursive: true });
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new PQCKeyError(
        `Cannot create output directory "${this.outputDir}": ${msg}`,
      );
    }

    const pubPath = path.join(this.outputDir, `${name}_public.key`);
    const privPath = path.join(this.outputDir, `${name}_private.key`);

    this.writeKey(pubPath, publicKey, false);
    // SEC-01: Private key written owner-only (0o600)
    this.writeKey(privPath, privateKey, true);

    return {
      publicKeyPath: pubPath,
      privateKeyPath: privPath,
    };
  }

  /**
   * Load public key from path.
   *
   * @param {string} filePath - Path to public key.
   * @returns {Uint8Array} The public key bytes.
   * @throws {PQCKeyError} If path is unreadable/missing/oversized.
   */
  loadPublicKey(filePath: string): Uint8Array {
    return this.readKey(filePath, 'public key');
  }

  /**
   * Load private key from path.
   *
   * @param {string} filePath - Path to private key.
   * @returns {Uint8Array} The private key bytes.
   * @throws {PQCKeyError} If path is unreadable/missing/oversized.
   */
  loadPrivateKey(filePath: string): Uint8Array {
    return this.readKey(filePath, 'private key');
  }

  private readKey(filePath: string, label: string): Uint8Array {
    if (!fs.existsSync(filePath)) {
      throw new PQCKeyError(`Key file not found: ${filePath}`);
    }

    try {
      const stats = fs.statSync(filePath);
      if (!stats.isFile()) {
        throw new PQCKeyError(`Key path is not a file: ${filePath}`);
      }

      if (stats.size > MAX_KEY_FILE_SIZE) {
        throw new PQCKeyError(
          `Key file is too large (${stats.size} B > ${MAX_KEY_FILE_SIZE} B): ${filePath}`,
        );
      }

      const data = fs.readFileSync(filePath);
      if (data.length === 0) {
        throw new PQCKeyError(`Key file is empty: ${filePath}`);
      }

      return new Uint8Array(data);
    } catch (err: unknown) {
      if (err instanceof PQCKeyError) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      throw new PQCKeyError(`Cannot read ${label} from "${filePath}": ${msg}`);
    }
  }

  private writeKey(filePath: string, data: Uint8Array, isPrivate: boolean): void {
    try {
      if (isPrivate) {
        // SEC-01: Create with owner-only read/write permissions
        fs.writeFileSync(filePath, data, { mode: 0o600 });
      } else {
        fs.writeFileSync(filePath, data);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new PQCKeyError(`Cannot write key to "${filePath}": ${msg}`);
    }
  }
}
