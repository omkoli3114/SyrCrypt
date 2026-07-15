import crypto from 'node:crypto';
import { PQCDecryptionError, PQCEncryptionError } from '../errors.js';

export const NONCE_SIZE = 12;
export const AES_KEY_SIZE = 32;
export const AUTH_TAG_SIZE = 16;

/**
 * Encrypt *plaintext* with AES-256-GCM using a fresh random nonce.
 *
 * @param {Uint8Array} key - 32-byte key (shared secret from ML-KEM).
 * @param {Uint8Array} plaintext - Raw plaintext to encrypt.
 * @returns {{ nonce: Uint8Array, ciphertext: Uint8Array }} Nonce and ciphertext (with tag appended).
 * @throws {PQCEncryptionError} If key is invalid or encryption fails.
 */
export function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
): { nonce: Uint8Array; ciphertext: Uint8Array } {
  if (key.length !== AES_KEY_SIZE) {
    throw new PQCEncryptionError(`AES key must be ${AES_KEY_SIZE} bytes, got ${key.length} bytes.`);
  }

  try {
    const nonce = crypto.randomBytes(NONCE_SIZE);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    
    // Append auth tag to ciphertext to match python cryptography's AESGCM behavior
    const finalCiphertext = Buffer.concat([ciphertext, tag]);

    return {
      nonce: new Uint8Array(nonce),
      ciphertext: new Uint8Array(finalCiphertext),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PQCEncryptionError(`AES-GCM encryption failed: ${msg}`);
  }
}

/**
 * Decrypt *ciphertext* with AES-256-GCM.
 *
 * @param {Uint8Array} key - 32-byte key.
 * @param {Uint8Array} nonce - 12-byte nonce.
 * @param {Uint8Array} ciphertext - Ciphertext with 16-byte auth tag appended.
 * @returns {Uint8Array} Recovered plaintext.
 * @throws {PQCDecryptionError} If authentication fails or ciphertext is tampered.
 * @throws {PQCEncryptionError} If key is invalid size.
 */
export function aesGcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array {
  if (key.length !== AES_KEY_SIZE) {
    throw new PQCEncryptionError(`AES key must be ${AES_KEY_SIZE} bytes, got ${key.length} bytes.`);
  }

  if (ciphertext.length < AUTH_TAG_SIZE) {
    throw new PQCDecryptionError('Ciphertext too short to contain authentication tag.');
  }

  try {
    const tagOffset = ciphertext.length - AUTH_TAG_SIZE;
    const tag = ciphertext.subarray(tagOffset);
    const encryptedData = ciphertext.subarray(0, tagOffset);

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAuthTag(tag);

    const plaintext = Buffer.concat([decipher.update(encryptedData), decipher.final()]);
    return new Uint8Array(plaintext);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : '';
    // Check if it's an authentication tag mismatch
    if (msg.includes('Unsupported state') || msg.includes('bad decrypt')) {
      throw new PQCDecryptionError(
        'AES-GCM authentication failed — wrong key or tampered ciphertext.',
      );
    }
    throw new PQCDecryptionError(`AES-GCM decryption failed: ${msg || String(err)}`);
  }
}
