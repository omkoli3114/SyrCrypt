import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { PQCKeyError, PQCDecryptionError } from '../errors.js';

export const KEM_ALGORITHM = 'ML-KEM-768';
export const PUBLIC_KEY_SIZE = 1184;
export const PRIVATE_KEY_SIZE = 2400;
export const KEM_CIPHERTEXT_SIZE = 1088;
export const SHARED_SECRET_SIZE = 32;

export interface KEMKeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface KEMEncapsulation {
  kemCiphertext: Uint8Array;
  sharedSecret: Uint8Array;
}

/**
 * Generate a new ML-KEM-768 keypair.
 *
 * @returns {KEMKeyPair} The generated public and private keys.
 * @throws {PQCKeyError} If generation fails.
 */
export function generateKeyPair(): KEMKeyPair {
  try {
    const keys = ml_kem768.keygen();
    return {
      publicKey: keys.publicKey,
      privateKey: keys.secretKey,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PQCKeyError(`Failed to generate ML-KEM-768 keypair: ${msg}`);
  }
}

/**
 * Encapsulate a shared secret using a recipient's public key.
 *
 * @param {Uint8Array} publicKey - Recipient's ML-KEM-768 public key (1184 bytes).
 * @returns {KEMEncapsulation} The KEM ciphertext and derived shared secret.
 * @throws {PQCKeyError} If the public key is invalid or size is incorrect.
 */
export function encapsulate(publicKey: Uint8Array): KEMEncapsulation {
  if (publicKey.length !== PUBLIC_KEY_SIZE) {
    throw new PQCKeyError(
      `Invalid public key length: expected ${PUBLIC_KEY_SIZE} bytes, got ${publicKey.length} bytes.`,
    );
  }

  try {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
    return {
      kemCiphertext: cipherText,
      sharedSecret,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PQCKeyError(`KEM encapsulation failed: ${msg}`);
  }
}

/**
 * Decapsulate a shared secret using a private key.
 *
 * @param {Uint8Array} kemCiphertext - The KEM ciphertext (1088 bytes).
 * @param {Uint8Array} privateKey - Recipient's ML-KEM-768 private key (2400 bytes).
 * @returns {Uint8Array} The recovered 32-byte shared secret.
 * @throws {PQCKeyError} If key size is incorrect.
 * @throws {PQCDecryptionError} If decapsulation fails.
 */
export function decapsulate(kemCiphertext: Uint8Array, privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== PRIVATE_KEY_SIZE) {
    throw new PQCKeyError(
      `Invalid private key length: expected ${PRIVATE_KEY_SIZE} bytes, got ${privateKey.length} bytes.`,
    );
  }

  if (kemCiphertext.length !== KEM_CIPHERTEXT_SIZE) {
    throw new PQCDecryptionError(
      `Invalid KEM ciphertext length: expected ${KEM_CIPHERTEXT_SIZE} bytes, got ${kemCiphertext.length} bytes.`,
    );
  }

  try {
    return ml_kem768.decapsulate(kemCiphertext, privateKey);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PQCDecryptionError(`KEM decapsulation failed: ${msg}`);
  }
}
