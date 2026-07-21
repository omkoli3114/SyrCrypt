import { aesGcmEncrypt, aesGcmDecrypt, AES_KEY_SIZE, NONCE_SIZE, AUTH_TAG_SIZE } from '../src/crypto/symmetric.js';
import { PQCEncryptionError, PQCDecryptionError } from '../src/errors.js';
import crypto from 'node:crypto';

describe('AES-256-GCM Symmetric Operations', () => {
  const key = crypto.randomBytes(AES_KEY_SIZE);
  const plaintext = Buffer.from('BroadEncrypt JS SDK Symmetric Testing Plaintext');

  test('aesGcmEncrypt and aesGcmDecrypt round-trip', () => {
    const { nonce, ciphertext } = aesGcmEncrypt(key, plaintext);

    expect(nonce).toBeInstanceOf(Uint8Array);
    expect(ciphertext).toBeInstanceOf(Uint8Array);
    expect(nonce.length).toBe(NONCE_SIZE);
    expect(ciphertext.length).toBe(plaintext.length + AUTH_TAG_SIZE);

    const decrypted = aesGcmDecrypt(key, nonce, ciphertext);
    expect(Buffer.from(decrypted).toString()).toBe(plaintext.toString());
  });

  test('encrypting with invalid key size throws PQCEncryptionError', () => {
    const invalidKey = crypto.randomBytes(AES_KEY_SIZE - 1);
    expect(() => aesGcmEncrypt(invalidKey, plaintext)).toThrow(PQCEncryptionError);
  });

  test('decrypting with invalid key size throws PQCEncryptionError', () => {
    const { nonce, ciphertext } = aesGcmEncrypt(key, plaintext);
    const invalidKey = crypto.randomBytes(AES_KEY_SIZE - 1);
    expect(() => aesGcmDecrypt(invalidKey, nonce, ciphertext)).toThrow(PQCEncryptionError);
  });

  test('decrypting too short ciphertext throws PQCDecryptionError', () => {
    const shortCiphertext = new Uint8Array(AUTH_TAG_SIZE - 1);
    const nonce = crypto.randomBytes(NONCE_SIZE);
    expect(() => aesGcmDecrypt(key, nonce, shortCiphertext)).toThrow(PQCDecryptionError);
  });

  test('tampered ciphertext throws PQCDecryptionError', () => {
    const { nonce, ciphertext } = aesGcmEncrypt(key, plaintext);

    const tampered = new Uint8Array(ciphertext);
    tampered[0] ^= 0xff; // Flip a byte

    expect(() => aesGcmDecrypt(key, nonce, tampered)).toThrow(PQCDecryptionError);
  });

  test('tampered tag throws PQCDecryptionError', () => {
    const { nonce, ciphertext } = aesGcmEncrypt(key, plaintext);

    const tampered = new Uint8Array(ciphertext);
    tampered[tampered.length - 1] ^= 0xff; // Flip a byte in the tag at the end

    expect(() => aesGcmDecrypt(key, nonce, tampered)).toThrow(PQCDecryptionError);
  });

  test('wrong nonce throws PQCDecryptionError', () => {
    const { nonce, ciphertext } = aesGcmEncrypt(key, plaintext);

    const wrongNonce = new Uint8Array(nonce);
    wrongNonce[0] ^= 0xff; // Flip a byte

    expect(() => aesGcmDecrypt(key, wrongNonce, ciphertext)).toThrow(PQCDecryptionError);
  });
});
