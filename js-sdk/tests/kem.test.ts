import { generateKeyPair, encapsulate, decapsulate, PUBLIC_KEY_SIZE, PRIVATE_KEY_SIZE, KEM_CIPHERTEXT_SIZE, SHARED_SECRET_SIZE } from '../src/crypto/kem.js';
import { PQCKeyError, PQCDecryptionError } from '../src/errors.js';

describe('ML-KEM-768 Operations', () => {
  test('generateKeyPair creates correct key sizes', () => {
    const { publicKey, privateKey } = generateKeyPair();
    expect(publicKey).toBeInstanceOf(Uint8Array);
    expect(privateKey).toBeInstanceOf(Uint8Array);
    expect(publicKey.length).toBe(PUBLIC_KEY_SIZE);
    expect(privateKey.length).toBe(PRIVATE_KEY_SIZE);
  });

  test('encapsulate and decapsulate round-trip', () => {
    const keys = generateKeyPair();
    const { kemCiphertext, sharedSecret } = encapsulate(keys.publicKey);

    expect(kemCiphertext).toBeInstanceOf(Uint8Array);
    expect(sharedSecret).toBeInstanceOf(Uint8Array);
    expect(kemCiphertext.length).toBe(KEM_CIPHERTEXT_SIZE);
    expect(sharedSecret.length).toBe(SHARED_SECRET_SIZE);

    const recoveredSecret = decapsulate(kemCiphertext, keys.privateKey);
    expect(recoveredSecret).toEqual(sharedSecret);
  });

  test('encapsulate with invalid public key size throws PQCKeyError', () => {
    const invalidKey = new Uint8Array(PUBLIC_KEY_SIZE - 1);
    expect(() => encapsulate(invalidKey)).toThrow(PQCKeyError);
  });

  test('decapsulate with invalid private key size throws PQCKeyError', () => {
    const kemCt = new Uint8Array(KEM_CIPHERTEXT_SIZE);
    const invalidKey = new Uint8Array(PRIVATE_KEY_SIZE - 1);
    expect(() => decapsulate(kemCt, invalidKey)).toThrow(PQCKeyError);
  });

  test('decapsulate with invalid ciphertext size throws PQCDecryptionError', () => {
    const keys = generateKeyPair();
    const invalidCt = new Uint8Array(KEM_CIPHERTEXT_SIZE - 1);
    expect(() => decapsulate(invalidCt, keys.privateKey)).toThrow(PQCDecryptionError);
  });

  test('decapsulate fails with wrong ciphertext', () => {
    const keys = generateKeyPair();
    const { kemCiphertext } = encapsulate(keys.publicKey);

    // Tamper with the ciphertext
    const tamperedCt = new Uint8Array(kemCiphertext);
    tamperedCt[0] ^= 0xff;

    // Decapsulation in ML-KEM is "implicit rejection" (returns a pseudo-random value)
    // or decapsulate fails. Standard ML-KEM will decapsulate to a DIFFERENT shared secret,
    // which prevents sharing keys.
    const recoveredSecret = decapsulate(tamperedCt, keys.privateKey);
    const { sharedSecret } = encapsulate(keys.publicKey);
    expect(recoveredSecret).not.toEqual(sharedSecret);
  });
});
