import { serialize, deserialize, MAGIC, FORMAT_VERSION, MAX_KEM_CT_SIZE, HEADER_SIZE, NONCE_SIZE } from '../src/formats/pqc_file.js';
import { PQCFormatError } from '../src/errors.js';
import crypto from 'node:crypto';

describe('.pqc Format Serialization', () => {
  const kemCiphertext = crypto.randomBytes(1088);
  const nonce = crypto.randomBytes(NONCE_SIZE);
  const payload = crypto.randomBytes(64);

  test('serialize and deserialize round-trip', () => {
    const blob = serialize(kemCiphertext, nonce, payload);
    expect(blob).toBeInstanceOf(Uint8Array);

    const parsed = deserialize(blob);
    expect(parsed.version).toBe(FORMAT_VERSION);
    expect(parsed.algorithm).toBe('ML-KEM-768');
    expect(parsed.kemCiphertext).toEqual(new Uint8Array(kemCiphertext));
    expect(parsed.nonce).toEqual(new Uint8Array(nonce));
    expect(parsed.payload).toEqual(new Uint8Array(payload));
  });

  test('serialize with long algorithm name throws PQCFormatError', () => {
    expect(() => serialize(kemCiphertext, nonce, payload, 'A'.repeat(17))).toThrow(PQCFormatError);
  });

  test('serialize with invalid nonce size throws PQCFormatError', () => {
    const invalidNonce = crypto.randomBytes(NONCE_SIZE - 1);
    expect(() => serialize(kemCiphertext, invalidNonce, payload)).toThrow(PQCFormatError);
  });

  test('deserialize too small file throws PQCFormatError', () => {
    const smallBlob = new Uint8Array(HEADER_SIZE + NONCE_SIZE - 1);
    expect(() => deserialize(smallBlob)).toThrow(PQCFormatError);
  });

  test('deserialize invalid magic bytes throws PQCFormatError', () => {
    const blob = serialize(kemCiphertext, nonce, payload);
    const corrupted = new Uint8Array(blob);
    corrupted[0] = 0x00; // corrupt magic
    expect(() => deserialize(corrupted)).toThrow(PQCFormatError);
  });

  test('deserialize unsupported version throws PQCFormatError', () => {
    const blob = serialize(kemCiphertext, nonce, payload);
    const corrupted = new Uint8Array(blob);
    corrupted[4] = 99; // version 99
    expect(() => deserialize(corrupted)).toThrow(PQCFormatError);
  });

  test('deserialize truncated payload throws PQCFormatError', () => {
    const blob = serialize(kemCiphertext, nonce, payload);
    // Slice off all payload bytes
    const truncated = blob.slice(0, HEADER_SIZE + kemCiphertext.length + NONCE_SIZE);
    expect(() => deserialize(truncated)).toThrow(PQCFormatError);
  });

  // SEC-03 Regression Test
  test('deserialize with oversized kem_ct_len throws PQCFormatError', () => {
    const header = Buffer.alloc(HEADER_SIZE);
    MAGIC.copy(header, 0);
    header.writeUInt8(FORMAT_VERSION, 4);
    header.write('ML-KEM-768', 5, 'ascii');
    // Set kem_ct_len to MAX_KEM_CT_SIZE + 1
    header.writeUInt32BE(MAX_KEM_CT_SIZE + 1, 21);

    const dummyData = Buffer.concat([header, crypto.randomBytes(NONCE_SIZE), crypto.randomBytes(32)]);
    expect(() => deserialize(new Uint8Array(dummyData))).toThrow(/exceeds maximum/);
  });

  // SEC-06 Regression Test
  test('deserialize with non-ASCII algorithm name throws PQCFormatError', () => {
    const header = Buffer.alloc(HEADER_SIZE);
    MAGIC.copy(header, 0);
    header.writeUInt8(FORMAT_VERSION, 4);
    header.write('ML-KEM-768', 5, 'ascii');
    // Inject non-ascii byte at the end of the algorithm field
    header.writeUInt8(0x80, 20);
    header.writeUInt32BE(1088, 21);

    const dummyData = Buffer.concat([
      header,
      crypto.randomBytes(1088),
      crypto.randomBytes(NONCE_SIZE),
      crypto.randomBytes(32),
    ]);
    expect(() => deserialize(new Uint8Array(dummyData))).toThrow(/non-ASCII/);
  });
});
