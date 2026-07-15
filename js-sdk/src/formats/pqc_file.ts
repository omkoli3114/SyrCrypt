import { PQCFormatError } from '../errors.js';

export const MAGIC = Buffer.from('PQC\x01');
export const FORMAT_VERSION = 1;
export const ALGORITHM_FIELD_SIZE = 16;
export const NONCE_SIZE = 12;
export const HEADER_SIZE = 25; // 4 (magic) + 1 (version) + 16 (algorithm) + 4 (kem_ct_len)
export const MAX_KEM_CT_SIZE = 4096;
export const MIN_PAYLOAD_SIZE = 16; // AES-GCM auth tag size

export interface PQCContainer {
  version: number;
  algorithm: string;
  kemCiphertext: Uint8Array;
  nonce: Uint8Array;
  payload: Uint8Array;
}

/**
 * Serialize encryption artifacts into a .pqc binary blob.
 *
 * @param {Uint8Array} kemCiphertext - The KEM ciphertext.
 * @param {Uint8Array} nonce - The AES-GCM nonce.
 * @param {Uint8Array} payload - The AES-GCM ciphertext + auth tag.
 * @param {string} [algorithm="ML-KEM-768"] - The algorithm name.
 * @returns {Uint8Array} The complete serialized binary blob.
 * @throws {PQCFormatError} If algorithm name is too long or nonce is invalid length.
 */
export function serialize(
  kemCiphertext: Uint8Array,
  nonce: Uint8Array,
  payload: Uint8Array,
  algorithm = 'ML-KEM-768',
): Uint8Array {
  const algBytes = Buffer.from(algorithm, 'ascii');
  if (algBytes.length > ALGORITHM_FIELD_SIZE) {
    throw new PQCFormatError(
      `Algorithm name '${algorithm}' exceeds ${ALGORITHM_FIELD_SIZE} bytes.`,
    );
  }

  if (nonce.length !== NONCE_SIZE) {
    throw new PQCFormatError(`Nonce must be ${NONCE_SIZE} bytes, got ${nonce.length} bytes.`);
  }

  const algPadded = Buffer.alloc(ALGORITHM_FIELD_SIZE, 0);
  algBytes.copy(algPadded);

  const header = Buffer.alloc(HEADER_SIZE);
  MAGIC.copy(header, 0);
  header.writeUInt8(FORMAT_VERSION, 4);
  algPadded.copy(header, 5);
  header.writeUInt32BE(kemCiphertext.length, 21);

  return new Uint8Array(
    Buffer.concat([
      header,
      Buffer.from(kemCiphertext),
      Buffer.from(nonce),
      Buffer.from(payload),
    ]),
  );
}

/**
 * Deserialize a .pqc binary blob into its components.
 *
 * @param {Uint8Array} data - The raw bytes of the .pqc file.
 * @returns {PQCContainer} The parsed container.
 * @throws {PQCFormatError} On validation failures (bad magic, version, size limits, non-ASCII algs).
 */
export function deserialize(data: Uint8Array): PQCContainer {
  const buf = Buffer.from(data);

  if (buf.length < HEADER_SIZE + NONCE_SIZE) {
    throw new PQCFormatError(
      `File too small to be a valid .pqc container (${buf.length} bytes).`,
    );
  }

  const magic = buf.subarray(0, 4);
  if (!magic.equals(MAGIC)) {
    throw new PQCFormatError(
      `Invalid magic bytes: expected ${MAGIC.toString('hex')}, got ${magic.toString('hex')}. Is this a .pqc file?`,
    );
  }

  const version = buf.readUInt8(4);
  if (version !== FORMAT_VERSION) {
    throw new PQCFormatError(
      `Unsupported .pqc format version ${version}. This SDK supports versions: [${FORMAT_VERSION}].`,
    );
  }

  const algPadded = buf.subarray(5, 21);
  // SEC-06: Strict ASCII decode check (prevent algorithm confusion / non-ASCII bytes)
  for (let i = 0; i < algPadded.length; i++) {
    const byte = algPadded[i];
    if (byte > 127) {
      throw new PQCFormatError('Algorithm field contains non-ASCII bytes. File may be corrupt or tampered.');
    }
  }

  // Find the first null byte to truncate padding
  let nullIdx = algPadded.indexOf(0);
  if (nullIdx === -1) nullIdx = algPadded.length;
  const algorithm = algPadded.subarray(0, nullIdx).toString('ascii');

  const kemCtLen = buf.readUInt32BE(21);
  // SEC-03: Upper bound kem_ct_len to prevent DoS via memory exhaustion
  if (kemCtLen > MAX_KEM_CT_SIZE) {
    throw new PQCFormatError(
      `KEM ciphertext length ${kemCtLen} B exceeds maximum allowed ${MAX_KEM_CT_SIZE} B — possible malformed or malicious file.`,
    );
  }

  const expectedTotal = HEADER_SIZE + kemCtLen + NONCE_SIZE;
  if (buf.length < expectedTotal) {
    throw new PQCFormatError(
      `File is truncated: expected at least ${expectedTotal} bytes, got ${buf.length} bytes.`,
    );
  }

  let offset = HEADER_SIZE;
  const kemCiphertext = new Uint8Array(buf.subarray(offset, offset + kemCtLen));
  offset += kemCtLen;

  const nonce = new Uint8Array(buf.subarray(offset, offset + NONCE_SIZE));
  offset += NONCE_SIZE;

  const payload = new Uint8Array(buf.subarray(offset));
  if (payload.length < MIN_PAYLOAD_SIZE) {
    throw new PQCFormatError(
      `Payload section is too small (${payload.length} B < ${MIN_PAYLOAD_SIZE} B) — file may be corrupt.`,
    );
  }

  return {
    version,
    algorithm,
    kemCiphertext,
    nonce,
    payload,
  };
}
