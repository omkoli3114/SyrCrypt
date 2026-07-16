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
  chunkSize: number;
  encryptedDek?: Uint8Array;
}

/**
 * Serialize only the header and setup keys/nonces of a .pqc file.
 */
export function serializeHeader(
  kemCiphertext: Uint8Array,
  nonce: Uint8Array,
  chunkSize = 0,
  algorithm = 'ML-KEM-768',
  version = 3,
  encryptedDek?: Uint8Array,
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

  let header: Buffer;
  let prefix: Buffer;

  if (version === 1) {
    header = Buffer.alloc(25);
    MAGIC.copy(header, 0);
    header.writeUInt8(1, 4);
    algPadded.copy(header, 5);
    header.writeUInt32BE(kemCiphertext.length, 21);
    prefix = Buffer.concat([header, Buffer.from(kemCiphertext), Buffer.from(nonce)]);
  } else if (version === 2) {
    header = Buffer.alloc(29);
    MAGIC.copy(header, 0);
    header.writeUInt8(2, 4);
    algPadded.copy(header, 5);
    header.writeUInt32BE(kemCiphertext.length, 21);
    header.writeUInt32BE(chunkSize, 25);
    prefix = Buffer.concat([header, Buffer.from(kemCiphertext), Buffer.from(nonce)]);
  } else if (version === 3) {
    if (!encryptedDek) {
      throw new PQCFormatError('encryptedDek is required for Version 3 format');
    }
    if (encryptedDek.length !== 48) {
      throw new PQCFormatError(
        `encryptedDek must be exactly 48 bytes, got ${encryptedDek.length} bytes.`,
      );
    }
    header = Buffer.alloc(29);
    MAGIC.copy(header, 0);
    header.writeUInt8(3, 4);
    algPadded.copy(header, 5);
    header.writeUInt32BE(kemCiphertext.length, 21);
    header.writeUInt32BE(chunkSize, 25);
    prefix = Buffer.concat([
      header,
      Buffer.from(kemCiphertext),
      Buffer.from(nonce),
      Buffer.from(encryptedDek),
    ]);
  } else {
    throw new PQCFormatError(`Unsupported format version ${version}`);
  }

  return new Uint8Array(prefix);
}

export interface ParsedHeader {
  version: number;
  algorithm: string;
  kemCiphertext: Uint8Array;
  nonce: Uint8Array;
  chunkSize: number;
  headerOffset: number;
  encryptedDek: Uint8Array;
}

/**
 * Parse a .pqc header from the given data prefix.
 */
export function parseHeader(data: Uint8Array): ParsedHeader {
  const buf = Buffer.from(data);

  if (buf.length < 5) {
    throw new PQCFormatError(
      `File too small to be a valid .pqc container (${buf.length} bytes).`,
    );
  }

  const magic = buf.subarray(0, 4);
  if (!magic.equals(MAGIC)) {
    throw new PQCFormatError(
      `Invalid magic bytes: expected {MAGIC.toString('hex')}, got ${magic.toString('hex')}. Is this a .pqc file?`,
    );
  }

  const version = buf.readUInt8(4);
  if (version !== 1 && version !== 2 && version !== 3) {
    throw new PQCFormatError(
      `Unsupported .pqc format version ${version}. This SDK supports versions: [1, 2, 3].`,
    );
  }

  let headerSize = 25;
  let chunkSize = 0;
  if (version === 1) {
    headerSize = 25;
  } else {
    headerSize = 29;
  }

  if (buf.length < headerSize) {
    throw new PQCFormatError('Truncated header.');
  }

  const algPadded = buf.subarray(5, 21);
  // SEC-06: Strict ASCII decode check
  for (let i = 0; i < algPadded.length; i++) {
    const byte = algPadded[i];
    if (byte > 127) {
      throw new PQCFormatError('Algorithm field contains non-ASCII bytes. File may be corrupt or tampered.');
    }
  }

  let nullIdx = algPadded.indexOf(0);
  if (nullIdx === -1) nullIdx = algPadded.length;
  const algorithm = algPadded.subarray(0, nullIdx).toString('ascii');

  const kemCtLen = buf.readUInt32BE(21);
  // SEC-03: Upper bound kem_ct_len to prevent DoS
  if (kemCtLen > MAX_KEM_CT_SIZE) {
    throw new PQCFormatError(
      `KEM ciphertext length ${kemCtLen} B exceeds maximum allowed ${MAX_KEM_CT_SIZE} B.`,
    );
  }

  if (version === 2 || version === 3) {
    chunkSize = buf.readUInt32BE(25);
  }

  const encryptedDekLen = version === 3 ? 48 : 0;
  const expectedTotal = headerSize + kemCtLen + NONCE_SIZE + encryptedDekLen;
  if (buf.length < expectedTotal) {
    throw new PQCFormatError(
      `File is truncated: expected at least ${expectedTotal} bytes, got ${buf.length} bytes.`,
    );
  }

  let offset = headerSize;
  const kemCiphertext = new Uint8Array(buf.subarray(offset, offset + kemCtLen));
  offset += kemCtLen;

  const nonce = new Uint8Array(buf.subarray(offset, offset + NONCE_SIZE));
  offset += NONCE_SIZE;

  let encryptedDek = new Uint8Array(0);
  if (version === 3) {
    encryptedDek = new Uint8Array(buf.subarray(offset, offset + 48));
    offset += 48;
  }

  return {
    version,
    algorithm,
    kemCiphertext,
    nonce,
    chunkSize,
    headerOffset: offset,
    encryptedDek,
  };
}

/**
 * Legacy helper: Serialize encryption artifacts into Version 1 blob.
 */
export function serialize(
  kemCiphertext: Uint8Array,
  nonce: Uint8Array,
  payload: Uint8Array,
  algorithm = 'ML-KEM-768',
): Uint8Array {
  const headerAndKeys = serializeHeader(kemCiphertext, nonce, 0, algorithm, 1);
  return new Uint8Array(
    Buffer.concat([
      Buffer.from(headerAndKeys),
      Buffer.from(payload),
    ]),
  );
}

/**
 * Deserialize a .pqc binary blob.
 */
export function deserialize(data: Uint8Array): PQCContainer {
  const parsed = parseHeader(data);
  const payload = new Uint8Array(Buffer.from(data).subarray(parsed.headerOffset));

  if (parsed.version === 1 && payload.length < MIN_PAYLOAD_SIZE) {
    throw new PQCFormatError(
      `Payload section is too small (${payload.length} B < ${MIN_PAYLOAD_SIZE} B) — file may be corrupt.`,
    );
  }

  return {
    version: parsed.version,
    algorithm: parsed.algorithm,
    kemCiphertext: parsed.kemCiphertext,
    nonce: parsed.nonce,
    payload,
    chunkSize: parsed.chunkSize,
    encryptedDek: parsed.encryptedDek,
  };
}
