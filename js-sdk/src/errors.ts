/**
 * Base error class for all BroadEncrypt SDK errors.
 */
export class PQCError extends Error {
  constructor(message: string) {
    super(message);
    this.name = this.constructor.name;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Raised when a key file cannot be found, read, has unsafe name or has an unexpected size.
 */
export class PQCKeyError extends PQCError {
  constructor(message: string) {
    super(message);
  }
}

/**
 * Raised when a .pqc container file fails format validation.
 */
export class PQCFormatError extends PQCError {
  constructor(message: string) {
    super(message);
  }
}

/**
 * Raised when decryption fails due to an incorrect key or tampered ciphertext.
 */
export class PQCDecryptionError extends PQCError {
  constructor(message: string) {
    super(message);
  }
}

/**
 * Raised when encryption fails unexpectedly.
 */
export class PQCEncryptionError extends PQCError {
  constructor(message: string) {
    super(message);
  }
}
