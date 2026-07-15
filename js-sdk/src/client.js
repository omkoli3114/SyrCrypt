/**
 * PQC Secure JavaScript SDK — PQCClient (Scaffold)
 *
 * ⚠️  Encryption is NOT yet implemented.
 *     This class defines the future public API surface.
 *
 * Planned API (mirrors the Python SDK):
 *
 *   const client = new PQCClient();
 *   await client.generateKeys({ outputDir: './keys', name: 'alice' });
 *   await client.encryptFile('input.txt', 'output.pqc', 'keys/alice_public.key');
 *   await client.decryptFile('output.pqc', 'recovered.txt', 'keys/alice_private.key');
 */

export class PQCClient {
  constructor() {
    // Future: accept options (algorithm override, logging level, etc.)
  }

  /**
   * Generate an ML-KEM-768 keypair and save to disk.
   *
   * @param {object} options
   * @param {string} [options.outputDir='.'] - Directory to write key files into.
   * @param {string} [options.name='key']    - Base name for key files.
   * @returns {Promise<{ publicKeyPath: string, privateKeyPath: string }>}
   */
  async generateKeys({ outputDir = '.', name = 'key' } = {}) {
    throw new Error('Not implemented yet — see the Python SDK for a working implementation.');
  }

  /**
   * Encrypt a file using a recipient's public key.
   *
   * @param {string} inputPath      - Path to the plaintext file.
   * @param {string} outputPath     - Destination path for the .pqc container.
   * @param {string} publicKeyPath  - Path to the recipient's public key.
   * @returns {Promise<string>}     - Resolved output path.
   */
  async encryptFile(inputPath, outputPath, publicKeyPath) {
    throw new Error('Not implemented yet — see the Python SDK for a working implementation.');
  }

  /**
   * Decrypt a .pqc file using a private key.
   *
   * @param {string} inputPath      - Path to the .pqc encrypted file.
   * @param {string} outputPath     - Destination path for the decrypted output.
   * @param {string} privateKeyPath - Path to the recipient's private key.
   * @returns {Promise<string>}     - Resolved output path.
   */
  async decryptFile(inputPath, outputPath, privateKeyPath) {
    throw new Error('Not implemented yet — see the Python SDK for a working implementation.');
  }
}
