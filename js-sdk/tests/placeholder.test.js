/**
 * PQC Secure JS SDK — Placeholder test
 *
 * Real tests will be added when encryption is implemented.
 */

import { PQCClient, VERSION } from '../src/index.js';

describe('PQCClient (scaffold)', () => {
  test('VERSION is defined', () => {
    expect(VERSION).toBe('0.1.0');
  });

  test('PQCClient can be instantiated', () => {
    const client = new PQCClient();
    expect(client).toBeInstanceOf(PQCClient);
  });

  test('generateKeys throws not-implemented', async () => {
    const client = new PQCClient();
    await expect(client.generateKeys()).rejects.toThrow('Not implemented');
  });

  test('encryptFile throws not-implemented', async () => {
    const client = new PQCClient();
    await expect(client.encryptFile('a', 'b', 'c')).rejects.toThrow('Not implemented');
  });

  test('decryptFile throws not-implemented', async () => {
    const client = new PQCClient();
    await expect(client.decryptFile('a', 'b', 'c')).rejects.toThrow('Not implemented');
  });
});
