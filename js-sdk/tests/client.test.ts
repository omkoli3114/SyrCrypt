import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { Client } from '../src/client.js';
import { PQCKeyError, PQCDecryptionError, PQCFormatError, PQCEncryptionError } from '../src/errors.js';
import crypto from 'node:crypto';

describe('BroadEncrypt Client End-to-End integration', () => {
  let tmpDir: string;
  let client: Client;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'broadencrypt-test-'));
    client = new Client();
  });

  afterEach(() => {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch (_err) {
      // ignore cleanup errors
    }
  });

  describe('Key Generation', () => {
    test('creates two files with default name', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath, privateKeyPath } = await client.generateKeys({ outputDir: keysDir });

      expect(fs.existsSync(publicKeyPath)).toBe(true);
      expect(fs.existsSync(privateKeyPath)).toBe(true);
      expect(path.basename(publicKeyPath)).toBe('key_public.key');
      expect(path.basename(privateKeyPath)).toBe('key_private.key');
    });

    test('creates keys with custom name', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath, privateKeyPath } = await client.generateKeys({
        outputDir: keysDir,
        name: 'alice',
      });

      expect(path.basename(publicKeyPath)).toBe('alice_public.key');
      expect(path.basename(privateKeyPath)).toBe('alice_private.key');
    });

    test('creates output directory if it does not exist', async () => {
      const nested = path.join(tmpDir, 'a', 'b', 'c');
      expect(fs.existsSync(nested)).toBe(false);

      await client.generateKeys({ outputDir: nested });
      expect(fs.existsSync(nested)).toBe(true);
    });
  });

  describe('Encryption and Decryption E2E', () => {
    test('round-trip text file', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath, privateKeyPath } = await client.generateKeys({ outputDir: keysDir });

      const plaintextPath = path.join(tmpDir, 'input.txt');
      const sampleText = 'Hello, Post-Quantum World! '.repeat(100);
      fs.writeFileSync(plaintextPath, sampleText);

      const encryptedPath = path.join(tmpDir, 'out.pqc');
      const decryptedPath = path.join(tmpDir, 'recovered.txt');

      await client.encryptFile(plaintextPath, encryptedPath, publicKeyPath);
      expect(fs.existsSync(encryptedPath)).toBe(true);

      // Verify it starts with magic bytes
      const fileBytes = fs.readFileSync(encryptedPath);
      expect(fileBytes.subarray(0, 4).toString('ascii')).toBe('PQC\x01');

      await client.decryptFile(encryptedPath, decryptedPath, privateKeyPath);
      expect(fs.existsSync(decryptedPath)).toBe(true);

      const recoveredText = fs.readFileSync(decryptedPath, 'utf8');
      expect(recoveredText).toBe(sampleText);
    });

    test('round-trip binary file', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath, privateKeyPath } = await client.generateKeys({ outputDir: keysDir });

      const plaintextPath = path.join(tmpDir, 'data.bin');
      const sampleBinary = crypto.randomBytes(1024 * 512); // 512 KB
      fs.writeFileSync(plaintextPath, sampleBinary);

      const encryptedPath = path.join(tmpDir, 'data.pqc');
      const decryptedPath = path.join(tmpDir, 'data_recovered.bin');

      await client.encryptFile(plaintextPath, encryptedPath, publicKeyPath);
      await client.decryptFile(encryptedPath, decryptedPath, privateKeyPath);

      const recoveredBinary = fs.readFileSync(decryptedPath);
      expect(recoveredBinary).toEqual(sampleBinary);
    });

    test('missing input file throws error', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath } = await client.generateKeys({ outputDir: keysDir });

      const nonExistent = path.join(tmpDir, 'no_such_file.txt');
      const encrypted = path.join(tmpDir, 'out.pqc');

      await expect(client.encryptFile(nonExistent, encrypted, publicKeyPath)).rejects.toThrow(
        /not found/,
      );
    });

    test('missing public key throws PQCKeyError', async () => {
      const plaintextPath = path.join(tmpDir, 'input.txt');
      fs.writeFileSync(plaintextPath, 'test');

      const nonExistentKey = path.join(tmpDir, 'no_such_key.key');
      const encrypted = path.join(tmpDir, 'out.pqc');

      await expect(client.encryptFile(plaintextPath, encrypted, nonExistentKey)).rejects.toThrow(
        PQCKeyError,
      );
    });

    test('wrong private key throws PQCDecryptionError', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath } = await client.generateKeys({ outputDir: keysDir, name: 'bob' });

      // Generate a second unrelated keypair
      const wrongKeysDir = path.join(tmpDir, 'wrong_keys');
      const { privateKeyPath: wrongPrivPath } = await client.generateKeys({
        outputDir: wrongKeysDir,
        name: 'alice',
      });

      const plaintextPath = path.join(tmpDir, 'input.txt');
      fs.writeFileSync(plaintextPath, 'secret message');

      const encryptedPath = path.join(tmpDir, 'out.pqc');
      const decryptedPath = path.join(tmpDir, 'recovered.txt');

      await client.encryptFile(plaintextPath, encryptedPath, publicKeyPath);

      await expect(
        client.decryptFile(encryptedPath, decryptedPath, wrongPrivPath),
      ).rejects.toThrow(PQCDecryptionError);
    });

    test('corrupted pqc file throws PQCDecryptionError', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath, privateKeyPath } = await client.generateKeys({ outputDir: keysDir });

      const plaintextPath = path.join(tmpDir, 'input.txt');
      fs.writeFileSync(plaintextPath, 'highly confidential data');

      const encryptedPath = path.join(tmpDir, 'out.pqc');
      const decryptedPath = path.join(tmpDir, 'recovered.txt');

      await client.encryptFile(plaintextPath, encryptedPath, publicKeyPath);

      // Tamper with the encrypted file payload bytes
      const fileBytes = fs.readFileSync(encryptedPath);
      fileBytes[fileBytes.length - 1] ^= 0xff; // flip last byte (GCM auth tag)
      fs.writeFileSync(encryptedPath, fileBytes);

      await expect(
        client.decryptFile(encryptedPath, decryptedPath, privateKeyPath),
      ).rejects.toThrow(PQCDecryptionError);
    });

    test('non pqc file throws PQCFormatError', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { privateKeyPath } = await client.generateKeys({ outputDir: keysDir });

      const fakePqcPath = path.join(tmpDir, 'fake.pqc');
      fs.writeFileSync(fakePqcPath, 'this is some plain old text, not pqc magic');

      const decryptedPath = path.join(tmpDir, 'recovered.txt');

      await expect(
        client.decryptFile(fakePqcPath, decryptedPath, privateKeyPath),
      ).rejects.toThrow(PQCFormatError);
    });

    test('file size exceeding maxFileSize throws PQCEncryptionError on encrypt', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath } = await client.generateKeys({ outputDir: keysDir });

      const plaintextPath = path.join(tmpDir, 'input.txt');
      fs.writeFileSync(plaintextPath, 'some sample text');

      const encryptedPath = path.join(tmpDir, 'out.pqc');

      // Create a client with a very small maxFileSize limit (e.g. 5 bytes)
      const limitedClient = new Client({ maxFileSize: 5 });

      await expect(
        limitedClient.encryptFile(plaintextPath, encryptedPath, publicKeyPath),
      ).rejects.toThrow(PQCEncryptionError);
    });

    test('file size exceeding maxFileSize throws PQCEncryptionError on decrypt', async () => {
      const keysDir = path.join(tmpDir, 'keys');
      const { publicKeyPath, privateKeyPath } = await client.generateKeys({ outputDir: keysDir });

      const plaintextPath = path.join(tmpDir, 'input.txt');
      fs.writeFileSync(plaintextPath, 'some sample text');

      const encryptedPath = path.join(tmpDir, 'out.pqc');
      const decryptedPath = path.join(tmpDir, 'recovered.txt');

      await client.encryptFile(plaintextPath, encryptedPath, publicKeyPath);

      // Create a client with small limit
      const limitedClient = new Client({ maxFileSize: 5 });

      await expect(
        limitedClient.decryptFile(encryptedPath, decryptedPath, privateKeyPath),
      ).rejects.toThrow(PQCEncryptionError);
    });
  });
});
