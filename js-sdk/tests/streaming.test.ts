import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { Client } from '../src/client.js';
import { PQCDecryptionError } from '../src/errors.js';

describe('BroadEncrypt JS SDK Streaming (v0.4)', () => {
  let tmpDir: string;
  let clientStream: Client;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'broadencrypt-js-stream-test-'));
    // Tiny streamThreshold (50 bytes) so files > 50 bytes trigger streaming
    clientStream = new Client({ streamThreshold: 50 });
  });

  afterEach(() => {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch (_err) {
      // ignore
    }
  });

  test('streaming round-trip small', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const { publicKeyPath, privateKeyPath } = await clientStream.generateKeys({ outputDir: keysDir });

    const plaintext = Buffer.from(
      'This is a test message that exceeds 50 bytes in length to trigger stream encryption on JS side.',
    );
    expect(plaintext.length).toBeGreaterThan(50);

    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedFile = path.join(tmpDir, 'output.pqc');
    await clientStream.encryptFile(inputFile, encryptedFile, publicKeyPath);

    // Verify it is Version 3 (offset 4 has value 3)
    const data = fs.readFileSync(encryptedFile);
    expect(data[4]).toBe(3);

    const decryptedFile = path.join(tmpDir, 'recovered.txt');
    await clientStream.decryptFile(encryptedFile, decryptedFile, privateKeyPath);

    expect(fs.readFileSync(decryptedFile)).toEqual(plaintext);
  });

  test('streaming empty file', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const { publicKeyPath, privateKeyPath } = await clientStream.generateKeys({ outputDir: keysDir });

    const inputFile = path.join(tmpDir, 'empty.txt');
    fs.writeFileSync(inputFile, Buffer.alloc(0));

    const encryptedFile = path.join(tmpDir, 'empty.pqc');
    await clientStream.encryptFile(inputFile, encryptedFile, publicKeyPath);

    const decryptedFile = path.join(tmpDir, 'recovered_empty.txt');
    await clientStream.decryptFile(encryptedFile, decryptedFile, privateKeyPath);

    expect(fs.readFileSync(decryptedFile).length).toBe(0);
  });

  test('streaming corrupted chunk', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const { publicKeyPath, privateKeyPath } = await clientStream.generateKeys({ outputDir: keysDir });

    const plaintext = Buffer.from(
      'Corrupted chunk test payload. Make sure it spans multiple chunks. '.repeat(5),
    );
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedFile = path.join(tmpDir, 'output.pqc');
    await clientStream.encryptFile(inputFile, encryptedFile, publicKeyPath);

    // Tamper with a byte near the end of the encrypted file
    const data = fs.readFileSync(encryptedFile);
    data[data.length - 10] ^= 0xff; // flip bits

    const tamperedFile = path.join(tmpDir, 'tampered.pqc');
    fs.writeFileSync(tamperedFile, data);

    const decryptedFile = path.join(tmpDir, 'recovered.txt');
    await expect(
      clientStream.decryptFile(tamperedFile, decryptedFile, privateKeyPath),
    ).rejects.toThrow(PQCDecryptionError);
  });

  test('streaming truncated file', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const { publicKeyPath, privateKeyPath } = await clientStream.generateKeys({ outputDir: keysDir });

    const plaintext = Buffer.from(
      'Truncation test payload. Ensure we have at least one large chunk. '.repeat(10),
    );
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedFile = path.join(tmpDir, 'output.pqc');
    await clientStream.encryptFile(inputFile, encryptedFile, publicKeyPath);

    // Truncate the file by removing the last 20 bytes
    const data = fs.readFileSync(encryptedFile);
    const truncatedData = data.subarray(0, data.length - 20);

    const truncatedFile = path.join(tmpDir, 'truncated.pqc');
    fs.writeFileSync(truncatedFile, truncatedData);

    const decryptedFile = path.join(tmpDir, 'recovered.txt');
    await expect(
      clientStream.decryptFile(truncatedFile, decryptedFile, privateKeyPath),
    ).rejects.toThrow(PQCDecryptionError);
  });
});
