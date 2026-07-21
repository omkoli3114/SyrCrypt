import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { Client } from '../src/client.js';
import { PQCDecryptionError, PQCFormatError } from '../src/errors.js';

describe('BroadEncrypt JS SDK Key Rotation (v0.5)', () => {
  let tmpDir: string;
  let client: Client;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'broadencrypt-js-rotate-test-'));
    client = new Client({ streamThreshold: 100 });
  });

  afterEach(() => {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch (_err) {}
  });

  test('v3 round-trip single-block', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const { publicKeyPath, privateKeyPath } = await client.generateKeys({ outputDir: keysDir, name: 'alice' });

    const plaintext = Buffer.from('This is a JS Version 3 single-block test payload.');
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedFile = path.join(tmpDir, 'output.pqc');
    await client.encryptFile(inputFile, encryptedFile, publicKeyPath);

    // Verify it is Version 3 (offset 4 has value 3)
    const data = fs.readFileSync(encryptedFile);
    expect(data[4]).toBe(3);

    const decryptedFile = path.join(tmpDir, 'recovered.txt');
    await client.decryptFile(encryptedFile, decryptedFile, privateKeyPath);

    expect(fs.readFileSync(decryptedFile)).toEqual(plaintext);
  });

  test('v3 round-trip streaming', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const { publicKeyPath, privateKeyPath } = await client.generateKeys({ outputDir: keysDir, name: 'alice' });

    const plaintext = Buffer.from('Streaming JS Version 3 payload. '.repeat(10));
    expect(plaintext.length).toBeGreaterThan(100);

    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedFile = path.join(tmpDir, 'output.pqc');
    await client.encryptFile(inputFile, encryptedFile, publicKeyPath);

    // Verify it is Version 3
    const data = fs.readFileSync(encryptedFile);
    expect(data[4]).toBe(3);

    const decryptedFile = path.join(tmpDir, 'recovered.txt');
    await client.decryptFile(encryptedFile, decryptedFile, privateKeyPath);

    expect(fs.readFileSync(decryptedFile)).toEqual(plaintext);
  });

  test('key rotation single-block', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const aliceKeys = await client.generateKeys({ outputDir: keysDir, name: 'alice' });
    const bobKeys = await client.generateKeys({ outputDir: keysDir, name: 'bob' });

    const plaintext = Buffer.from('Symmetric Key Rotation Test Payload for Single Block Mode in JS.');
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedAlice = path.join(tmpDir, 'output_alice.pqc');
    await client.encryptFile(inputFile, encryptedAlice, aliceKeys.publicKeyPath);

    const rotatedBob = path.join(tmpDir, 'output_bob.pqc');
    await client.rotateKey(encryptedAlice, rotatedBob, aliceKeys.privateKeyPath, bobKeys.publicKeyPath);

    // Bob can decrypt
    const decBob = path.join(tmpDir, 'decrypted_bob.txt');
    await client.decryptFile(rotatedBob, decBob, bobKeys.privateKeyPath);
    expect(fs.readFileSync(decBob)).toEqual(plaintext);

    // Alice can no longer decrypt
    const decAlice = path.join(tmpDir, 'decrypted_alice.txt');
    await expect(
      client.decryptFile(rotatedBob, decAlice, aliceKeys.privateKeyPath),
    ).rejects.toThrow(PQCDecryptionError);
  });

  test('key rotation streaming', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const aliceKeys = await client.generateKeys({ outputDir: keysDir, name: 'alice' });
    const bobKeys = await client.generateKeys({ outputDir: keysDir, name: 'bob' });

    const plaintext = Buffer.from('Symmetric Key Rotation Test Payload for Streaming Mode in JS. '.repeat(10));
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedAlice = path.join(tmpDir, 'output_alice.pqc');
    await client.encryptFile(inputFile, encryptedAlice, aliceKeys.publicKeyPath);

    const rotatedBob = path.join(tmpDir, 'output_bob.pqc');
    await client.rotateKey(encryptedAlice, rotatedBob, aliceKeys.privateKeyPath, bobKeys.publicKeyPath);

    // Bob can decrypt
    const decBob = path.join(tmpDir, 'decrypted_bob.txt');
    await client.decryptFile(rotatedBob, decBob, bobKeys.privateKeyPath);
    expect(fs.readFileSync(decBob)).toEqual(plaintext);

    // Alice can no longer decrypt
    const decAlice = path.join(tmpDir, 'decrypted_alice.txt');
    await expect(
      client.decryptFile(rotatedBob, decAlice, aliceKeys.privateKeyPath),
    ).rejects.toThrow(PQCDecryptionError);
  });

  test('rotation replaces only header not payload data', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    const aliceKeys = await client.generateKeys({ outputDir: keysDir, name: 'alice' });
    const bobKeys = await client.generateKeys({ outputDir: keysDir, name: 'bob' });

    const plaintext = Buffer.from('Payload verification in JS.');
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, plaintext);

    const encryptedAlice = path.join(tmpDir, 'output_alice.pqc');
    await client.encryptFile(inputFile, encryptedAlice, aliceKeys.publicKeyPath);

    const rotatedBob = path.join(tmpDir, 'output_bob.pqc');
    await client.rotateKey(encryptedAlice, rotatedBob, aliceKeys.privateKeyPath, bobKeys.publicKeyPath);

    // Header size for V3 is 1177 bytes.
    const dataOrig = fs.readFileSync(encryptedAlice).subarray(1177);
    const dataRot = fs.readFileSync(rotatedBob).subarray(1177);

    expect(dataOrig.equals(dataRot)).toBe(true);
  });
});
