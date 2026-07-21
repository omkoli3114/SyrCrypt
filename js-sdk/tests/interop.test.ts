import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execSync, spawnSync } from 'node:child_process';
import { Client } from '../src/client.js';

// Resolve python CLI command prefix
let pythonCmdPrefix: string[] = [];
try {
  execSync('pqc --version', { stdio: 'ignore' });
  pythonCmdPrefix = ['pqc'];
} catch (_err) {
  try {
    execSync('python -m broadencrypt.cli.main --version', { stdio: 'ignore' });
    pythonCmdPrefix = ['python', '-m', 'broadencrypt.cli.main'];
  } catch (_err2) {
    try {
      execSync('python3 -m broadencrypt.cli.main --version', { stdio: 'ignore' });
      pythonCmdPrefix = ['python3', '-m', 'broadencrypt.cli.main'];
    } catch (_err3) {
      // not available
    }
  }
}

const hasPythonCLI = pythonCmdPrefix.length > 0;
const describeInterop = hasPythonCLI ? describe : describe.skip;

if (!hasPythonCLI) {
  console.warn('Python PQC CLI not found. Skipping JavaScript-driven interop tests.');
}

describeInterop('Cross-Language Interoperability (JS <-> Python)', () => {
  let tmpDir: string;
  let client: Client;
  const samplePlaintext = Buffer.from(
    'This is a cross-language interop test payload from the JS side! 9876543210',
  );

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'broadencrypt-js-interop-'));
    client = new Client();
  });

  afterEach(() => {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch (_err) {
      // ignore
    }
  });

  function runPythonCLI(args: string[]): string {
    const cmd = pythonCmdPrefix[0];
    const fullArgs = [...pythonCmdPrefix.slice(1), ...args];
    const res = spawnSync(cmd, fullArgs, {
      encoding: 'utf-8',
      env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
    });
    if (res.status !== 0) {
      throw new Error(`Python CLI failed with exit code ${res.status}: ${res.stderr || res.stdout}`);
    }
    return res.stdout;
  }

  test('JS encrypt -> Python decrypt', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    fs.mkdirSync(keysDir, { recursive: true });

    // 1. Generate keys in JS
    const { publicKeyPath, privateKeyPath } = await client.generateKeys({
      outputDir: keysDir,
      name: 'js',
    });

    // 2. Encrypt sample file in JS
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, samplePlaintext);

    const encryptedFile = path.join(tmpDir, 'js_encrypted.pqc');
    await client.encryptFile(inputFile, encryptedFile, publicKeyPath);

    // 3. Decrypt sample file using Python CLI
    const decryptedFile = path.join(tmpDir, 'py_decrypted.txt');
    runPythonCLI([
      'decrypt',
      encryptedFile,
      decryptedFile,
      privateKeyPath,
    ]);

    // 4. Verify match
    expect(fs.existsSync(decryptedFile)).toBe(true);
    expect(fs.readFileSync(decryptedFile)).toEqual(samplePlaintext);
  });

  test('JS encrypt -> Python decrypt streaming', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    fs.mkdirSync(keysDir, { recursive: true });

    const { publicKeyPath, privateKeyPath } = await client.generateKeys({
      outputDir: keysDir,
      name: 'js',
    });

    // Generate ~12MB payload
    const streamingPayload = Buffer.from('JS streaming check. '.repeat(600000));
    expect(streamingPayload.length).toBeGreaterThan(10 * 1024 * 1024);

    const inputFile = path.join(tmpDir, 'large_input.txt');
    fs.writeFileSync(inputFile, streamingPayload);

    const encryptedFile = path.join(tmpDir, 'js_encrypted_stream.pqc');
    await client.encryptFile(inputFile, encryptedFile, publicKeyPath);

    // Verify Version 3
    const data = fs.readFileSync(encryptedFile);
    expect(data[4]).toBe(3);

    const decryptedFile = path.join(tmpDir, 'py_decrypted_stream.txt');
    runPythonCLI([
      'decrypt',
      encryptedFile,
      decryptedFile,
      privateKeyPath,
    ]);

    expect(fs.existsSync(decryptedFile)).toBe(true);
    expect(fs.readFileSync(decryptedFile).equals(streamingPayload)).toBe(true);
  });

  test('Python encrypt -> JS decrypt', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    fs.mkdirSync(keysDir, { recursive: true });

    // 1. Generate keys using Python CLI
    runPythonCLI([
      'genkey',
      '--output-dir',
      keysDir,
      '--name',
      'py',
    ]);
    const publicKeyPath = path.join(keysDir, 'py_public.key');
    const privateKeyPath = path.join(keysDir, 'py_private.key');

    expect(fs.existsSync(publicKeyPath)).toBe(true);
    expect(fs.existsSync(privateKeyPath)).toBe(true);

    // 2. Encrypt sample file using Python CLI
    const inputFile = path.join(tmpDir, 'input.txt');
    fs.writeFileSync(inputFile, samplePlaintext);

    const encryptedFile = path.join(tmpDir, 'py_encrypted.pqc');
    runPythonCLI([
      'encrypt',
      inputFile,
      encryptedFile,
      publicKeyPath,
    ]);

    expect(fs.existsSync(encryptedFile)).toBe(true);

    // 3. Decrypt sample file in JS
    const decryptedFile = path.join(tmpDir, 'js_decrypted.txt');
    await client.decryptFile(encryptedFile, decryptedFile, privateKeyPath);

    // 4. Verify match
    expect(fs.existsSync(decryptedFile)).toBe(true);
    expect(fs.readFileSync(decryptedFile)).toEqual(samplePlaintext);
  });

  test('Python encrypt -> JS decrypt streaming', async () => {
    const keysDir = path.join(tmpDir, 'keys');
    fs.mkdirSync(keysDir, { recursive: true });

    runPythonCLI([
      'genkey',
      '--output-dir',
      keysDir,
      '--name',
      'py',
    ]);
    const publicKeyPath = path.join(keysDir, 'py_public.key');
    const privateKeyPath = path.join(keysDir, 'py_private.key');

    // Generate ~12MB payload
    const streamingPayload = Buffer.from('Python streaming check. '.repeat(500000));
    expect(streamingPayload.length).toBeGreaterThan(10 * 1024 * 1024);

    const inputFile = path.join(tmpDir, 'large_input.txt');
    fs.writeFileSync(inputFile, streamingPayload);

    const encryptedFile = path.join(tmpDir, 'py_encrypted_stream.pqc');
    runPythonCLI([
      'encrypt',
      inputFile,
      encryptedFile,
      publicKeyPath,
    ]);

    expect(fs.existsSync(encryptedFile)).toBe(true);
    const data = fs.readFileSync(encryptedFile);
    expect(data[4]).toBe(3);

    const decryptedFile = path.join(tmpDir, 'js_decrypted_stream.txt');
    await client.decryptFile(encryptedFile, decryptedFile, privateKeyPath);

    expect(fs.existsSync(decryptedFile)).toBe(true);
    expect(fs.readFileSync(decryptedFile).equals(streamingPayload)).toBe(true);
  });
});
