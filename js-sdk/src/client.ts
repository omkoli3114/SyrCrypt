import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import { PQCError, PQCKeyError, PQCFormatError, PQCDecryptionError, PQCEncryptionError } from './errors.js';

function getIpcDir(): string {
  return path.join(os.homedir(), '.broadencrypt');
}

function getToken(): string {
  const tokenFile = path.join(getIpcDir(), 'token');
  if (fs.existsSync(tokenFile)) {
    return fs.readFileSync(tokenFile, 'utf8').trim();
  }
  throw new Error('Session token file not found. Is the BroadEncrypt daemon (pqcd) running?');
}

function getIpcAddress(): string | { port: number; host: string } {
  if (process.platform === 'win32') {
    return { port: 27937, host: '127.0.0.1' };
  } else {
    return path.join(getIpcDir(), 'broadencrypt.sock');
  }
}

function sendRequest(method: string, params: any): Promise<any> {
  return new Promise((resolve, reject) => {
    let token: string;
    try {
      token = getToken();
    } catch (err: any) {
      return reject(new PQCError(err.message));
    }

    const addr = getIpcAddress();
    const client = new net.Socket();

    let authenticated = false;
    let buffer = '';

    const connectArgs = typeof addr === 'string' ? [addr] : [addr.port, addr.host];

    client.connect(connectArgs[0] as any, connectArgs[1] as any, () => {
      client.write(`${token}\n`);
    });

    client.on('data', (data) => {
      buffer += data.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';

      for (const line of lines) {
        if (!line.trim()) continue;
        if (!authenticated) {
          if (line.trim() === 'OK') {
            authenticated = true;
            const req = {
              jsonrpc: '2.0',
              method,
              params,
              id: 1,
            };
            client.write(JSON.stringify(req) + '\n');
          } else {
            client.destroy();
            reject(new PQCError(`Daemon rejected connection: ${line}`));
          }
        } else {
          client.destroy();
          try {
            const resp = JSON.parse(line);
            if (resp.error) {
              const err = resp.error;
              const excType = err.type;
              const msg = err.message;
              if (excType === 'PQCKeyError') {
                reject(new PQCKeyError(msg));
              } else if (excType === 'PQCFormatError') {
                reject(new PQCFormatError(msg));
              } else if (excType === 'PQCDecryptionError') {
                reject(new PQCDecryptionError(msg));
              } else if (excType === 'PQCEncryptionError') {
                reject(new PQCEncryptionError(msg));
              } else {
                reject(new PQCError(`Daemon error: ${msg} (Code: ${err.code})`));
              }
            } else {
              resolve(resp.result);
            }
          } catch (e: any) {
            reject(new PQCError(`Failed to parse daemon response: ${e.message}`));
          }
        }
      }
    });

    client.on('error', (err) => {
      reject(new PQCError(`Connection to daemon failed: ${err.message}`));
    });
  });
}

export function zeroBytes(data: Uint8Array): void {
  // SEC-02: Overwrite key memory with zeros before garbage collection
  try {
    data.fill(0);
  } catch (_err) {
    // best-effort mitigation
  }
}

export interface ClientOptions {
  keyName?: string;
  maxFileSize?: number;
  streamThreshold?: number;
}

export const MAX_FILE_SIZE = 512 * 1024 * 1024; // 512 MB

export class Client {
  private keyName: string;
  private maxFileSize: number;
  private streamThreshold?: number;

  constructor(options: ClientOptions = {}) {
    this.keyName = options.keyName || 'key';
    this.maxFileSize = options.maxFileSize || MAX_FILE_SIZE;
    this.streamThreshold = options.streamThreshold;
  }

  async generateKeys(
    options: { outputDir?: string; name?: string } = {},
  ): Promise<{ publicKeyPath: string; privateKeyPath: string }> {
    const outputDir = path.resolve(options.outputDir || '.');
    const name = options.name || this.keyName;
    const res = await sendRequest('generate_keys', { output_dir: outputDir, name });
    return {
      publicKeyPath: res.public_key_path,
      privateKeyPath: res.private_key_path,
    };
  }

  async encryptFile(
    inputPath: string,
    outputPath: string,
    publicKeyPath: string,
  ): Promise<string> {
    return await sendRequest('encrypt_file', {
      input_path: path.resolve(inputPath),
      output_path: path.resolve(outputPath),
      public_key_path: path.resolve(publicKeyPath),
      max_file_size: this.maxFileSize,
      stream_threshold: this.streamThreshold,
    });
  }

  async decryptFile(
    inputPath: string,
    outputPath: string,
    privateKeyPath: string,
  ): Promise<string> {
    return await sendRequest('decrypt_file', {
      input_path: path.resolve(inputPath),
      output_path: path.resolve(outputPath),
      private_key_path: path.resolve(privateKeyPath),
      max_file_size: this.maxFileSize,
    });
  }

  async rotateKey(
    inputPath: string,
    outputPath: string,
    oldPrivateKeyPath: string,
    newPublicKeyPath: string,
  ): Promise<string> {
    return await sendRequest('rotate_key', {
      input_path: path.resolve(inputPath),
      output_path: path.resolve(outputPath),
      old_private_key_path: path.resolve(oldPrivateKeyPath),
      new_public_key_path: path.resolve(newPublicKeyPath),
    });
  }
}
