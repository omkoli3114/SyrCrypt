import { spawn } from 'node:child_process';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function getIpcDir() {
  return path.join(os.homedir(), '.broadencrypt');
}

function getIpcAddress() {
  if (process.platform === 'win32') {
    return { port: 27937, host: '127.0.0.1' };
  } else {
    return path.join(getIpcDir(), 'broadencrypt.sock');
  }
}

export default async function () {
  const addr = getIpcAddress();
  const alreadyRunning = await new Promise((resolve) => {
    const socket = new net.Socket();
    socket.connect(addr, () => {
      socket.destroy();
      resolve(true);
    });
    socket.on('error', () => {
      resolve(false);
    });
  });

  if (alreadyRunning) {
    console.log('\npqcd daemon is already running.');
    return;
  }

  console.log('\nSpawning pqcd daemon for Jest test run...');
  const pythonPath = process.platform === 'win32' ? 'python' : 'python3';
  const daemonPath = path.resolve(__dirname, '../../');

  // Ensure ~/.broadencrypt directory exists
  fs.mkdirSync(getIpcDir(), { recursive: true });
  const logFile = fs.openSync(path.join(getIpcDir(), 'daemon.log'), 'a');
  
  const proc = spawn(pythonPath, ['-u', '-m', 'broadencrypt.daemon.daemon'], {
    cwd: daemonPath,
    stdio: ['ignore', logFile, logFile],
    detached: true,
  });
  proc.unref();

  let success = false;
  for (let i = 0; i < 20; i++) {
    await new Promise((resolve) => setTimeout(resolve, 200));
    const responsive = await new Promise((resolve) => {
      const socket = new net.Socket();
      socket.connect(addr, () => {
        socket.destroy();
        resolve(true);
      });
      socket.on('error', () => {
        resolve(false);
      });
    });
    if (responsive) {
      success = true;
      break;
    }
  }

  if (!success) {
    throw new Error('Failed to start pqcd daemon for Jest suite.');
  }
  
  console.log('pqcd daemon started successfully.');
}
