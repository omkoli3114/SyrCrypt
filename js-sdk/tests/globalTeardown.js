import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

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

function getToken() {
  const tokenFile = path.join(getIpcDir(), 'token');
  if (fs.existsSync(tokenFile)) {
    return fs.readFileSync(tokenFile, 'utf8').trim();
  }
  return null;
}

export default async function () {
  console.log('\nStopping pqcd daemon...');
  const addr = getIpcAddress();
  const token = getToken();
  if (!token) return;

  await new Promise((resolve) => {
    const socket = new net.Socket();
    
    if (typeof addr === 'string') {
      socket.connect(addr, () => {
        socket.write(`${token}\n`);
      });
    } else {
      socket.connect(addr.port, addr.host, () => {
        socket.write(`${token}\n`);
      });
    }

    let authenticated = false;
    socket.on('data', (data) => {
      const resp = data.toString('utf8').trim();
      if (!authenticated && resp === 'OK') {
        authenticated = true;
        const req = {
          jsonrpc: '2.0',
          method: 'stop_daemon',
          params: {},
          id: 1
        };
        socket.write(JSON.stringify(req) + '\n');
      } else {
        socket.destroy();
        resolve();
      }
    });

    socket.on('error', () => {
      resolve();
    });
  });
  
  // Wait a small bit for daemon to exit process
  await new Promise((resolve) => setTimeout(resolve, 500));
  console.log('pqcd daemon stopped.');
}
