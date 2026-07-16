import { Client } from '../dist/index.js';
import process from 'node:process';

const [, , command, ...args] = process.argv;

async function main() {
  const client = new Client();
  if (command === 'genkey') {
    const [outputDir, name] = args;
    if (!outputDir || !name) {
      console.error('Usage: genkey <outputDir> <name>');
      process.exit(1);
    }
    const result = await client.generateKeys({ outputDir, name });
    console.log(JSON.stringify(result));
  } else if (command === 'encrypt') {
    const [inputFile, outputFile, publicKeyPath] = args;
    if (!inputFile || !outputFile || !publicKeyPath) {
      console.error('Usage: encrypt <inputFile> <outputFile> <publicKeyPath>');
      process.exit(1);
    }
    const result = await client.encryptFile(inputFile, outputFile, publicKeyPath);
    console.log(result);
  } else if (command === 'decrypt') {
    const [inputFile, outputFile, privateKeyPath] = args;
    if (!inputFile || !outputFile || !privateKeyPath) {
      console.error('Usage: decrypt <inputFile> <outputFile> <privateKeyPath>');
      process.exit(1);
    }
    const result = await client.decryptFile(inputFile, outputFile, privateKeyPath);
    console.log(result);
  } else if (command === 'rotate') {
    const [inputFile, outputFile, oldPrivateKeyPath, newPublicKeyPath] = args;
    if (!inputFile || !outputFile || !oldPrivateKeyPath || !newPublicKeyPath) {
      console.error('Usage: rotate <inputFile> <outputFile> <oldPrivateKeyPath> <newPublicKeyPath>');
      process.exit(1);
    }
    const result = await client.rotateKey(inputFile, outputFile, oldPrivateKeyPath, newPublicKeyPath);
    console.log(result);
  } else {
    console.error(`Unknown command: ${command}`);
    process.exit(1);
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
