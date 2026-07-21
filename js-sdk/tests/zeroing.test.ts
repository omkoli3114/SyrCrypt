import { zeroBytes } from '../src/client.js';

describe('BroadEncrypt JS Memory Zeroing', () => {
  test('zeroBytes overwrites Uint8Array in place with zeros', () => {
    const key = new Uint8Array([1, 2, 3, 4, 5]);
    expect(key).toEqual(new Uint8Array([1, 2, 3, 4, 5]));
    zeroBytes(key);
    expect(key).toEqual(new Uint8Array([0, 0, 0, 0, 0]));
  });

  test('zeroBytes does not throw on invalid inputs', () => {
    expect(() => zeroBytes(null as any)).not.toThrow();
    expect(() => zeroBytes(undefined as any)).not.toThrow();
  });
});
