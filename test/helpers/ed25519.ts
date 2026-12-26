import { utils } from 'ssh2';

type Options = { passphrase?: string; cipher?: string; rounds?: number };

/**
 * An ed25519 key pair from ssh2 that ssh2 can read back.
 *
 * ssh2 1.17's key generator (node_modules/ssh2/lib/keygen.js, the ed25519 case) strips
 * every leading zero byte from the public key's BIT STRING, not only the unused-bits
 * byte. A public key that itself starts with 0x00 (1 in 256) comes out 31 bytes long, and
 * `utils.parseKey` (so `new Server({ hostKeys })`) refuses it as "Malformed OpenSSH
 * private key". Measured: 67 of 20000 generated keys. Regenerate until it parses.
 */
export function ed25519KeyPair(opts: Options = {}): { private: string; public: string } {
  for (let attempt = 0; attempt < 32; attempt++) {
    const pair = utils.generateKeyPairSync('ed25519', opts as never) as { private: string; public: string };
    if (!(utils.parseKey(pair.private, opts.passphrase) instanceof Error)) return pair;
  }
  throw new Error('ssh2 produced 32 ed25519 keys in a row that it cannot parse');
}
