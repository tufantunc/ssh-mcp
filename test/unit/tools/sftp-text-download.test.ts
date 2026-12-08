import { afterEach, describe, expect, it, vi } from 'vitest';
import { SftpClient } from '../../../src/ssh/sftp.js';
import { createHarness, textOf, type Harness } from './harness.js';

let h: Harness | undefined;
afterEach(async () => {
  await h?.close();
  h = undefined;
  vi.restoreAllMocks();
});

async function download(bytes: Buffer) {
  vi.spyOn(SftpClient.prototype, 'download').mockResolvedValue(bytes);
  h = await createHarness();
  return h.client.callTool({ name: 'sftp-download', arguments: { remotePath: '/tmp/sample' } });
}

const NOTICE = (...notes: string[]) =>
  `\n\n[not plain UTF-8 text: ${notes.join('; ')}. sftp-download-file makes a byte-exact copy.]`;
const INVALID = 'bytes that are not valid UTF-8 are shown as U+FFFD';
const NUL = 'it contains NUL bytes';

describe('sftp-download says when a file is not plain UTF-8 text', () => {
  it('returns invalid UTF-8 as before, with the replacement character, and says so', async () => {
    const result = await download(Buffer.from([0x61, 0xe9, 0x62])); // Latin-1 'aéb'
    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toBe(`a\ufffdb${NOTICE(INVALID)}`);
  });

  it('returns NUL bytes as before and says so, even when the bytes are valid UTF-8', async () => {
    const result = await download(Buffer.from([0x61, 0x00, 0x62]));
    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toBe(`a\u0000b${NOTICE(NUL)}`);
  });

  it('names both when a file has both (UTF-16, for one)', async () => {
    const result = await download(Buffer.from('\ufeffhi', 'utf16le'));
    expect(result.isError).toBeFalsy();
    expect(textOf(result).endsWith(NOTICE(INVALID, NUL))).toBe(true);
  });

  it('adds nothing to valid UTF-8, an encoded replacement character included', async () => {
    const text = 'café — £ \ufffd\n';
    const result = await download(Buffer.from(text, 'utf8'));
    expect(textOf(result)).toBe(text);
  });

  it('keeps a UTF-8 byte order mark', async () => {
    const text = '\ufefftext\n';
    const result = await download(Buffer.from(text, 'utf8'));
    expect(textOf(result)).toBe(text);
  });

  it('still redacts secrets, in a file that is not plain UTF-8 too', async () => {
    const secret = 'AKIAIOSFODNN7EXAMPLE';
    const result = await download(Buffer.concat([
      Buffer.from(`\ufeffkey=${secret}\n`, 'utf8'), Buffer.from([0xe9]),
    ]));
    expect(textOf(result)).not.toContain(secret);
    expect(textOf(result)).toMatch(/^\ufeffkey=\[REDACTED:/);
    expect(textOf(result).endsWith(NOTICE(INVALID))).toBe(true);
  });

  it('audits the read as a success', async () => {
    await download(Buffer.from([0x61, 0xe9, 0x62]));
    expect(h!.auditRecords.at(-1)).toMatchObject({ command: 'sftp:download /tmp/sample', exitCode: 0 });
    expect(h!.auditRecords.at(-1)?.error).toBeUndefined();
  });
});
