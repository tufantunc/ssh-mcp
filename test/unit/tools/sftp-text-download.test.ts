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

describe('inline SFTP downloads are text, not a lossy binary transport', () => {
  it('refuses invalid UTF-8 without returning replacement characters', async () => {
    const result = await download(Buffer.from([0x61, 0xff, 0x62]));
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain('sftp-download-file');
    expect(textOf(result)).not.toContain('\ufffd');
  });

  it('refuses NUL-containing binary data even if the bytes are valid UTF-8', async () => {
    const result = await download(Buffer.from([0x61, 0x00, 0x62]));
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain('sftp-download-file');
  });

  it('preserves valid Unicode and an explicitly encoded replacement character', async () => {
    const text = 'café — £ \ufffd\n';
    const result = await download(Buffer.from(text, 'utf8'));
    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toBe(text);
  });

  it('preserves the UTF-8 BOM rather than silently stripping it', async () => {
    const text = '\ufefftext\n';
    const result = await download(Buffer.from(text, 'utf8'));
    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toBe(text);
  });
});
