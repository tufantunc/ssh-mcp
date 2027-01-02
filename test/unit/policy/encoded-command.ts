/** `text` as PowerShell's `-EncodedCommand` takes it: base64 of UTF-16LE. */
export const encodedCommand = (text: string): string => Buffer.from(text, 'utf16le').toString('base64');
