import { sha256Hex } from '../../../core/storage/hash.js';

export const MAX_APK_BYTES = 50 * 1024 * 1024;

const END_OF_CENTRAL_DIRECTORY = 0x06054b50;
const CENTRAL_DIRECTORY_ENTRY = 0x02014b50;
const LOCAL_FILE_HEADER = 0x04034b50;
const decoder = new TextDecoder();

/** Checks only the supplied URL. It never opens the destination or performs a request. */
export function inspectLink(value) {
  try {
    const url = new URL(String(value).trim());
    if (!['http:', 'https:'].includes(url.protocol) || !url.hostname) {
      return { status: 'invalid' };
    }
    return {
      status: 'syntax-only',
      hostname: url.hostname,
      protocol: url.protocol,
      port: url.port || (url.protocol === 'https:' ? '443' : '80'),
      path: url.pathname || '/',
      secure: url.protocol === 'https:',
      hasCredentials: Boolean(url.username || url.password),
      isIpHost: /^\d{1,3}(?:\.\d{1,3}){3}$/.test(url.hostname) || url.hostname.includes(':'),
      isPunycode: url.hostname.includes('xn--'),
    };
  } catch {
    return { status: 'invalid' };
  }
}

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected bytes.');
}

function findEndOfCentralDirectory(view) {
  const lastPossible = view.byteLength - 22;
  const firstPossible = Math.max(0, lastPossible - 65_535);
  for (let offset = lastPossible; offset >= firstPossible; offset -= 1) {
    if (view.getUint32(offset, true) === END_OF_CENTRAL_DIRECTORY) return offset;
  }
  return -1;
}

function readCentralDirectory(bytes, view, endOffset) {
  const entryCount = view.getUint16(endOffset + 10, true);
  const directorySize = view.getUint32(endOffset + 12, true);
  const directoryOffset = view.getUint32(endOffset + 16, true);

  // Zip64 and empty archives are outside this deliberately small structural check.
  if (entryCount === 0 || entryCount === 0xffff
    || directorySize === 0xffffffff || directoryOffset === 0xffffffff) return null;
  if (directoryOffset > endOffset || directorySize > endOffset - directoryOffset) return null;

  const directoryEnd = directoryOffset + directorySize;
  let cursor = directoryOffset;
  let manifestLocalOffset = -1;

  for (let index = 0; index < entryCount; index += 1) {
    if (cursor + 46 > directoryEnd || view.getUint32(cursor, true) !== CENTRAL_DIRECTORY_ENTRY) {
      return null;
    }
    const nameLength = view.getUint16(cursor + 28, true);
    const extraLength = view.getUint16(cursor + 30, true);
    const commentLength = view.getUint16(cursor + 32, true);
    const nameStart = cursor + 46;
    const nameEnd = nameStart + nameLength;
    const next = nameEnd + extraLength + commentLength;
    if (next > directoryEnd) return null;

    const name = decoder.decode(bytes.subarray(nameStart, nameEnd));
    if (name === 'AndroidManifest.xml') {
      manifestLocalOffset = view.getUint32(cursor + 42, true);
    }
    cursor = next;
  }

  if (manifestLocalOffset < 0 || manifestLocalOffset >= directoryOffset
    || manifestLocalOffset + 30 > bytes.byteLength
    || view.getUint32(manifestLocalOffset, true) !== LOCAL_FILE_HEADER) return null;

  return { valid: true, entries: entryCount, hasManifest: true };
}

/**
 * Checks ZIP central-directory structure and the presence of a local manifest entry.
 * It does not decompress, execute, or interpret the APK payload.
 */
export function inspectApkBytes(input) {
  const bytes = toBytes(input);
  if (bytes.byteLength < 22) return { valid: false, entries: 0, hasManifest: false };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const endOffset = findEndOfCentralDirectory(view);
  if (endOffset < 0) return { valid: false, entries: 0, hasManifest: false };
  return readCentralDirectory(bytes, view, endOffset)
    ?? { valid: false, entries: 0, hasManifest: false };
}

/** Reads only the File object selected by the user in the browser. */
export async function inspectApkFile(file, maxBytes = MAX_APK_BYTES) {
  try {
    if (!file || typeof file.arrayBuffer !== 'function') return { status: 'read-error' };
    if (Number.isFinite(file.size) && file.size > maxBytes) return { status: 'too-large' };
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (bytes.byteLength > maxBytes) return { status: 'too-large' };
    const structure = inspectApkBytes(bytes);
    const sha256 = await sha256Hex(bytes);
    return {
      status: structure.valid ? 'structure-only' : 'invalid-structure',
      fileName: typeof file.name === 'string' && file.name ? file.name : 'selected.apk',
      size: bytes.byteLength,
      sha256,
      ...structure,
    };
  } catch {
    return { status: 'read-error' };
  }
}
