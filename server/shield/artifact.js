const END_OF_CENTRAL_DIRECTORY = 0x06054b50;
const CENTRAL_DIRECTORY_ENTRY = 0x02014b50;
const LOCAL_FILE_HEADER = 0x04034b50;
const decoder = new TextDecoder();

export function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new TypeError('Expected bytes.');
}

export async function sha256Hex(input) {
  if (!globalThis.crypto?.subtle) throw new Error('Web Crypto SHA-256 is unavailable.');
  const digest = await globalThis.crypto.subtle.digest('SHA-256', toBytes(input));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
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
  if (entryCount === 0 || entryCount === 0xffff || directorySize === 0xffffffff || directoryOffset === 0xffffffff) return null;
  if (directoryOffset > endOffset || directorySize > endOffset - directoryOffset) return null;
  const directoryEnd = directoryOffset + directorySize;
  let cursor = directoryOffset;
  let manifestLocalOffset = -1;
  for (let index = 0; index < entryCount; index += 1) {
    if (cursor + 46 > directoryEnd || view.getUint32(cursor, true) !== CENTRAL_DIRECTORY_ENTRY) return null;
    const nameLength = view.getUint16(cursor + 28, true);
    const extraLength = view.getUint16(cursor + 30, true);
    const commentLength = view.getUint16(cursor + 32, true);
    const nameStart = cursor + 46;
    const nameEnd = nameStart + nameLength;
    const next = nameEnd + extraLength + commentLength;
    if (next > directoryEnd) return null;
    const name = decoder.decode(bytes.subarray(nameStart, nameEnd));
    if (name === 'AndroidManifest.xml') manifestLocalOffset = view.getUint32(cursor + 42, true);
    cursor = next;
  }
  if (manifestLocalOffset < 0 || manifestLocalOffset >= directoryOffset ||
    manifestLocalOffset + 30 > bytes.byteLength || view.getUint32(manifestLocalOffset, true) !== LOCAL_FILE_HEADER) return null;
  return { valid: true, entries: entryCount, hasManifest: true };
}

/** Structural facts only. It does not decompress, execute, or interpret an APK. */
export function inspectApkBytes(input) {
  const bytes = toBytes(input);
  if (bytes.byteLength < 22) return { valid: false, entries: 0, hasManifest: false };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const endOffset = findEndOfCentralDirectory(view);
  if (endOffset < 0) return { valid: false, entries: 0, hasManifest: false };
  try {
    return readCentralDirectory(bytes, view, endOffset) ?? { valid: false, entries: 0, hasManifest: false };
  } catch {
    return { valid: false, entries: 0, hasManifest: false };
  }
}
