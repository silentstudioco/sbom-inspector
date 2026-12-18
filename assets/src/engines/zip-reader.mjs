// Minimal safe ZIP reader (store + deflate) with strict size limits, no path extraction.
// Used to accept .zip SBOM batches in the local Web Worker.

export const ZIP_LIMITS = Object.freeze({
  maxArchiveBytes: 20 * 1024 * 1024,
  maxEntries: 200,
  maxEntryBytes: 20 * 1024 * 1024,
  maxTotalUncompressedBytes: 80 * 1024 * 1024
});

const EOCD_SIG = 0x06054b50;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const utf8Decoder = new TextDecoder();

function u16(bytes, off) {
  return bytes[off] | (bytes[off + 1] << 8);
}

function u32(bytes, off) {
  return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}

function findEocd(bytes) {
  const minPos = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= minPos; i--) {
    if (u32(bytes, i) === EOCD_SIG) return i;
  }
  return -1;
}

async function inflateRaw(compressed) {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('ZIP deflate entries are not supported in this runtime.');
  }
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  const buf = await new Response(stream).arrayBuffer();
  return new Uint8Array(buf);
}

export async function readZipEntries(inputBytes, limits = ZIP_LIMITS) {
  const cfg = { ...ZIP_LIMITS, ...limits };
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  if (bytes.length > cfg.maxArchiveBytes) {
    throw new Error(`ZIP archive exceeds ${Math.round(cfg.maxArchiveBytes / 1024 / 1024)} MB limit.`);
  }
  const eocd = findEocd(bytes);
  if (eocd < 0) throw new Error('Invalid ZIP archive: end of central directory not found.');

  const entryCount = u16(bytes, eocd + 10);
  const centralSize = u32(bytes, eocd + 12);
  const centralOffset = u32(bytes, eocd + 16);
  if (entryCount > cfg.maxEntries) {
    throw new Error(`ZIP archive has ${entryCount} entries, above the ${cfg.maxEntries} entry limit.`);
  }
  if (centralOffset + centralSize > bytes.length) {
    throw new Error('Invalid ZIP archive: central directory is out of bounds.');
  }

  const entries = [];
  let totalUncompressed = 0;
  let pos = centralOffset;
  for (let i = 0; i < entryCount; i++) {
    if (pos + 46 > bytes.length || u32(bytes, pos) !== CENTRAL_SIG) {
      throw new Error('Invalid ZIP archive: corrupted central directory entry.');
    }
    const method = u16(bytes, pos + 10);
    const compSize = u32(bytes, pos + 20);
    const uncompSize = u32(bytes, pos + 24);
    const nameLen = u16(bytes, pos + 28);
    const extraLen = u16(bytes, pos + 30);
    const commentLen = u16(bytes, pos + 32);
    const localOffset = u32(bytes, pos + 42);
    if (pos + 46 + nameLen > bytes.length) throw new Error('Invalid ZIP archive: entry name is out of bounds.');
    const name = utf8Decoder.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith('/')) continue;
    if (name.includes('..') || name.startsWith('/') || name.includes('\\')) {
      throw new Error('ZIP archive contains an unsafe entry path and was rejected.');
    }
    if (uncompSize > cfg.maxEntryBytes) {
      throw new Error(`ZIP entry "${name}" exceeds ${Math.round(cfg.maxEntryBytes / 1024 / 1024)} MB limit.`);
    }
    totalUncompressed += uncompSize;
    if (totalUncompressed > cfg.maxTotalUncompressedBytes) {
      throw new Error(`ZIP archive uncompressed size exceeds ${Math.round(cfg.maxTotalUncompressedBytes / 1024 / 1024)} MB limit.`);
    }

    if (localOffset + 30 > bytes.length || u32(bytes, localOffset) !== LOCAL_SIG) {
      throw new Error(`Invalid ZIP archive: local header missing for "${name}".`);
    }
    const localNameLen = u16(bytes, localOffset + 26);
    const localExtraLen = u16(bytes, localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > bytes.length) throw new Error(`Invalid ZIP archive: data out of bounds for "${name}".`);
    const raw = bytes.subarray(dataStart, dataEnd);

    let data;
    if (method === 0) {
      data = new Uint8Array(raw);
    } else if (method === 8) {
      data = await inflateRaw(raw);
      if (data.length > cfg.maxEntryBytes) {
        throw new Error(`ZIP entry "${name}" exceeds ${Math.round(cfg.maxEntryBytes / 1024 / 1024)} MB after decompression.`);
      }
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for "${name}".`);
    }
    entries.push({ name, size: data.length, bytes: data });
  }
  return entries;
}
