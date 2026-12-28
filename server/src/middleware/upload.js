import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { inflateRawSync } from 'node:zlib';
import multer from 'multer';
import { config } from '../config.js';

const MAX_FILE_SIZE = 25 * 1024 * 1024;
const MAX_MANIFEST_SIZE = 256 * 1024;
const PNG_SIGNATURE = Buffer.from('89504e470d0a1a0a', 'hex');
const JPEG_HEADER = Buffer.from('ffd8ff', 'hex');
const JPEG_SCAN = Buffer.from('ffda', 'hex');
const JPEG_END = Buffer.from('ffd9', 'hex');
const ZIP_LOCAL_HEADER = 0x04034b50;
const ZIP_DIRECTORY_HEADER = 0x02014b50;
const ZIP_END_HEADER = 0x06054b50;

function isPdf(bytes) {
  return /^%PDF-\d\.\d[\r\n]/.test(bytes.subarray(0, 10).toString('latin1'))
    && /(?:^|[\r\n])%%EOF[\t\r\n\f ]*$/.test(bytes.subarray(-1024).toString('latin1'));
}

function isJpeg(bytes) {
  return bytes.subarray(0, 3).equals(JPEG_HEADER)
    && bytes.indexOf(JPEG_SCAN, 2) !== -1
    && bytes.subarray(-2).equals(JPEG_END);
}

function isPng(bytes) {
  if (!bytes.subarray(0, 8).equals(PNG_SIGNATURE) || bytes.length < 33) return false;
  if (bytes.readUInt32BE(8) !== 13 || bytes.toString('latin1', 12, 16) !== 'IHDR') return false;
  if (bytes.readUInt32BE(16) === 0 || bytes.readUInt32BE(20) === 0) return false;

  let hasImageData = false;
  for (let offset = 33; offset + 12 <= bytes.length;) {
    const size = bytes.readUInt32BE(offset);
    const type = bytes.toString('latin1', offset + 4, offset + 8);
    const nextChunk = offset + 12 + size;
    if (nextChunk > bytes.length) return false;
    if (type === 'IEND') return hasImageData && size === 0 && nextChunk === bytes.length;
    if (type === 'IDAT' && size > 0) hasImageData = true;
    offset = nextChunk;
  }
  return false;
}

function findZipDirectoryEnd(bytes) {
  // A ZIP comment can follow the 22-byte end record.
  const earliest = Math.max(0, bytes.length - 22 - 0xffff);
  for (let offset = bytes.length - 22; offset >= earliest; offset--) {
    if (bytes.readUInt32LE(offset) === ZIP_END_HEADER
      && offset + 22 + bytes.readUInt16LE(offset + 20) === bytes.length) return offset;
  }
  return -1;
}

function readZipPart(bytes, entry, directoryStart) {
  const { offset, name, method, compressedSize, size } = entry;
  if (offset + 30 > directoryStart || bytes.readUInt32LE(offset) !== ZIP_LOCAL_HEADER) return null;
  const nameEnd = offset + 30 + bytes.readUInt16LE(offset + 26);
  const contentStart = nameEnd + bytes.readUInt16LE(offset + 28);
  if (contentStart + compressedSize > directoryStart
    || !bytes.subarray(offset + 30, nameEnd).equals(name)
    || bytes.readUInt16LE(offset + 8) !== method
    || (bytes.readUInt16LE(offset + 6) & 1)) return null;
  return { method, size, bytes: bytes.subarray(contentStart, contentStart + compressedSize) };
}

function readOfficeParts(bytes, requiredNames) {
  if (bytes.length < 22 || bytes.readUInt32LE(0) !== ZIP_LOCAL_HEADER) return null;
  const directoryEnd = findZipDirectoryEnd(bytes);
  if (directoryEnd < 0 || bytes.readUInt32LE(directoryEnd + 4) !== 0) return null;
  const entryCount = bytes.readUInt16LE(directoryEnd + 10);
  const directoryStart = bytes.readUInt32LE(directoryEnd + 16);
  if (bytes.readUInt16LE(directoryEnd + 8) !== entryCount
    || directoryStart + bytes.readUInt32LE(directoryEnd + 12) !== directoryEnd) return null;

  const parts = new Map();
  let offset = directoryStart;
  for (let index = 0; index < entryCount; index++) {
    if (offset + 46 > directoryEnd || bytes.readUInt32LE(offset) !== ZIP_DIRECTORY_HEADER) return null;
    const nameEnd = offset + 46 + bytes.readUInt16LE(offset + 28);
    const nextEntry = nameEnd + bytes.readUInt16LE(offset + 30) + bytes.readUInt16LE(offset + 32);
    if (nextEntry > directoryEnd || (bytes.readUInt16LE(offset + 8) & 1)) return null;
    const name = bytes.subarray(offset + 46, nameEnd);
    const partName = name.toString('utf8');
    if (requiredNames.includes(partName)) {
      const entry = {
        name,
        method: bytes.readUInt16LE(offset + 10),
        compressedSize: bytes.readUInt32LE(offset + 20),
        size: bytes.readUInt32LE(offset + 24),
        offset: bytes.readUInt32LE(offset + 42),
      };
      const part = readZipPart(bytes, entry, directoryStart);
      if (!part || parts.has(partName) || ![0, 8].includes(part.method) || !part.size || !part.bytes.length) return null;
      parts.set(partName, part);
    }
    offset = nextEntry;
  }
  return offset === directoryEnd && parts.size === requiredNames.length ? parts : null;
}

function isOfficeDocument(bytes, mainPart, contentType) {
  const manifestName = '[Content_Types].xml';
  const parts = readOfficeParts(bytes, [manifestName, '_rels/.rels', mainPart]);
  if (!parts) return false;
  const manifest = parts.get(manifestName);
  if (manifest.size > MAX_MANIFEST_SIZE) return false;

  let xml;
  try {
    xml = manifest.method === 8
      ? inflateRawSync(manifest.bytes, { maxOutputLength: MAX_MANIFEST_SIZE })
      : manifest.bytes;
  } catch {
    return false;
  }
  if (xml.length !== manifest.size) return false;
  const manifestText = xml.toString('utf8').replace(/<!--[\s\S]*?-->/g, '');
  return [...manifestText.matchAll(/<(?:[\w.-]+:)?Override\s+[^>]*>/g)].some(([tag]) => {
    const part = tag.match(/\sPartName\s*=\s*(['"])([^'"]+)\1/);
    const type = tag.match(/\sContentType\s*=\s*(['"])([^'"]+)\1/);
    return part?.[2] === '/' + mainPart && type?.[2] === contentType;
  });
}

const jpeg = { mime: 'image/jpeg', check: isJpeg };
const allowedTypes = {
  '.pdf': { mime: 'application/pdf', check: isPdf },
  '.jpg': jpeg,
  '.jpeg': jpeg,
  '.png': { mime: 'image/png', check: isPng },
  '.docx': {
    mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    check: (bytes) => isOfficeDocument(
      bytes, 'word/document.xml', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'
    ),
  },
  '.pptx': {
    mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    check: (bytes) => isOfficeDocument(
      bytes, 'ppt/presentation.xml', 'application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml'
    ),
  },
};

function normalizedExtension(filename) {
  return path.extname(filename).toLowerCase();
}

function uploadError(message) {
  return Object.assign(new Error(message), { status: 400 });
}

function fileType(filename) {
  const extension = normalizedExtension(filename);
  if (!Object.hasOwn(allowedTypes, extension)) {
    throw uploadError('Unsupported file type. Allowed formats: PDF, DOCX, PPTX, JPEG, PNG');
  }
  return allowedTypes[extension];
}

async function stageUpload(req, file) {
  const stagingDir = path.join(config.uploadDir, '.pending');
  await fs.mkdir(stagingDir, { recursive: true, mode: 0o700 });
  const filename = randomUUID() + normalizedExtension(file.originalname);
  const stagedPath = path.join(stagingDir, filename);
  const handle = await fs.open(stagedPath, 'wx', 0o600);
  const abort = new AbortController();
  let written = false;
  const onAbort = () => {
    abort.abort();
    if (written) fs.rm(stagedPath, { force: true }).catch(console.error);
  };
  const stopWatchingAbort = () => req.off('aborted', onAbort);
  req.once('aborted', onAbort);
  req.once('end', stopWatchingAbort);
  if (req.aborted) onAbort();

  try {
    const output = handle.createWriteStream();
    await pipeline(file.stream, output, { signal: abort.signal });
    written = true;
    return { filename, path: stagedPath, size: output.bytesWritten };
  } catch (error) {
    stopWatchingAbort();
    req.off('end', stopWatchingAbort);
    try {
      await handle.close();
    } finally {
      await fs.rm(stagedPath, { force: true });
    }
    throw error;
  }
}

const storage = {
  _handleFile(req, file, callback) {
    stageUpload(req, file).then((staged) => callback(null, staged), callback);
  },
  _removeFile(req, file, callback) {
    if (!file.path) return callback(null);
    fs.rm(file.path, { force: true }).then(() => callback(null), callback);
  },
};

export const upload = multer({
  storage,
  limits: { fileSize: MAX_FILE_SIZE, files: 1 },
  fileFilter(req, file, callback) {
    try {
      fileType(file.originalname);
    } catch (error) {
      return callback(error);
    }
    callback(null, true);
  },
});

export async function validateUploadedFile(file) {
  const type = fileType(file.originalname);
  const bytes = await fs.readFile(file.path);
  if (bytes.length > MAX_FILE_SIZE) {
    throw Object.assign(new Error('File is too large'), { status: 413 });
  }
  if (!type.check(bytes)) {
    throw uploadError('File content does not match the file extension');
  }
  return type.mime;
}

export async function storeValidatedUpload(file, uploadDir, saveMetadata) {
  let filePath = file.path;
  try {
    const mime = await validateUploadedFile(file);
    const storedPath = path.join(uploadDir, file.filename);
    await fs.rename(filePath, storedPath);
    filePath = storedPath;
    return await saveMetadata(mime);
  } catch (error) {
    await fs.rm(filePath, { force: true });
    throw error;
  }
}
