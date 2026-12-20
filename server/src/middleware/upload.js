// R03 – Secure File Upload and Storage (Member 3: Wijenayake U.S – 225114N)
// Policy section 3.3: allowlisted extensions, magic-byte/content verification,
// server-generated filenames, 25 MiB limit, and cleanup of rejected uploads.

import multer from 'multer';
import path from 'path';
import crypto from 'crypto';
import fs from 'fs/promises';
import { config } from '../config.js';

export const MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024; // 25 MiB

export const ALLOWED_TYPES = {
  '.pdf': {
    mime: 'application/pdf',
    check: (buf) => buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-',
  },
  '.jpg': {
    mime: 'image/jpeg',
    check: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff,
  },
  '.jpeg': {
    mime: 'image/jpeg',
    check: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff,
  },
  '.png': {
    mime: 'image/png',
    check: (buf) =>
      buf.length >= 8 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a,
  },
  '.docx': {
    mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    check: (buf) =>
      buf.length >= 4 &&
      buf[0] === 0x50 &&
      buf[1] === 0x4b &&
      buf[2] === 0x03 &&
      buf[3] === 0x04 &&
      (buf.includes(Buffer.from('word/')) || buf.includes(Buffer.from('[Content_Types].xml'))),
  },
  '.pptx': {
    mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    check: (buf) =>
      buf.length >= 4 &&
      buf[0] === 0x50 &&
      buf[1] === 0x4b &&
      buf[2] === 0x03 &&
      buf[3] === 0x04 &&
      (buf.includes(Buffer.from('ppt/')) || buf.includes(Buffer.from('[Content_Types].xml'))),
  },
};

function getNormalizedExtension(filename) {
  return path.extname(String(filename || '')).toLowerCase();
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, config.uploadDir),
  filename: (req, file, cb) => {
    const ext = getNormalizedExtension(file.originalname);
    const safeExt = Object.hasOwn(ALLOWED_TYPES, ext) ? ext : '';
    cb(null, crypto.randomUUID() + safeExt);
  },
});

function fileFilter(req, file, cb) {
  const ext = getNormalizedExtension(file.originalname);
  if (!Object.hasOwn(ALLOWED_TYPES, ext)) {
    const err = new Error('Unsupported file type. Allowed formats: PDF, DOCX, PPTX, JPEG, PNG');
    err.status = 400;
    return cb(err);
  }
  return cb(null, true);
}

export const upload = multer({
  storage,
  fileFilter,
  limits: { fileSize: MAX_FILE_SIZE_BYTES, files: 1 },
});

export async function removeUploadedFile(filePath) {
  if (!filePath) return;
  const resolved = path.resolve(filePath);
  const uploadRoot = path.resolve(config.uploadDir) + path.sep;
  if (!resolved.startsWith(uploadRoot)) return;
  try {
    await fs.unlink(resolved);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

// Verifies both extension and actual file contents (magic bytes / container markers).
// Returns the server-verified MIME type; throws on mismatch or unsupported content.
export async function validateUploadedFile(file) {
  if (!file || !file.path) {
    throw new Error('File is required');
  }
  const ext = getNormalizedExtension(file.originalname);
  const spec = ALLOWED_TYPES[ext];
  if (!spec) {
    throw new Error('Unsupported file type. Allowed formats: PDF, DOCX, PPTX, JPEG, PNG');
  }

  // Read up to 64 KiB for header and OOXML container verification.
  const handle = await fs.open(file.path, 'r');
  try {
    const buffer = Buffer.alloc(65536);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead === 0) {
      throw new Error('Uploaded file is empty');
    }
    const sample = buffer.subarray(0, bytesRead);
    if (!spec.check(sample)) {
      throw new Error('File content does not match the declared file type');
    }
  } finally {
    await handle.close();
  }

  return spec.mime;
}
