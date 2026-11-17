import multer from 'multer';
import path from 'path';
import crypto from 'crypto';
import fs from 'fs/promises';
import { config } from '../config.js';

// =====================================================================
// CONTROL SEAM - MEMBER 3: Secure file upload & download
// ---------------------------------------------------------------------
// BASELINE: any file type is accepted up to 25 MB and stored on disk
// under a random name. Downloads send the file as-is.
//
// TODO(Member 3):
//   - allow-list extensions AND check real content type (magic bytes)
//   - lower size limit, limit files per request
//   - reject executables / scripts / double extensions
//   - malware scan hook (e.g. ClamAV) before the file is made available
//   - force Content-Disposition: attachment and X-Content-Type-Options
//   - files stored outside the web root (already true) with no
//     original name on disk (already true)
// =====================================================================

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, config.uploadDir),
  filename: (req, file, cb) =>
    cb(null, crypto.randomUUID() + path.extname(file.originalname)),
});

const allowed = new Map([
  ['.pdf', ['application/pdf']],
  ['.png', ['image/png']],
  ['.jpg', ['image/jpeg']],
  ['.jpeg', ['image/jpeg']],
]);

export const upload = multer({
  storage,
  limits: { fileSize: 10 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => {
    const extension = path.extname(file.originalname).toLowerCase();
    const mimeTypes = allowed.get(extension);
    if (!mimeTypes || !mimeTypes.includes(file.mimetype) || path.basename(file.originalname) !== file.originalname) {
      const error = new Error('Only PDF, PNG, and JPEG files are allowed');
      error.status = 400;
      return cb(error);
    }
    cb(null, true);
  },
});

export async function validateUploadedFile(file) {
  const extension = path.extname(file.originalname).toLowerCase();
  const bytes = await fs.readFile(file.path);
  const valid =
    (extension === '.pdf' && bytes.subarray(0, 5).toString() === '%PDF-') ||
    (extension === '.png' && bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) ||
    (['.jpg', '.jpeg'].includes(extension) && bytes.subarray(0, 3).equals(Buffer.from([255, 216, 255])));
  if (!valid) {
    await fs.unlink(file.path).catch(() => {});
    throw new Error('File content does not match its extension');
  }
}
