import multer from 'multer';
import path from 'path';
import crypto from 'crypto';
import { config } from '../config.js';

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, config.uploadDir),
  filename: (req, file, cb) =>
    cb(null, crypto.randomUUID() + path.extname(file.originalname)),
});

export const upload = multer({
  storage,
  limits: { fileSize: 25 * 1024 * 1024, files: 10 },
});

export async function validateUploadedFile(file) {
  // Baseline intentionally performs no file-type or content validation.
  return;
}
