import dotenv from 'dotenv';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(__dirname, '..');
dotenv.config({ path: path.join(root, '..', '.env') });
const isProduction = process.env.NODE_ENV === 'production';
const DEV_JWT_SECRET = 'dev-secret-change-me';
const jwtSecret = process.env.JWT_SECRET;

if (isProduction && (!jwtSecret || jwtSecret === DEV_JWT_SECRET || jwtSecret.length < 32)) {
  throw new Error('JWT_SECRET must be set to a unique value of at least 32 characters in production');
}

export const config = {
  port: Number(process.env.PORT) || 4000,
  jwtSecret: jwtSecret || DEV_JWT_SECRET,
  jwtExpires: '8h',
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 8 * 60 * 60 * 1000,
  },
  dataDir: process.env.DATA_DIR || path.join(root, 'data'),
  uploadDir: process.env.UPLOAD_DIR || path.join(root, 'uploads'),
  clientDist: path.join(root, '..', 'client', 'dist'),
};

fs.mkdirSync(config.dataDir, { recursive: true });
fs.mkdirSync(config.uploadDir, { recursive: true });
