import dotenv from 'dotenv';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(__dirname, '..');
dotenv.config({ path: path.join(root, '..', '.env') });

const isProduction = process.env.NODE_ENV === 'production';
const jwtSecret = process.env.JWT_SECRET;

// Policy 3.1 (R01): JWT signing keys must contain at least 256 bits (32 bytes)
// of randomness and be stored outside source control. Startup fails if absent.
if (!jwtSecret || Buffer.byteLength(jwtSecret, 'utf8') < 32) {
  throw new Error('JWT_SECRET must be set and at least 32 bytes (256 bits) long');
}

export const config = {
  port: Number(process.env.PORT) || 4000,
  jwtSecret,
  jwtAlgorithm: 'HS256',
  jwtExpires: '2h',
  bcryptCost: Number(process.env.BCRYPT_COST) || 12,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 2 * 60 * 60 * 1000,
  },
  dataDir: process.env.DATA_DIR || path.join(root, 'data'),
  uploadDir: process.env.UPLOAD_DIR || path.join(root, 'uploads'),
  clientDist: path.join(root, '..', 'client', 'dist'),
};

fs.mkdirSync(config.dataDir, { recursive: true });
fs.mkdirSync(config.uploadDir, { recursive: true });
