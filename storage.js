/**
 * Subhas Sangha Club Kumarghat
 * Dual-Mode Media Upload & Storage Adapter
 *
 * - LOCAL MODE (default, when CLOUDINARY_URL is unset):
 *     Saves files to local ./uploads/ and returns /uploads/<filename>.
 *     100% preserves existing local development behavior and existing files.
 *
 * - CLOUD MODE (Render Free / production, when CLOUDINARY_URL is set):
 *     Uses multer.memoryStorage() and streams uploads directly to Cloudinary,
 *     returning permanent HTTPS secure_url values so Render's ephemeral disk
 *     never loses photos, QR codes, posters, or payment proofs.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');

const CLOUDINARY_FOLDER = (process.env.CLOUDINARY_FOLDER || 'subhas-sangha').trim();
const rawCloudinaryUrl = String(process.env.CLOUDINARY_URL || '').replace(/^\uFEFF/, '').trim();
const cleanedCloudinaryUrl = rawCloudinaryUrl
  .replace(/^CLOUDINARY_URL\s*=\s*/i, '')
  .replace(/^(['"])(.*)\1$/, '$2')
  .trim();
let isCloudinaryEnabled = false;
let cloudinary = null;

if (cleanedCloudinaryUrl) {
  if (!/^cloudinary:\/\/[^:]+:[^@]+@[^/\s]+/i.test(cleanedCloudinaryUrl)) {
    console.error('[MediaStorage] Invalid CLOUDINARY_URL format (expected cloudinary://<api_key>:<api_secret>@<cloud_name>). Falling back to local uploads mode.');
  } else {
    try {
      // Ensure the Cloudinary SDK reads the trimmed/normalized value (it reads process.env.CLOUDINARY_URL directly)
      process.env.CLOUDINARY_URL = cleanedCloudinaryUrl;
      cloudinary = require('cloudinary').v2;
      cloudinary.config(true);
      const parsedCfg = cloudinary.config({ secure: true });
      if (!parsedCfg || !parsedCfg.cloud_name || !parsedCfg.api_key || !parsedCfg.api_secret) {
        throw new Error('Parsed Cloudinary configuration is incomplete.');
      }
      isCloudinaryEnabled = true;
    } catch (err) {
      const safeErr = String(err && err.message ? err.message : 'Initialization error')
        .replace(/cloudinary:\/\/[^\s"'`]+/gi, 'cloudinary://[REDACTED]');
      console.error('[MediaStorage] Failed to initialize Cloudinary:', safeErr);
      cloudinary = null;
      isCloudinaryEnabled = false;
    }
  }
}

const DEFAULT_ALLOWED_EXTS = new Set(['.jpg', '.jpeg', '.png', '.webp', '.gif', '.pdf', '.mp4', '.webm', '.mov']);
const DEFAULT_ALLOWED_MIMES = new Set([
  'image/jpeg', 'image/png', 'image/webp', 'image/gif',
  'application/pdf',
  'video/mp4', 'video/webm', 'video/quicktime'
]);

const GALLERY_ALLOWED_EXTS = new Set(['.jpg', '.jpeg', '.png', '.webp']);
const GALLERY_ALLOWED_MIMES = new Set(['image/jpeg', 'image/jpg', 'image/png', 'image/webp']);

function makeSafeFilename(originalName, allowedExts = DEFAULT_ALLOWED_EXTS) {
  const rawExt = path.extname(originalName || '').toLowerCase();
  const safeExt = allowedExts.has(rawExt) ? rawExt : '';
  const unique = Date.now() + '-' + crypto.randomBytes(6).toString('hex');
  return 'file-' + unique + safeExt;
}

function createUploadMiddleware({ uploadsDir, allowedExts = DEFAULT_ALLOWED_EXTS, allowedMimes = DEFAULT_ALLOWED_MIMES, maxFileSize = 25 * 1024 * 1024, maxFiles, errorMessage }) {
  const storage = isCloudinaryEnabled
    ? multer.memoryStorage()
    : multer.diskStorage({
        destination: (req, file, cb) => cb(null, uploadsDir),
        filename: (req, file, cb) => cb(null, makeSafeFilename(file.originalname, allowedExts))
      });

  const limits = { fileSize: maxFileSize };
  if (maxFiles) limits.files = maxFiles;

  return multer({
    storage,
    limits,
    fileFilter: (req, file, cb) => {
      const ext = path.extname(file.originalname || '').toLowerCase();
      const mime = (file.mimetype || '').toLowerCase();
      if (allowedExts.has(ext) && allowedMimes.has(mime)) {
        cb(null, true);
      } else {
        cb(new Error(errorMessage || 'Unsupported file type.'));
      }
    }
  });
}

function computeBufferSha256(buf) {
  if (!buf) return '';
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function computeFileSha256FromMulter(file) {
  try {
    if (file && file.buffer) return computeBufferSha256(file.buffer);
    if (file && file.path && fs.existsSync(file.path)) {
      return computeBufferSha256(fs.readFileSync(file.path));
    }
  } catch (_) {}
  return '';
}

function extractCloudinaryPublicId(url) {
  if (!url || typeof url !== 'string') return '';
  // Example: https://res.cloudinary.com/<cloud>/image/upload/v1234567890/subhas-sangha/file-xxx.jpeg
  const m = url.match(/\/(?:image|video|raw)\/upload\/(?:v\d+\/)?(.+?)(?:\.[a-zA-Z0-9]+)?$/);
  return m ? decodeURIComponent(m[1]) : '';
}

function uploadBufferToCloudinary(buffer, originalName, { folder = CLOUDINARY_FOLDER, resourceType = 'auto', publicId } = {}) {
  if (!isCloudinaryEnabled || !cloudinary) {
    throw new Error('Cloudinary is not configured.');
  }
  const baseName = publicId || path.basename(makeSafeFilename(originalName), path.extname(originalName || ''));
  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder,
        public_id: baseName,
        resource_type: resourceType,
        overwrite: false,
        unique_filename: false
      },
      (err, result) => {
        if (err) return reject(err);
        resolve(result);
      }
    );
    stream.end(buffer);
  });
}

async function uploadLocalFileToCloudinary(localFilePath, desiredFilename, { folder = CLOUDINARY_FOLDER, resourceType = 'auto' } = {}) {
  if (!isCloudinaryEnabled || !cloudinary) {
    throw new Error('Cloudinary is not configured.');
  }
  const baseName = path.basename(desiredFilename || localFilePath, path.extname(desiredFilename || localFilePath));
  const result = await cloudinary.uploader.upload(localFilePath, {
    folder,
    public_id: baseName,
    resource_type: resourceType,
    overwrite: false,
    unique_filename: false
  });
  return result;
}

/**
 * Persists a Multer-uploaded file in either Cloudinary (cloud mode)
 * or local ./uploads/ (local mode). Returns { url, filename, sha256, provider }.
 */
async function persistUploadedFile(file, { folder = CLOUDINARY_FOLDER, resourceType = 'auto' } = {}) {
  if (!file) return null;
  const sha256 = computeFileSha256FromMulter(file);
  if (isCloudinaryEnabled) {
    if (!file.buffer) {
      throw new Error('Upload buffer missing for Cloudinary upload.');
    }
    const ext = path.extname(file.originalname || '').toLowerCase();
    const safeName = makeSafeFilename(file.originalname, DEFAULT_ALLOWED_EXTS);
    const baseName = path.basename(safeName, ext);
    const rType = resourceType === 'auto' && ext === '.pdf' ? 'raw' : resourceType;
    const result = await uploadBufferToCloudinary(file.buffer, file.originalname, {
      folder,
      resourceType: rType,
      publicId: baseName
    });
    return {
      url: result.secure_url,
      filename: safeName,
      sha256,
      provider: 'cloudinary',
      publicId: result.public_id
    };
  }
  return {
    url: '/uploads/' + file.filename,
    filename: file.filename,
    sha256,
    provider: 'local'
  };
}

function safeUnlinkTemp(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch (_) {}
}

/**
 * Deletes an uploaded asset from Cloudinary or local disk (when unreferenced).
 * Callers must check DB reference counts before invoking deletion.
 */
async function deleteStoredAsset(assetUrl, uploadsDir) {
  if (!assetUrl || typeof assetUrl !== 'string') return;
  if (assetUrl.startsWith('/uploads/')) {
    try {
      const safeName = path.basename(assetUrl);
      const fullPath = path.join(uploadsDir, safeName);
      if (fullPath.startsWith(uploadsDir) && fs.existsSync(fullPath)) {
        fs.unlinkSync(fullPath);
      }
    } catch (_) {}
    return;
  }
  if (isCloudinaryEnabled && cloudinary && /res\.cloudinary\.com/i.test(assetUrl)) {
    try {
      const publicId = extractCloudinaryPublicId(assetUrl);
      if (!publicId) return;
      const resourceType = assetUrl.includes('/video/upload/') ? 'video'
        : (assetUrl.includes('/raw/upload/') ? 'raw' : 'image');
      await cloudinary.uploader.destroy(publicId, { resource_type: resourceType });
    } catch (_) {}
  }
}

module.exports = {
  isCloudinaryEnabled,
  CLOUDINARY_FOLDER,
  DEFAULT_ALLOWED_EXTS,
  DEFAULT_ALLOWED_MIMES,
  GALLERY_ALLOWED_EXTS,
  GALLERY_ALLOWED_MIMES,
  createUploadMiddleware,
  computeFileSha256FromMulter,
  persistUploadedFile,
  uploadLocalFileToCloudinary,
  safeUnlinkTemp,
  deleteStoredAsset
};
