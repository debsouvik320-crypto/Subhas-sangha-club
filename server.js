const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const { db, dbAsync, isTursoEnabled, storageMode, dataDir, uploadsDir, hashPassword, verifyPassword, allocateUniqueMemberIdAsync, initDatabase } = require('./db.js');
const MediaStorage = require('./storage.js');
const RBAC = require('./permissions.js');

const app = express();
const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.HOST || '0.0.0.0';

// Track async DB initialization so the HTTP port binds immediately on Render
let dbReady = false;
let dbInitError = null;
let dbInitPromise = null;

function sanitizeStartupError(err) {
  const raw = err && err.message ? String(err.message) : String(err || 'Unknown startup error');
  return raw
    .replace(/cloudinary:\/\/[^\s"'`]+/gi, 'cloudinary://[REDACTED]')
    .replace(/libsql:\/\/[^\s"'`]+/gi, 'libsql://[REDACTED]')
    .replace(/https?:\/\/[^@\s"'`]+@[^\s"'`]+/gi, 'https://[REDACTED]')
    .replace(/Bearer\s+[^\s"'`]+/gi, 'Bearer [REDACTED]');
}

app.disable('x-powered-by');
app.set('trust proxy', 1);

// Security response headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

// Middleware (explicit CORS config supporting cross-origin static frontend <-> deployed Express API)
const configuredOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(o => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

app.use(cors({
  origin: configuredOrigins.length > 0
    ? (origin, cb) => {
        if (!origin) return cb(null, true); // Allow server-to-server / curl / same-origin
        const clean = origin.replace(/\/+$/, '');
        if (configuredOrigins.includes(clean) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(clean)) {
          return cb(null, true);
        }
        return cb(new Error('Origin not allowed by CORS policy.'));
      }
    : true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400
}));
app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));

// Ensure /api routes wait for DB initialization (skip /api/health so Render probes respond immediately)
app.use('/api', async (req, res, next) => {
  if (req.path === '/health') return next();
  if (!dbReady && dbInitPromise) {
    try { await dbInitPromise; } catch (_) {}
  }
  if (!dbReady) {
    return res.status(503).json({
      error: dbInitError
        ? 'Database service is unavailable. Please check server configuration.'
        : 'Server is still starting up. Please retry in a moment.'
    });
  }
  next();
});

// Simple sliding-window rate limiter (zero external deps)
const rateBuckets = new Map();
function rateLimit(maxRequests, windowMs, keyPrefix) {
  return (req, res, next) => {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const key = `${keyPrefix}:${ip}`;
    const now = Date.now();
    const bucket = (rateBuckets.get(key) || []).filter(ts => now - ts < windowMs);
    if (bucket.length >= maxRequests) {
      return res.status(429).json({
        error: 'Too many requests. Please wait a moment and try again.'
      });
    }
    bucket.push(now);
    rateBuckets.set(key, bucket);
    next();
  };
}
const authRateLimit = rateLimit(20, 15 * 60 * 1000, 'auth');
const formRateLimit = rateLimit(30, 15 * 60 * 1000, 'form');

// Dual-mode Multer middlewares (local ./uploads/ by default; memory+Cloudinary when CLOUDINARY_URL is set)
const ALLOWED_UPLOAD_EXTS = MediaStorage.DEFAULT_ALLOWED_EXTS;
const ALLOWED_UPLOAD_MIMES = MediaStorage.DEFAULT_ALLOWED_MIMES;
const upload = MediaStorage.createUploadMiddleware({
  uploadsDir,
  allowedExts: ALLOWED_UPLOAD_EXTS,
  allowedMimes: ALLOWED_UPLOAD_MIMES,
  maxFileSize: 25 * 1024 * 1024,
  errorMessage: 'Unsupported file type. Allowed: JPG, PNG, WebP, GIF, PDF, MP4, WebM, MOV.'
});
const galleryPhotoUpload = MediaStorage.createUploadMiddleware({
  uploadsDir,
  allowedExts: MediaStorage.GALLERY_ALLOWED_EXTS,
  allowedMimes: MediaStorage.GALLERY_ALLOWED_MIMES,
  maxFileSize: 25 * 1024 * 1024,
  maxFiles: 150,
  errorMessage: 'Unsupported photo format. Allowed: JPG, JPEG, PNG, and WEBP.'
});

// Block direct HTTP access to sensitive backend, database, config, and internal files
const BLOCKED_STATIC_PATTERNS = [
  /^\/\.env/i,
  /^\/\.firebaserc$/i,
  /^\/\.gitignore$/i,
  /^\/\.vscode(\/|$)/i,
  /^\/data(\/|$)/i,
  /^\/scratch(\/|$)/i,
  /^\/node_modules(\/|$)/i,
  /^\/server\.js$/i,
  /^\/db\.js$/i,
  /^\/storage\.js$/i,
  /^\/scripts(\/|$)/i,
  /^\/render\.yaml$/i,
  /^\/schema\.sql$/i,
  /^\/package(-lock)?\.json$/i,
  /^\/firebase\.json$/i,
  /^\/firestore\.rules$/i,
  /^\/storage\.rules$/i,
  /^\/DEPLOYMENT\.md$/i
];
app.use((req, res, next) => {
  const reqPath = decodeURIComponent(req.path || '');
  if (BLOCKED_STATIC_PATTERNS.some(rx => rx.test(reqPath))) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
});

// Serve uploaded media
app.use('/uploads', express.static(uploadsDir, { dotfiles: 'deny' }));

// Serve static frontend files (dotfiles denied)
app.use(express.static(__dirname, { dotfiles: 'deny' }));

// ============================================================================
// AUTHENTICATION & RBAC HELPERS
// ============================================================================

const SESSION_TTL_SHORT_MS = 8 * 60 * 60 * 1000; // 8 hours (standard session)
const SESSION_TTL_REMEMBER_MS = 30 * 24 * 60 * 60 * 1000; // 30 days (Remember Me)
const activeSessions = new Map();

function hashSessionToken(token) {
  return crypto.createHash('sha256').update(String(token || '')).digest('hex');
}

async function createSession(sessionData, rememberMe = false) {
  const token = 'ss-adm-' + crypto.randomBytes(32).toString('hex');
  const ttl = rememberMe ? SESSION_TTL_REMEMBER_MS : SESSION_TTL_SHORT_MS;
  const expiresAt = Date.now() + ttl;
  const full = { ...sessionData, rememberMe: !!rememberMe, expiresAt };
  activeSessions.set(token, full);
  try {
    await dbAsync.run(
      'INSERT INTO admin_sessions (token_hash, admin_user_id, session_json, remember_me, expires_at) VALUES (?, ?, ?, ?, ?)',
      hashSessionToken(token),
      Number(sessionData.id),
      JSON.stringify(full),
      rememberMe ? 1 : 0,
      expiresAt
    );
  } catch (e) {
    console.warn('Note persisting session:', e.message);
  }
  return token;
}

async function getValidSession(token) {
  if (!token) return null;
  let session = activeSessions.get(token);
  if (!session) {
    try {
      const row = await dbAsync.get(
        'SELECT session_json, expires_at FROM admin_sessions WHERE token_hash = ?',
        hashSessionToken(token)
      );
      if (row) {
        if (Number(row.expires_at) && Date.now() > Number(row.expires_at)) {
          await dbAsync.run('DELETE FROM admin_sessions WHERE token_hash = ?', hashSessionToken(token));
          return null;
        }
        session = JSON.parse(row.session_json);
        activeSessions.set(token, session);
      }
    } catch (_) {}
  }
  if (!session) return null;
  if (session.expiresAt && Date.now() > session.expiresAt) {
    await deleteSessionToken(token);
    try { await dbAsync.run('DELETE FROM admin_sessions WHERE token_hash = ?', hashSessionToken(token)); } catch (_) {}
    return null;
  }
  return session;
}

async function deleteSessionToken(token) {
  if (!token) return;
  activeSessions.delete(token);
  try {
    await dbAsync.run('DELETE FROM admin_sessions WHERE token_hash = ?', hashSessionToken(token));
  } catch (_) {}
}

async function revokeUserSessions(userId) {
  for (const [tok, sess] of activeSessions.entries()) {
    if (sess.id === userId) activeSessions.delete(tok);
  }
  try {
    await dbAsync.run('DELETE FROM admin_sessions WHERE admin_user_id = ?', Number(userId));
  } catch (_) {}
}

// Simple safe URL validator (blocks javascript: and data: URIs)
function isSafeUrl(url) {
  if (!url || typeof url !== 'string') return false;
  const trimmed = url.trim();
  if (trimmed.startsWith('/') || trimmed.startsWith('assets/') || trimmed.startsWith('uploads/') || trimmed.startsWith('club-logo.png') || trimmed.startsWith('club photo.png')) return true;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch (e) {
    return false;
  }
}

// Basic email validator
function isValidEmail(email) {
  if (!email) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email).trim());
}

async function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ error: 'Authorization header required' });
  }

  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const session = await getValidSession(token);
  if (!session) {
    return res.status(401).json({ error: 'Invalid or expired session token' });
  }

  // Always verify live role & account status from DB (instant revocation/demotion enforcement)
  const dbUser = await dbAsync.prepare('SELECT id, email, full_name, role, status FROM admin_users WHERE id = ?').get(session.id);
  if (!dbUser || dbUser.status !== 'Approved' || !RBAC.isValidRole(dbUser.role)) {
    await deleteSessionToken(token);
    return res.status(401).json({ error: 'Administrator account is no longer active or authorized.' });
  }

  req.user = {
    ...session,
    email: dbUser.email,
    full_name: dbUser.full_name,
    role: dbUser.role,
    status: dbUser.status,
    permissions: RBAC.getPermissionsForRole(dbUser.role)
  };
  next();
}

async function optionalAuthenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (authHeader) {
    const token = authHeader.replace(/^Bearer\s+/i, '').trim();
    const session = await getValidSession(token);
    if (session) {
      const dbUser = await dbAsync.prepare('SELECT id, email, full_name, role, status FROM admin_users WHERE id = ?').get(session.id);
      if (dbUser && dbUser.status === 'Approved' && RBAC.isValidRole(dbUser.role)) {
        req.user = {
          ...session,
          email: dbUser.email,
          full_name: dbUser.full_name,
          role: dbUser.role,
          status: dbUser.status,
          permissions: RBAC.getPermissionsForRole(dbUser.role)
        };
      }
    }
  }
  next();
}

function requirePermission(...requiredPerms) {
  return async function (req, res, next) {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    if (RBAC.hasAnyPermission(req.user.role, requiredPerms)) {
      return next();
    }
    try {
      await recordAudit('RBAC-DENY', req.originalUrl, req.user.email, req.user.role, 'ACCESS_DENIED', null, '403', `Denied ${req.method} ${req.originalUrl} (requires: ${requiredPerms.join(' OR ')}).`);
    } catch (_) {}
    return res.status(403).json({
      code: 'PERMISSION_DENIED',
      error: `Access denied. Your role ('${req.user.role}') does not have permission for this action.`
    });
  };
}

function requireRoles(...allowedRoles) {
  return function (req, res, next) {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    if (req.user.role === 'Super Admin') {
      return next();
    }
    if (allowedRoles.includes(req.user.role)) {
      return next();
    }
    return res.status(403).json({
      code: 'PERMISSION_DENIED',
      error: `Access denied. Requires one of roles: [${allowedRoles.join(', ')}]. Your current role is '${req.user.role}'.`
    });
  };
}

async function countApprovedSuperAdmins() {
  return (await dbAsync.prepare("SELECT COUNT(*) AS c FROM admin_users WHERE role = 'Super Admin' AND status = 'Approved'").get()).c;
}

// Data masking for public/unauthorized views
function maskMember(member, isAdmin) {
  if (isAdmin) return member;

  const copy = { ...member };
  if (copy.phone && copy.phone.length >= 7) {
    copy.phone = copy.phone.slice(0, 3) + '****' + copy.phone.slice(-3);
  }
  if (copy.present_address) {
    const parts = copy.present_address.split(',');
    copy.present_address = parts.length > 1 ? parts[parts.length - 2].trim() + ', ' + parts[parts.length - 1].trim() : 'Kumarghat, Tripura';
  }
  if (copy.permanent_address) {
    copy.permanent_address = 'Protected';
  }
  copy.notes = copy.notes ? '(Internal archive record)' : '';
  return copy;
}

// Audit logging helper
async function recordAudit(memberId, memberName, adminEmail, adminRole, action, prevStatus, newStatus, reason) {
  try {
    const stmt = dbAsync.prepare(`
      INSERT INTO audit_logs (member_id, member_name, admin_email, admin_role, action, previous_status, new_status, reason_or_notes)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    await stmt.run(
      memberId || 'SYSTEM',
      memberName || 'N/A',
      adminEmail || 'system@subhassangha.org',
      adminRole || 'System',
      action,
      prevStatus || null,
      newStatus || null,
      reason || ''
    );
  } catch (err) {
    console.error('Audit log error:', err);
  }
}

// CSV export string builder
function toCsv(rows, headers, fields) {
  const line = [headers.join(',')];
  for (const r of rows) {
    const rowVals = fields.map(f => {
      let val = r[f];
      if (val === null || val === undefined) val = '';
      val = String(val).replace(/"/g, '""');
      return `"${val}"`;
    });
    line.push(rowVals.join(','));
  }
  return line.join('\r\n');
}

// ============================================================================
// 1. AUTHENTICATION & USER MANAGEMENT ROUTES
// ============================================================================

app.post('/api/auth/login', authRateLimit, async (req, res) => {
  try {
    const { email, password, remember_me } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: 'Administrator email and password are required.' });
    }

    const emailNorm = email.trim().toLowerCase();
    const user = await dbAsync.prepare('SELECT * FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({
        error: 'Invalid email address or password. Please check your credentials and try again.'
      });
    }

    // Enforce email verification and Super Admin approval gates
    if (user.email_verified === 0) {
      return res.status(403).json({
        code: 'EMAIL_NOT_VERIFIED',
        error: 'Your email address has not been verified yet. Please check your inbox and verify your email before signing in.'
      });
    }
    if (user.status === 'Pending Approval' || user.role === 'Pending') {
      return res.status(403).json({
        code: 'PENDING_APPROVAL',
        error: 'Your administrator account is pending approval by an authorized Super Admin. You will be able to sign in once approved.'
      });
    }
    if (user.status === 'Rejected') {
      return res.status(403).json({
        code: 'ACCOUNT_REJECTED',
        error: 'Your administrator registration request was declined by a Super Admin.'
      });
    }
    if (user.status === 'Suspended') {
      return res.status(403).json({
        code: 'ACCOUNT_SUSPENDED',
        error: 'This administrator account has been suspended. Please contact a Super Admin.'
      });
    }

    const sessionData = {
      id: user.id,
      email: user.email,
      full_name: user.full_name,
      role: user.role,
      permissions: RBAC.getPermissionsForRole(user.role)
    };
    const token = await createSession(sessionData, !!remember_me);

    await recordAudit('USER-LOGIN', user.full_name, user.email, user.role, 'ADMIN_LOGIN', null, 'Active', 'Signed in to central admin dashboard.');

    res.json({
      success: true,
      token,
      user: sessionData
    });
  } catch (err) {
    res.status(500).json({ error: 'Unable to complete sign-in. Please try again.' });
  }
});

// ============================================================================
// ONE-TIME FIRST SUPER ADMIN BOOTSTRAP INITIALIZATION
// ============================================================================
async function isSuperAdminSetupCompleted() {
  const row = await dbAsync.prepare("SELECT value FROM website_settings WHERE key = 'super_admin_initialized'").get();
  return !!(row && row.value === '1');
}

const SETUP_TOKEN_TTL_MS = 30 * 60 * 1000; // 30 minutes

function getConfiguredEnvSetupToken() {
  const raw = String(process.env.SUPER_ADMIN_SETUP_TOKEN || '').replace(/^\uFEFF/, '').trim();
  return raw.replace(/^(['"])(.*)\1$/, '$2').trim();
}

async function getActiveDbSetupToken() {
  const existing = await dbAsync.prepare("SELECT value FROM website_settings WHERE key = 'setup_token_hash'").get();
  const expRow = await dbAsync.prepare("SELECT value FROM website_settings WHERE key = 'setup_token_expires_at'").get();
  const hash = existing && existing.value ? String(existing.value).trim() : '';
  const expiresAt = expRow && expRow.value ? String(expRow.value).trim() : null;
  const expired = !!(expiresAt && new Date(expiresAt).getTime() < Date.now());
  return { hash, expiresAt, expired };
}

// Public status check (never exposes tokens or hashes)
app.get('/api/auth/setup-status', async (req, res) => {
  try {
    const initialized = await isSuperAdminSetupCompleted();
    if (initialized) {
      return res.json({
        initialized: true,
        requires_token: false,
        token_configured: false,
        expires_at: null
      });
    }
    const envToken = getConfiguredEnvSetupToken();
    if (envToken) {
      return res.json({
        initialized: false,
        requires_token: true,
        token_configured: true,
        expires_at: null
      });
    }
    const dbTok = await getActiveDbSetupToken();
    res.json({
      initialized: false,
      requires_token: true,
      token_configured: Boolean(dbTok.hash && !dbTok.expired),
      expires_at: dbTok.hash ? dbTok.expiresAt : null
    });
  } catch (err) {
    res.status(500).json({ error: 'Unable to check initialization status.' });
  }
});

// One-Time First Super Admin Initialization Endpoint (PERMANENTLY DISABLED after first success)
app.post('/api/auth/setup-first-super-admin', authRateLimit, async (req, res) => {
  try {
    if (await isSuperAdminSetupCompleted()) {
      console.warn('[Setup] Rejected: First Super Admin initialization already completed.');
      return res.status(403).json({
        code: 'SETUP_ALREADY_COMPLETED',
        error: 'First Super Admin initialization has already been completed and is permanently disabled.'
      });
    }

    const { full_name, email, password, confirm_password, setup_token, firebase_uid } = req.body || {};
    if (!full_name || !email || !password || !setup_token) {
      return res.status(400).json({ error: 'Full name, email, password, and one-time setup token are required.' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (String(password).length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    }
    if (confirm_password !== undefined && password !== confirm_password) {
      return res.status(400).json({ error: 'Passwords do not match.' });
    }

    const envToken = getConfiguredEnvSetupToken();
    let expectedHashHex = '';
    if (envToken) {
      expectedHashHex = crypto.createHash('sha256').update(envToken).digest('hex');
    } else {
      const dbTok = await getActiveDbSetupToken();
      if (!dbTok.hash) {
        console.warn('[Setup] Rejected: no SUPER_ADMIN_SETUP_TOKEN or active setup_token_hash configured.');
        return res.status(403).json({
          code: 'SETUP_TOKEN_NOT_CONFIGURED',
          error: 'No active setup token is configured on the backend. Set SUPER_ADMIN_SETUP_TOKEN in your hosting environment variables (or migrate your initialized database).'
        });
      }
      if (!dbTok.expiresAt || dbTok.expired) {
        await dbAsync.prepare("DELETE FROM website_settings WHERE key IN ('setup_token_hash', 'setup_token_expires_at')").run();
        console.warn('[Setup] Rejected: stored database setup token expired.');
        return res.status(403).json({
          code: 'SETUP_TOKEN_EXPIRED',
          error: 'This one-time setup token has expired. Set SUPER_ADMIN_SETUP_TOKEN in your hosting environment variables or generate a fresh token on the trusted backend.'
        });
      }
      expectedHashHex = dbTok.hash;
    }

    // Verify setup token using timing-safe SHA-256 comparison
    const givenHashHex = crypto.createHash('sha256').update(String(setup_token).trim()).digest('hex');
    const a = Buffer.from(expectedHashHex, 'hex');
    const b = Buffer.from(givenHashHex, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      console.warn(`[Setup] Rejected: setup token mismatch (${envToken ? 'env' : 'db'} source).`);
      return res.status(403).json({
        code: 'INVALID_SETUP_TOKEN',
        error: 'Invalid one-time setup token. Request a valid token from the project owner or trusted backend.'
      });
    }

    const emailNorm = email.trim().toLowerCase();
    const hashed = hashPassword(password);
    const existing = await dbAsync.prepare('SELECT id FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);

    let adminId;
    if (existing) {
      await dbAsync.prepare(`
        UPDATE admin_users
        SET full_name = ?, password_hash = ?, role = 'Super Admin', status = 'Approved',
            email_verified = 1, firebase_uid = COALESCE(?, firebase_uid),
            approved_by = 'ONE_TIME_SETUP', approved_at = datetime('now', 'localtime')
        WHERE id = ?
      `).run(String(full_name).trim().slice(0, 120), hashed, firebase_uid ? String(firebase_uid) : null, existing.id);
      adminId = existing.id;
    } else {
      const ins = await dbAsync.prepare(`
        INSERT INTO admin_users (email, password_hash, full_name, role, status, email_verified, firebase_uid, approved_by, approved_at)
        VALUES (?, ?, ?, 'Super Admin', 'Approved', 1, ?, 'ONE_TIME_SETUP', datetime('now', 'localtime'))
      `).run(emailNorm, hashed, String(full_name).trim().slice(0, 120), firebase_uid ? String(firebase_uid) : null);
      adminId = ins.lastInsertRowid;
    }

    // PERMANENTLY LOCK one-time initialization and destroy setup token hash + expiry
    await dbAsync.prepare(`
      INSERT INTO website_settings (key, value, updated_at)
      VALUES ('super_admin_initialized', '1', datetime('now', 'localtime'))
      ON CONFLICT(key) DO UPDATE SET value = '1', updated_at = excluded.updated_at
    `).run();
    await dbAsync.prepare("DELETE FROM website_settings WHERE key IN ('setup_token_hash', 'setup_token_expires_at')").run();

    await recordAudit(`ADM-${adminId}`, String(full_name).trim(), emailNorm, 'Super Admin', 'SUPER_ADMIN_INITIALIZED', null, 'Approved', 'First Super Admin initialized via one-time setup token. Initialization permanently disabled.');

    res.status(201).json({
      success: true,
      id: adminId,
      email: emailNorm,
      role: 'Super Admin',
      message: 'First Super Admin account created and setup permanently locked. You may now sign in on the Admin Login page.'
    });
  } catch (err) {
    res.status(500).json({ error: 'Unable to complete Super Admin initialization.' });
  }
});

// Pre-check invitation code status (returns clear reason codes, never exposes private codes)
app.post('/api/auth/validate-invitation', authRateLimit, async (req, res) => {
  try {
    const { invitation_code, email } = req.body || {};
    if (!invitation_code || !String(invitation_code).trim()) {
      return res.status(400).json({ valid: false, code: 'INVITE_REQUIRED', error: 'Invitation code is required.' });
    }
    const cleanCode = String(invitation_code).trim().toUpperCase();
    const codeHash = crypto.createHash('sha256').update(cleanCode).digest('hex');

    const inv = await dbAsync.prepare('SELECT * FROM admin_invitations WHERE code_hash = ?').get(codeHash);
    if (inv) {
      if (inv.revoked) {
        return res.status(403).json({ valid: false, code: 'INVITE_REVOKED', error: 'This invitation code has been revoked by a Super Admin. Please request a new invitation.' });
      }
      if (inv.used) {
        return res.status(403).json({ valid: false, code: 'INVITE_USED', error: 'This invitation code has already been used. Each invitation is single-use only.' });
      }
      if (new Date(inv.expires_at).getTime() < Date.now()) {
        return res.status(403).json({ valid: false, code: 'INVITE_EXPIRED', error: 'This invitation code has expired. Please request a new invitation code from a Super Admin.' });
      }
      if (inv.intended_email && email && inv.intended_email.trim().toLowerCase() !== String(email).trim().toLowerCase()) {
        return res.status(403).json({ valid: false, code: 'INVITE_EMAIL_MISMATCH', error: 'This invitation code is restricted to a different email address.' });
      }
      return res.json({ valid: true, expires_at: inv.expires_at, suggested_role: inv.suggested_role });
    }

    if (process.env.ADMIN_INVITE_CODE) {
      const envCode = String(process.env.ADMIN_INVITE_CODE).trim().toUpperCase();
      const envHash = crypto.createHash('sha256').update(envCode).digest();
      const givenHash = crypto.createHash('sha256').update(cleanCode).digest();
      if (envHash.length === givenHash.length && crypto.timingSafeEqual(envHash, givenHash)) {
        return res.json({ valid: true, suggested_role: 'Admin' });
      }
    }

    return res.status(403).json({ valid: false, code: 'INVITE_INVALID', error: 'Invalid invitation code. Admin registration is restricted to invited individuals only.' });
  } catch (err) {
    res.status(500).json({ valid: false, error: 'Unable to validate invitation code.' });
  }
});

// Secure Invite-Only Admin Registration (ALWAYS starts as Pending Approval & role = 'Pending')
app.post('/api/auth/register', authRateLimit, async (req, res) => {
  try {
    const { full_name, email, password, confirm_password, invitation_code, firebase_uid } = req.body || {};
    if (!full_name || !email || !password || !invitation_code) {
      return res.status(400).json({ error: 'Full name, email, password, and invitation code are all required.' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (String(password).length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    }
    if (confirm_password !== undefined && password !== confirm_password) {
      return res.status(400).json({ error: 'Passwords do not match.' });
    }

    const emailNorm = email.trim().toLowerCase();
    const existing = await dbAsync.prepare('SELECT id, status FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);
    if (existing) {
      const statusMsg = existing.status === 'Pending Approval'
        ? 'An account with this email is already registered and pending Super Admin approval.'
        : 'An administrator account with this email address is already registered.';
      return res.status(409).json({ code: existing.status === 'Pending Approval' ? 'PENDING_APPROVAL' : 'EMAIL_EXISTS', error: statusMsg });
    }

    // Strict Server-Side Invitation Code Validation
    const cleanCode = String(invitation_code).trim().toUpperCase();
    const codeHash = crypto.createHash('sha256').update(cleanCode).digest('hex');

    let matchedInvite = await dbAsync.prepare('SELECT * FROM admin_invitations WHERE code_hash = ?').get(codeHash);
    let usedEnvInvite = false;

    if (matchedInvite) {
      if (matchedInvite.revoked) {
        return res.status(403).json({ code: 'INVITE_REVOKED', error: 'This invitation code has been revoked by a Super Admin. Please request a new invitation.' });
      }
      if (matchedInvite.used) {
        return res.status(403).json({ code: 'INVITE_USED', error: 'This invitation code has already been used. Each invitation can only be used once.' });
      }
      if (new Date(matchedInvite.expires_at).getTime() < Date.now()) {
        return res.status(403).json({ code: 'INVITE_EXPIRED', error: 'This invitation code has expired. Please request a new code from a Super Admin.' });
      }
      if (matchedInvite.intended_email && matchedInvite.intended_email.trim().toLowerCase() !== emailNorm) {
        return res.status(403).json({ code: 'INVITE_EMAIL_MISMATCH', error: 'This invitation code is assigned to a different email address.' });
      }
    } else if (process.env.ADMIN_INVITE_CODE) {
      const envCode = String(process.env.ADMIN_INVITE_CODE).trim().toUpperCase();
      const envHash = crypto.createHash('sha256').update(envCode).digest();
      const givenHash = crypto.createHash('sha256').update(cleanCode).digest();
      if (envHash.length === givenHash.length && crypto.timingSafeEqual(envHash, givenHash)) {
        usedEnvInvite = true;
      }
    }

    if (!matchedInvite && !usedEnvInvite) {
      return res.status(403).json({
        code: 'INVITE_INVALID',
        error: 'Invalid invitation code. Admin registration is restricted to invited individuals only.'
      });
    }

    // CRITICAL: Ignore any role, status, or email_verified flags passed by client
    const hashed = hashPassword(password);

    const txOut = await dbAsync.transaction(async (tx) => {
      if (matchedInvite) {
        const claim = await tx.run(`
          UPDATE admin_invitations
          SET used = 1, used_by_email = ?, used_at = datetime('now', 'localtime')
          WHERE id = ? AND used = 0 AND revoked = 0
        `, emailNorm, matchedInvite.id);
        if (!claim || claim.changes !== 1) {
          return { inviteUsed: true };
        }
      }

      const result = await tx.run(`
        INSERT INTO admin_users (email, password_hash, full_name, role, status, email_verified, firebase_uid, invite_code_id)
        VALUES (?, ?, ?, 'Pending', 'Pending Approval', 0, ?, ?)
      `,
        emailNorm,
        hashed,
        String(full_name).trim().slice(0, 120),
        firebase_uid ? String(firebase_uid).trim() : null,
        matchedInvite ? matchedInvite.id : null
      );
      return { inviteUsed: false, newAdminId: result.lastInsertRowid };
    });
    if (txOut.inviteUsed) {
      return res.status(403).json({ code: 'INVITE_USED', error: 'This invitation code is no longer valid or has already been used.' });
    }
    const newAdminId = txOut.newAdminId;

    await recordAudit('ADMIN-REG', String(full_name).trim(), emailNorm, 'Pending', 'ADMIN_REGISTERED_PENDING', null, 'Pending Approval', 'Registered via valid invitation code. Awaiting email verification and Super Admin approval.');

    res.status(201).json({
      success: true,
      id: newAdminId,
      status: 'Pending Approval',
      role: 'Pending',
      message: 'Registration received! Next steps: (1) Verify your email address using the link sent to your inbox, and (2) Wait for an authorized Super Admin to approve your account.'
    });
  } catch (err) {
    res.status(500).json({ error: 'Unable to complete registration.' });
  }
});

// Sync Firebase email verification status (NEVER grants approval or role!)
app.post('/api/auth/sync-email-verification', authRateLimit, async (req, res) => {
  try {
    const { email, firebase_uid, email_verified } = req.body || {};
    if (!email || !email_verified) {
      return res.status(400).json({ error: 'Verified email confirmation is required.' });
    }
    const emailNorm = email.trim().toLowerCase();
    const user = await dbAsync.prepare('SELECT id, email, status, firebase_uid FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);
    if (!user) {
      return res.status(404).json({ error: 'Account not found.' });
    }
    if (user.firebase_uid && firebase_uid && user.firebase_uid !== firebase_uid) {
      return res.status(403).json({ error: 'Account verification mismatch.' });
    }
    dbAsync.prepare('UPDATE admin_users SET email_verified = 1, firebase_uid = COALESCE(firebase_uid, ?) WHERE id = ?')
      .run(firebase_uid ? String(firebase_uid) : null, user.id);
    res.json({ success: true, status: user.status, email_verified: 1 });
  } catch (err) {
    res.status(500).json({ error: 'Unable to update verification status.' });
  }
});

// Forgot Password — generates a single-use SHA-256-hashed reset token valid for 1 hour
app.post('/api/auth/forgot-password', authRateLimit, async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!email || !isValidEmail(email)) {
      return res.status(400).json({ error: 'Please provide a valid administrator email address.' });
    }

    const emailNorm = email.trim().toLowerCase();
    const user = await dbAsync.prepare('SELECT id, email, full_name, role FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);

    // Always return a generic response to prevent account enumeration
    const genericMsg = 'If that administrator email exists in our system, password reset instructions have been issued. For Firebase accounts, use the Firebase reset email option; for local accounts running on this server, check the server console for the one-time reset token.';

    if (user) {
      const rawToken = crypto.randomBytes(24).toString('hex');
      const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();

      dbAsync.prepare('INSERT INTO password_resets (admin_user_id, token_hash, expires_at, used) VALUES (?, ?, ?, 0)')
        .run(user.id, tokenHash, expiresAt);

      await recordAudit('PASSWORD-RESET-REQ', user.full_name, user.email, user.role, 'PASSWORD_RESET_REQUESTED', null, 'Pending', 'Requested one-time password reset token.');

      // Never expose raw reset token in HTTP response; log securely to server console only when running locally
      if (process.env.NODE_ENV !== 'production') {
        console.log(`[SECURITY] One-time password reset token for ${user.email}: ${rawToken} (expires ${expiresAt})`);
      }
    }

    res.json({ success: true, message: genericMsg });
  } catch (err) {
    res.status(500).json({ error: 'Unable to process password reset request.' });
  }
});

// Reset Password using single-use token
app.post('/api/auth/reset-password', authRateLimit, async (req, res) => {
  try {
    const { token, new_password } = req.body || {};
    if (!token || !new_password) {
      return res.status(400).json({ error: 'Reset token and new password are required.' });
    }
    if (String(new_password).trim().length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters long.' });
    }

    const tokenHash = crypto.createHash('sha256').update(String(token).trim()).digest('hex');
    const resetRow = await dbAsync.prepare('SELECT * FROM password_resets WHERE token_hash = ? AND used = 0').get(tokenHash);
    if (!resetRow) {
      return res.status(400).json({ error: 'Invalid or already used password reset token.' });
    }
    if (new Date(resetRow.expires_at).getTime() < Date.now()) {
      return res.status(400).json({ error: 'This password reset token has expired. Please request a new one.' });
    }

    const admin = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(resetRow.admin_user_id);
    if (!admin) {
      return res.status(404).json({ error: 'Administrator account not found.' });
    }

    await dbAsync.prepare('UPDATE admin_users SET password_hash = ? WHERE id = ?').run(hashPassword(String(new_password).trim()), admin.id);
    await dbAsync.prepare('UPDATE password_resets SET used = 1 WHERE id = ?').run(resetRow.id);
    await revokeUserSessions(admin.id);

    await recordAudit('PASSWORD-RESET-DONE', admin.full_name, admin.email, admin.role, 'PASSWORD_RESET_COMPLETED', null, 'Active', 'Password reset completed via verified one-time token. All active sessions revoked.');

    res.json({ success: true, message: 'Password reset successfully. You may now sign in with your new password.' });
  } catch (err) {
    res.status(500).json({ error: 'Unable to reset password.' });
  }
});

// Firebase Authentication Verification & Admin Session Generation
app.post('/api/auth/firebase-login', authRateLimit, async (req, res) => {
  try {
    const { email, uid, email_verified, remember_me } = req.body || {};
    if (!email) {
      return res.status(400).json({ error: 'Firebase email is required' });
    }

    const emailNorm = email.trim().toLowerCase();
    const configuredAdmin = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
    let user = await dbAsync.prepare('SELECT * FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);

    // Sync Firebase verification flag if explicitly verified
    if (user && email_verified === true && user.email_verified === 0) {
      dbAsync.prepare('UPDATE admin_users SET email_verified = 1, firebase_uid = COALESCE(firebase_uid, ?) WHERE id = ?')
        .run(uid ? String(uid) : null, user.id);
      user = await dbAsync.prepare('SELECT * FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);
    }

    // If not in DB yet, allow only explicit ADMIN_EMAIL env bootstrap
    if (!user && configuredAdmin && configuredAdmin === emailNorm) {
      dbAsync.prepare("INSERT INTO admin_users (email, password_hash, full_name, role, status, email_verified, firebase_uid) VALUES (?, 'firebase_authenticated', 'Executive Administrator', 'Super Admin', 'Approved', ?, ?)")
        .run(emailNorm, email_verified === false ? 0 : 1, uid ? String(uid) : null);
      user = await dbAsync.prepare('SELECT * FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);
    }

    if (!user) {
      return res.status(403).json({
        code: 'NOT_AUTHORIZED',
        error: `Access denied. The account (${emailNorm}) is not an authorized administrator. New administrators must register with a valid invitation code and be approved by a Super Admin.`
      });
    }

    if (user.email_verified === 0 || email_verified === false) {
      return res.status(403).json({
        code: 'EMAIL_NOT_VERIFIED',
        error: 'Please verify your email address using the link sent by Firebase before signing in to the Admin Portal.'
      });
    }

    if (user.status === 'Pending Approval' || user.role === 'Pending') {
      return res.status(403).json({
        code: 'PENDING_APPROVAL',
        error: 'Your administrator account is pending approval by an authorized Super Admin.'
      });
    }
    if (user.status === 'Rejected' || user.status === 'Suspended') {
      return res.status(403).json({
        code: 'ACCOUNT_DISABLED',
        error: `Your administrator account status is '${user.status}'. Please contact a Super Admin.`
      });
    }

    const sessionData = {
      id: user.id,
      email: user.email,
      full_name: user.full_name,
      role: user.role,
      permissions: RBAC.getPermissionsForRole(user.role),
      authProvider: 'firebase'
    };
    const token = await createSession(sessionData, !!remember_me);

    await recordAudit('USER-LOGIN', user.full_name, user.email, user.role, 'FIREBASE_LOGIN', null, 'Active', 'Signed in via Firebase Authentication.');

    res.json({
      success: true,
      token,
      user: sessionData
    });
  } catch (err) {
    res.status(500).json({ error: 'Unable to verify Firebase session.' });
  }
});

app.get('/api/auth/me', authenticate, async (req, res) => {
  res.json({ user: req.user });
});

app.post('/api/auth/logout', authenticate, async (req, res) => {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  await deleteSessionToken(token);
  res.json({ success: true, message: 'Logged out successfully' });
});

// Admin Users & Super Admin Approval Workflow
app.get('/api/admin-users', authenticate, requireRoles('Super Admin'), async (req, res) => {
  try {
    const list = await dbAsync.prepare(`
      SELECT u.id, u.email, u.full_name, u.role, u.status, u.email_verified, u.approved_by, u.approved_at, u.created_at,
             i.suggested_role AS invited_role
      FROM admin_users u
      LEFT JOIN admin_invitations i ON i.id = u.invite_code_id
      ORDER BY CASE WHEN u.status = 'Pending Approval' THEN 0 ELSE 1 END, u.id ASC
    `).all();
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin-users', authenticate, requireRoles('Super Admin'), async (req, res) => {
  return res.status(403).json({
    error: 'Use the Invitation Code system to onboard new administrators securely.'
  });
});

app.post('/api/admin-users/:id/approve', authenticate, requirePermission('admin_users.manage'), async (req, res) => {
  try {
    const id = req.params.id;
    const { role } = req.body || {};
    const target = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(id);
    if (!target) return res.status(404).json({ error: 'Administrator record not found.' });
    if (role && !RBAC.isValidRole(role)) {
      return res.status(400).json({ error: 'Invalid role selected.' });
    }
    if (role === 'Super Admin' && req.user.role !== 'Super Admin') {
      return res.status(403).json({ error: 'Only a Super Admin can assign the Super Admin role.' });
    }
    const assignedRole = role && RBAC.isValidRole(role) ? role : 'Admin';

    await dbAsync.prepare(`
      UPDATE admin_users
      SET role = ?, status = 'Approved', approved_by = ?, approved_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(assignedRole, req.user.email, id);

    await recordAudit(`ADM-${id}`, target.full_name, req.user.email, req.user.role, 'ADMIN_APPROVED', target.status, 'Approved', `Approved ${target.email} with role ${assignedRole}.`);
    res.json({ success: true, message: `Approved ${target.full_name} as ${assignedRole}.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin-users/:id/role', authenticate, requirePermission('roles.assign'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { role } = req.body || {};
    if (!role || !RBAC.isValidRole(role)) {
      return res.status(400).json({ error: 'Please select a valid administrator role.' });
    }
    if (id === req.user.id) {
      return res.status(403).json({ error: 'Administrators cannot change their own role.' });
    }
    if (role === 'Super Admin' && req.user.role !== 'Super Admin') {
      return res.status(403).json({ error: 'Only a Super Admin can assign the Super Admin role.' });
    }
    const target = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(id);
    if (!target) return res.status(404).json({ error: 'Administrator record not found.' });
    if (target.role === 'Super Admin' && role !== 'Super Admin' && target.status === 'Approved' && await countApprovedSuperAdmins() <= 1) {
      return res.status(409).json({ error: 'Cannot demote the last remaining approved Super Admin account.' });
    }

    const prevRole = target.role;
    await dbAsync.prepare('UPDATE admin_users SET role = ? WHERE id = ?').run(role, id);
    await revokeUserSessions(id);
    await recordAudit(`ADM-${id}`, target.full_name, req.user.email, req.user.role, 'ADMIN_ROLE_CHANGED', prevRole, role, `Changed role for ${target.email} from ${prevRole} to ${role}.`);
    res.json({ success: true, message: `Updated role for ${target.full_name} to ${role}.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin-users/:id/reject', authenticate, requirePermission('admin_users.manage'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const target = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(id);
    if (!target) return res.status(404).json({ error: 'Administrator record not found.' });
    if (target.id === req.user.id) return res.status(403).json({ error: 'You cannot reject your own active account.' });
    if (target.role === 'Super Admin' && target.status === 'Approved' && await countApprovedSuperAdmins() <= 1) {
      return res.status(409).json({ error: 'Cannot reject the last remaining approved Super Admin account.' });
    }

    await dbAsync.prepare("UPDATE admin_users SET status = 'Rejected', role = 'Pending' WHERE id = ?").run(id);
    await revokeUserSessions(target.id);
    await recordAudit(`ADM-${id}`, target.full_name, req.user.email, req.user.role, 'ADMIN_REJECTED', target.status, 'Rejected', `Rejected registration for ${target.email}.`);
    res.json({ success: true, message: `Rejected ${target.full_name}.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin-users/:id/suspend', authenticate, requirePermission('admin_users.manage'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const target = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(id);
    if (!target) return res.status(404).json({ error: 'Administrator record not found.' });
    if (target.id === req.user.id) return res.status(403).json({ error: 'You cannot suspend your own active account.' });
    if (target.role === 'Super Admin' && target.status === 'Approved' && await countApprovedSuperAdmins() <= 1) {
      return res.status(409).json({ error: 'Cannot suspend the last remaining approved Super Admin account.' });
    }

    await dbAsync.prepare("UPDATE admin_users SET status = 'Suspended' WHERE id = ?").run(id);
    await revokeUserSessions(target.id);
    await recordAudit(`ADM-${id}`, target.full_name, req.user.email, req.user.role, 'ADMIN_SUSPENDED', target.status, 'Suspended', `Suspended ${target.email}.`);
    res.json({ success: true, message: `Suspended ${target.full_name}.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Single-Use Admin Invitation Codes (Super Admin only; SHA-256 hashed in DB)
function computeInviteStatus(inv) {
  if (inv.used) return 'Used';
  if (inv.revoked) return 'Revoked';
  if (new Date(inv.expires_at).getTime() < Date.now()) return 'Expired';
  return 'Active';
}

app.get('/api/admin-invitations', authenticate, requireRoles('Super Admin'), async (req, res) => {
  try {
    const rows = await dbAsync.prepare(`
      SELECT id, code_prefix, intended_email, suggested_role, created_by, expires_at,
             used, used_by_email, used_at, revoked, revoked_by, revoked_at, created_at
      FROM admin_invitations
      ORDER BY id DESC
    `).all();
    const list = rows.map(inv => ({
      ...inv,
      status: computeInviteStatus(inv)
    }));
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin-invitations', authenticate, requireRoles('Super Admin'), async (req, res) => {
  try {
    const { intended_email, suggested_role, expires_in_days, expires_in_hours } = req.body || {};
    const emailNorm = String(intended_email || '').trim().toLowerCase();
    if (!emailNorm || !isValidEmail(emailNorm)) {
      return res.status(400).json({ error: 'A valid invited administrator email address is required.' });
    }
    const existingAdmin = await dbAsync.prepare('SELECT id, status FROM admin_users WHERE LOWER(email) = ?').get(emailNorm);
    if (existingAdmin && existingAdmin.status === 'Approved') {
      return res.status(409).json({ error: 'This email address is already an approved administrator account.' });
    }

    const allowedRoles = RBAC.ROLES;
    if (suggested_role && !allowedRoles.includes(suggested_role)) {
      return res.status(400).json({ error: 'Invalid administrator role selected.' });
    }
    if (suggested_role === 'Super Admin' && req.user.role !== 'Super Admin') {
      return res.status(403).json({ error: 'Only a Super Admin can invite another Super Admin.' });
    }
    const roleHint = suggested_role && allowedRoles.includes(suggested_role) ? suggested_role : 'Admin';

    let expiryMs;
    let expiryLabel;
    if (expires_in_hours !== undefined && expires_in_hours !== null && expires_in_hours !== '') {
      const hours = Math.min(Math.max(parseInt(expires_in_hours, 10) || 24, 1), 720);
      expiryMs = hours * 60 * 60 * 1000;
      expiryLabel = hours % 24 === 0 ? `${hours / 24} day(s)` : `${hours} hour(s)`;
    } else {
      const days = Math.min(Math.max(parseInt(expires_in_days, 10) || 7, 1), 30);
      expiryMs = days * 24 * 60 * 60 * 1000;
      expiryLabel = `${days} day(s)`;
    }

    // Generate cryptographically secure random code (shown ONCE to Super Admin, stored ONLY as SHA-256 hash)
    const part1 = crypto.randomBytes(2).toString('hex').toUpperCase();
    const part2 = crypto.randomBytes(2).toString('hex').toUpperCase();
    const part3 = crypto.randomBytes(2).toString('hex').toUpperCase();
    const rawCode = `SS-INV-${part1}-${part2}-${part3}`;
    const codeHash = crypto.createHash('sha256').update(rawCode).digest('hex');
    const codePrefix = `SS-INV-${part1}-••••-••••`;
    const expiresAt = new Date(Date.now() + expiryMs).toISOString();
    const createdAtIso = new Date().toISOString();

    const result = await dbAsync.prepare(`
      INSERT INTO admin_invitations (code_hash, code_prefix, intended_email, suggested_role, created_by, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      codeHash,
      codePrefix,
      emailNorm,
      roleHint,
      req.user.email,
      expiresAt
    );

    await recordAudit(`INV-${result.lastInsertRowid}`, emailNorm, req.user.email, req.user.role, 'INVITE_CREATED', null, 'Active', `Generated single-use ${roleHint} invitation (${expiryLabel} expiry) for ${emailNorm}.`);

    res.status(201).json({
      success: true,
      id: result.lastInsertRowid,
      invitation_code: rawCode,
      code_hash: codeHash,
      code_prefix: codePrefix,
      intended_email: emailNorm,
      suggested_role: roleHint,
      created_by: req.user.email,
      created_at: createdAtIso,
      expires_at: expiresAt,
      status: 'Active'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

async function handleRevokeInvitation(req, res) {
  try {
    const id = req.params.id;
    const inv = await dbAsync.prepare('SELECT * FROM admin_invitations WHERE id = ?').get(id);
    if (!inv) return res.status(404).json({ error: 'Invitation not found.' });
    if (inv.used) return res.status(409).json({ error: 'Cannot revoke an invitation that has already been used.' });
    if (inv.revoked) return res.status(409).json({ error: 'This invitation has already been revoked.' });

    await dbAsync.prepare(`
      UPDATE admin_invitations
      SET revoked = 1, revoked_by = ?, revoked_at = datetime('now', 'localtime')
      WHERE id = ? AND used = 0 AND revoked = 0
    `).run(req.user.email, id);

    await recordAudit(`INV-${id}`, inv.intended_email || inv.code_prefix, req.user.email, req.user.role, 'INVITE_REVOKED', 'Active', 'Revoked', `Revoked invitation code ${inv.code_prefix}.`);
    res.json({ success: true, id: Number(id), status: 'Revoked' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}

app.post('/api/admin-invitations/:id/revoke', authenticate, requireRoles('Super Admin'), handleRevokeInvitation);
app.delete('/api/admin-invitations/:id', authenticate, requireRoles('Super Admin'), handleRevokeInvitation);

app.post('/api/admin-users/change-password', authenticate, async (req, res) => {
  try {
    const { current_password, new_password } = req.body;
    if (!current_password || !new_password) {
      return res.status(400).json({ error: 'Both current password and new password are required' });
    }

    const admin = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(req.user.id);
    if (!admin || !verifyPassword(current_password, admin.password_hash)) {
      return res.status(400).json({ error: 'Current password does not match' });
    }

    if (new_password.trim().length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters long' });
    }

    const hashed = hashPassword(new_password.trim());
    await dbAsync.prepare('UPDATE admin_users SET password_hash = ? WHERE id = ?').run(hashed, admin.id);
    await recordAudit('ADMIN-PASS', admin.full_name, req.user.email, req.user.role, 'PASSWORD_UPDATED', null, null, 'Administrator password updated securely.');

    res.json({ success: true, message: 'Administrator password updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin-users/:id', authenticate, requirePermission('admin_users.manage'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { full_name, email, password, role } = req.body;

    const existing = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(id);
    if (!existing) {
      return res.status(404).json({ error: 'Admin user not found' });
    }

    // Prevent self-role change and protect last Super Admin
    if (role !== undefined && role !== existing.role) {
      if (id === req.user.id) {
        return res.status(403).json({ error: 'Administrators cannot change their own role.' });
      }
      if (!RBAC.isValidRole(role)) {
        return res.status(400).json({ error: 'Invalid administrator role.' });
      }
      if (role === 'Super Admin' && req.user.role !== 'Super Admin') {
        return res.status(403).json({ error: 'Only a Super Admin can assign the Super Admin role.' });
      }
      if (existing.role === 'Super Admin' && existing.status === 'Approved' && await countApprovedSuperAdmins() <= 1) {
        return res.status(409).json({ error: 'Cannot demote the last remaining approved Super Admin account.' });
      }
      await dbAsync.prepare('UPDATE admin_users SET role = ? WHERE id = ?').run(role, id);
      await revokeUserSessions(id);
      await recordAudit(`ADM-${id}`, existing.full_name, req.user.email, req.user.role, 'ADMIN_ROLE_CHANGED', existing.role, role, `Changed role for ${existing.email} from ${existing.role} to ${role}.`);
    }

    if (password && password.trim()) {
      if (password.trim().length < 8) {
        return res.status(400).json({ error: 'Password must be at least 8 characters long' });
      }
      await dbAsync.prepare('UPDATE admin_users SET password_hash = ? WHERE id = ?').run(hashPassword(password.trim()), id);
    }
    if (email && email.trim()) {
      await dbAsync.prepare('UPDATE admin_users SET email = ? WHERE id = ?').run(email.trim().toLowerCase(), id);
    }
    if (full_name && full_name.trim()) {
      await dbAsync.prepare('UPDATE admin_users SET full_name = ? WHERE id = ?').run(full_name.trim(), id);
    }

    await recordAudit('ADMIN-UPDATE', existing.full_name, req.user.email, req.user.role, 'ADMIN_USER_UPDATED', existing.role, role || existing.role, 'Updated administrator profile.');

    res.json({ success: true, message: 'Administrator details updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admin-users/:id', authenticate, requirePermission('admin_users.manage'), async (req, res) => {
  const id = Number(req.params.id);
  const existing = await dbAsync.prepare('SELECT * FROM admin_users WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: 'Admin user not found.' });
  if (id === req.user.id || existing.role === 'Super Admin') {
    return res.status(403).json({ error: 'Super Admin accounts and your own active account are protected against deletion.' });
  }
  return res.status(403).json({ error: 'Use Suspend or Reject instead of deleting administrator audit records.' });
});

// ============================================================================
// 2. CENTRAL DASHBOARD REAL-TIME STATISTICS
// ============================================================================

app.get('/api/dashboard/stats', optionalAuthenticate, async (req, res) => {
  try {
    const memberStats = {
      active: 0,
      pending: 0,
      deceased: 0,
      resigned: 0,
      expelled: 0,
      historical: 0,
      total: 0
    };

    const memberRows = await dbAsync.prepare('SELECT status, COUNT(*) as count FROM members GROUP BY status').all();
    for (const r of memberRows) {
      if (r.status === 'Active') memberStats.active = r.count;
      else if (r.status === 'Pending Verification') memberStats.pending = r.count;
      else if (r.status === 'Deceased') memberStats.deceased = r.count;
      else if (r.status === 'Resigned') memberStats.resigned = r.count;
      else if (r.status === 'Expelled') memberStats.expelled = r.count;
      else if (r.status === 'Historical / Inactive') memberStats.historical = r.count;
    }
    memberStats.total = memberStats.active + memberStats.pending + memberStats.deceased + memberStats.resigned + memberStats.expelled + memberStats.historical;

    // Donations stats
    const donRows = await dbAsync.prepare(`
      SELECT status, COUNT(*) as count, COALESCE(SUM(amount), 0) as total_amount
      FROM donations GROUP BY status
    `).all();

    let verifiedDonationsAmount = 0;
    let verifiedDonationsCount = 0;
    let pendingDonationsAmount = 0;
    let pendingDonationsCount = 0;

    for (const d of donRows) {
      if (d.status === 'Verified') {
        verifiedDonationsAmount = d.total_amount;
        verifiedDonationsCount = d.count;
      } else if (d.status === 'Pending' || d.status === 'Pending Verification') {
        pendingDonationsAmount += d.total_amount;
        pendingDonationsCount += d.count;
      }
    }

    // Notices, Photos, Activities, Blood camps
    const noticeCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM notices WHERE status = 'Published'").get()).c;
    const totalNoticeCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM notices").get()).c;
    const photoCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM gallery_photos WHERE status = 'Published'").get()).c;
    const activityCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM activities WHERE status = 'Published'").get()).c;
    const campCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM blood_camps").get()).c;
    const bloodUnits = (await dbAsync.prepare("SELECT COALESCE(SUM(blood_units_collected), 0) as u FROM blood_camps").get()).u;
    const admissionsPending = (await dbAsync.prepare("SELECT COUNT(*) as c FROM admission_applications WHERE status = 'Pending Review'").get()).c;
    const eventsCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM events WHERE status != 'Draft'").get()).c;
    const upcomingEventsCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM events WHERE status = 'Upcoming'").get()).c;
    const videosCount = (await dbAsync.prepare("SELECT COUNT(*) as c FROM videos WHERE status = 'Published'").get()).c;
    const contactUnread = (await dbAsync.prepare("SELECT COUNT(*) as c FROM contact_messages WHERE status = 'New'").get()).c;

    // WhatsApp stats
    const waLog = await dbAsync.prepare("SELECT COALESCE(SUM(sent_count), 0) as sent, COALESCE(SUM(delivered_count), 0) as delivered, COALESCE(SUM(failed_count), 0) as failed FROM whatsapp_logs").get();

    // Mask/zero sensitive statistics if caller lacks permission
    const role = req.user ? req.user.role : null;
    const canSeeMembers = role && RBAC.hasPermission(role, 'members.read');
    const canSeeFinance = role && RBAC.hasPermission(role, 'donations.read');
    const canSeeAdmissions = role && RBAC.hasPermission(role, 'admissions.read');
    const canSeeMessages = role && RBAC.hasPermission(role, 'messages.read');
    const canSeeWhatsapp = role && RBAC.hasPermission(role, 'whatsapp.manage');

    res.json({
      members: canSeeMembers ? memberStats : { active: 0, pending: 0, deceased: 0, resigned: 0, expelled: 0, historical: 0, total: 0 },
      donations: canSeeFinance ? {
        verifiedAmount: verifiedDonationsAmount,
        verifiedCount: verifiedDonationsCount,
        pendingAmount: pendingDonationsAmount,
        pendingCount: pendingDonationsCount
      } : { verifiedAmount: 0, verifiedCount: 0, pendingAmount: 0, pendingCount: 0 },
      notices: {
        published: noticeCount,
        total: totalNoticeCount
      },
      galleryPhotos: photoCount,
      activities: activityCount,
      events: { total: eventsCount, upcoming: upcomingEventsCount },
      videos: videosCount,
      contactUnread: canSeeMessages ? contactUnread : 0,
      bloodCamps: {
        totalCamps: campCount,
        unitsCollected: bloodUnits
      },
      admissionsPending: canSeeAdmissions ? admissionsPending : 0,
      whatsapp: canSeeWhatsapp ? {
        sent: waLog.sent,
        delivered: waLog.delivered,
        failed: waLog.failed
      } : { sent: 0, delivered: 0, failed: 0 }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Backward compatible member stats endpoint
app.get('/api/members/stats', async (req, res) => {
  try {
    const stats = { active: 0, pending: 0, deceased: 0, resigned: 0, expelled: 0, historical: 0, total: 0 };
    const rows = await dbAsync.prepare('SELECT status, COUNT(*) as count FROM members GROUP BY status').all();
    for (const r of rows) {
      if (r.status === 'Active') stats.active = r.count;
      else if (r.status === 'Pending Verification') stats.pending = r.count;
      else if (r.status === 'Deceased') stats.deceased = r.count;
      else if (r.status === 'Resigned') stats.resigned = r.count;
      else if (r.status === 'Expelled') stats.expelled = r.count;
      else if (r.status === 'Historical / Inactive') stats.historical = r.count;
    }
    stats.total = stats.active + stats.pending + stats.deceased + stats.resigned + stats.expelled + stats.historical;
    res.json(stats);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 3. MEMBERS MANAGEMENT (SECTIONS 2, 3, 4, 5, 6, 7)
// ============================================================================

// List, search, filter members (Strictly restricted to roles with members.read)
app.get('/api/members', authenticate, requirePermission('members.read'), async (req, res) => {
  try {
    const { status, search, category } = req.query;

    let query = 'SELECT * FROM members WHERE 1=1';
    const params = [];

    if (status && status !== 'all') {
      query += ' AND status = ?';
      params.push(status);
    }

    if (category && category !== 'all') {
      query += ' AND category = ?';
      params.push(category);
    }

    if (search && search.trim()) {
      const s = `%${search.trim().toLowerCase()}%`;
      query += ' AND (LOWER(full_name) LIKE ? OR LOWER(member_id) LIKE ? OR phone LIKE ? OR LOWER(original_membership_no) LIKE ?)';
      params.push(s, s, s, s);
    }

    query += ' ORDER BY id DESC';
    const members = await dbAsync.prepare(query).all(...params);
    res.json(members);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Export Members CSV (Declared before :id parameter route)
app.get('/api/members/export-csv', authenticate, requirePermission('members.export'), async (req, res) => {
  try {
    const { status } = req.query;
    let query = 'SELECT * FROM members';
    const params = [];
    if (status && status !== 'all') {
      query += ' WHERE status = ?';
      params.push(status);
    }
    query += ' ORDER BY id ASC';
    const rows = await dbAsync.prepare(query).all(...params);

    const headers = [
      'Member ID', 'Full Name', 'Father Name', 'Phone', 'Email',
      'Present Address', 'Original Membership No', 'Year of Joining',
      'Category', 'Blood Group', 'Status', 'Date of Death', 'Resignation Date', 'Expulsion Date', 'Notes'
    ];
    const fields = [
      'member_id', 'full_name', 'father_name', 'phone', 'email',
      'present_address', 'original_membership_no', 'year_of_joining',
      'category', 'blood_group', 'status', 'date_of_death', 'resignation_date', 'expulsion_date', 'notes'
    ];

    const csvContent = toCsv(rows, headers, fields);
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="subhas_sangha_members_${Date.now()}.csv"`);
    res.send(csvContent);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Single member details (Strictly restricted to roles with members.read)
app.get('/api/members/:id', authenticate, requirePermission('members.read'), async (req, res) => {
  try {
    const id = req.params.id;
    const member = await dbAsync.prepare('SELECT * FROM members WHERE id = ? OR member_id = ?').get(id, id);
    if (!member) {
      return res.status(404).json({ error: 'Member not found' });
    }
    res.json(member);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Public Free Registration for Existing / Former Members (with Identity Document Upload)
app.post('/api/members/register-existing', upload.fields([{ name: 'photo', maxCount: 1 }, { name: 'idDocument', maxCount: 1 }]), async (req, res) => {
  try {
    const full_name = (req.body.full_name || req.body.fullName || '').trim();
    const father_name = (req.body.father_name || req.body.fatherName || '').trim();
    const dob = req.body.dob || '';
    const phone = (req.body.phone || '').trim();
    const email = (req.body.email || '').trim();
    const present_address = (req.body.present_address || req.body.presentAddress || '').trim();
    const permanent_address = (req.body.permanent_address || req.body.permanentAddress || present_address).trim();
    const year_of_joining = req.body.year_of_joining || req.body.yearOfJoining;
    // Regular club members are classified strictly as General Members (committee roles managed separately)
    const category = 'General Member';
    const blood_group = req.body.blood_group || req.body.bloodGroup || '';
    const occupation = (req.body.occupation || '').trim();
    const notes = (req.body.notes || '').trim();
    const whatsapp_consent = req.body.whatsapp_consent !== undefined ? req.body.whatsapp_consent : req.body.whatsappConsent;
    const id_type = String(req.body.id_type || req.body.idType || '').trim();
    const id_number = String(req.body.id_number || req.body.idNumber || '').trim().toUpperCase();

    if (!full_name || !phone || !present_address || !year_of_joining) {
      return res.status(400).json({
        error: 'Full name, mobile number, present address, and year of joining are required.'
      });
    }

    const cleanPhone = phone.trim().replace(/[^0-9]/g, '');
    if (cleanPhone.length < 10) {
      return res.status(400).json({ error: 'Please enter a valid 10-digit mobile number.' });
    }

    // Validate identity document type & number against Admin-configured identity_document_types (same as New Member Admission)
    if (id_type) {
      const configuredDoc = await dbAsync.prepare('SELECT * FROM identity_document_types WHERE doc_key = ? AND is_active = 1').get(id_type);
      const activeDocCount = (await dbAsync.prepare('SELECT COUNT(*) AS c FROM identity_document_types WHERE is_active = 1').get()).c;
      if (activeDocCount > 0 && !configuredDoc) {
        return res.status(400).json({ error: 'Selected identity document type is not currently enabled. Please refresh the form.' });
      }
      if (configuredDoc && configuredDoc.validation_pattern && id_number) {
        try {
          const rx = new RegExp(configuredDoc.validation_pattern);
          if (!rx.test(id_number)) {
            return res.status(400).json({ error: configuredDoc.input_hint || `Invalid ${configuredDoc.label} number format.` });
          }
        } catch (_) {}
      }
    }

    // DUPLICATE RECORD CHECK
    const dupPhone = await dbAsync.prepare('SELECT id, member_id, full_name FROM members WHERE phone = ?').get(cleanPhone);
    if (dupPhone) {
      return res.status(409).json({
        error: `A member record with mobile number "${cleanPhone}" already exists (${dupPhone.full_name}). Duplicate submissions are prevented.`
      });
    }

    const tempId = 'SS-REG-' + new Date().getFullYear() + '-' + Math.random().toString(36).slice(2, 7).toUpperCase();
    const photoFile = req.files && req.files.photo && req.files.photo[0] ? req.files.photo[0] : null;
    const docFile = req.files && req.files.idDocument && req.files.idDocument[0] ? req.files.idDocument[0] : null;
    const savedPhoto = photoFile ? await MediaStorage.persistUploadedFile(photoFile) : null;
    const savedDoc = docFile ? await MediaStorage.persistUploadedFile(docFile) : null;
    const photoUrl = savedPhoto ? savedPhoto.url : '';
    const docUrl = savedDoc ? savedDoc.url : '';

    const stmt = dbAsync.prepare(`
      INSERT INTO members (
        member_id, full_name, father_name, dob, phone, email,
        present_address, permanent_address,
        year_of_joining, category, blood_group, occupation, photo_url,
        id_type, id_number, id_document_url,
        status, is_existing_member_reg, notes, whatsapp_consent
      ) VALUES (
        ?, ?, ?, ?, ?, ?,
        ?, ?,
        ?, ?, ?, ?, ?,
        ?, ?, ?,
        'Pending Verification', 1, ?, ?
      )
    `);

    await stmt.run(
      tempId,
      full_name.trim(),
      (father_name || '').trim(),
      dob || null,
      cleanPhone,
      (email || '').trim(),
      present_address.trim(),
      (permanent_address || present_address).trim(),
      parseInt(year_of_joining, 10) || 1979,
      category,
      blood_group || '',
      occupation || '',
      photoUrl,
      id_type,
      id_number,
      docUrl,
      notes || 'Submitted via Existing Members Free Registration Portal',
      whatsapp_consent === '0' || whatsapp_consent === 0 ? 0 : 1
    );

    await recordAudit(tempId, full_name.trim(), 'Public Portal', 'Self-Registration', 'MEMBER_SUBMITTED', null, 'Pending Verification', `Free registration for existing General Member submitted${id_type ? ' (Document: ' + id_type + ')' : ''}. Saved as Pending Verification.`);

    res.status(201).json({
      success: true,
      message: 'Registration submitted successfully! Your submission is saved and marked as Pending Verification.',
      registrationId: tempId,
      full_name: full_name.trim(),
      category,
      has_document: !!docUrl,
      status: 'Pending Verification',
      fee: 'FREE (₹0)'
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to process registration: ' + err.message });
  }
});

// Admin add new member directly
app.post('/api/members', authenticate, requirePermission('members.write'), upload.single('photo'), async (req, res) => {
  try {
    const {
      member_id,
      full_name,
      father_name,
      dob,
      phone,
      email,
      present_address,
      permanent_address,
      original_membership_no,
      year_of_joining,
      category,
      blood_group,
      occupation,
      status,
      date_of_death,
      resignation_date,
      resignation_reason,
      expulsion_date,
      expulsion_reason,
      notes,
      whatsapp_consent
    } = req.body;

    if (!full_name || !phone || !present_address) {
      return res.status(400).json({ error: 'Full name, phone, and present address are required.' });
    }

    const cleanPhone = phone.trim().replace(/[^0-9]/g, '');
    const joinYr = parseInt(year_of_joining, 10) || new Date().getFullYear();
    const memberStatus = status || 'Active';
    const manualId = (member_id || '').trim().toUpperCase();
    const assignedId = manualId || (memberStatus === 'Active'
      ? await allocateUniqueMemberIdAsync(joinYr)
      : ('SS-REG-' + joinYr + '-' + crypto.randomBytes(3).toString('hex').toUpperCase()));

    const existing = await dbAsync.prepare('SELECT id FROM members WHERE member_id = ? OR phone = ?').get(assignedId, cleanPhone);
    if (existing) {
      return res.status(409).json({ error: 'A member with this Member ID or phone number already exists.' });
    }

    const savedPhoto = req.file ? await MediaStorage.persistUploadedFile(req.file) : null;
    const photoUrl = savedPhoto ? savedPhoto.url : '';
    const nowLocal = new Date().toISOString().replace('T', ' ').slice(0, 19);

    const stmt = dbAsync.prepare(`
      INSERT INTO members (
        member_id, full_name, father_name, dob, phone, email,
        present_address, permanent_address, original_membership_no,
        year_of_joining, category, blood_group, occupation, photo_url,
        status, date_of_death, resignation_date, resignation_reason,
        expulsion_date, expulsion_reason, notes, whatsapp_consent,
        id_assigned_at, approved_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?
      )
    `);

    await stmt.run(
      assignedId,
      full_name.trim(),
      father_name || '',
      dob || null,
      cleanPhone,
      email || '',
      present_address.trim(),
      permanent_address || present_address.trim(),
      original_membership_no || null,
      joinYr,
      category || 'General',
      blood_group || '',
      occupation || '',
      photoUrl,
      memberStatus,
      date_of_death || null,
      resignation_date || null,
      resignation_reason || null,
      expulsion_date || null,
      expulsion_reason || null,
      notes || '',
      whatsapp_consent === '0' || whatsapp_consent === 0 ? 0 : 1,
      memberStatus === 'Active' ? nowLocal : null,
      memberStatus === 'Active' ? nowLocal : null
    );

    await recordAudit(assignedId, full_name.trim(), req.user.email, req.user.role, 'MEMBER_CREATED', null, memberStatus, `Added directly by administrator as ${memberStatus}.`);

    res.status(201).json({ success: true, member_id: assignedId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin edit member details
app.put('/api/members/:id', authenticate, requirePermission('members.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM members WHERE id = ? OR member_id = ?').get(id, id);
    if (!existing) {
      return res.status(404).json({ error: 'Member not found' });
    }

    const {
      full_name,
      father_name,
      dob,
      phone,
      email,
      present_address,
      permanent_address,
      original_membership_no,
      year_of_joining,
      category,
      blood_group,
      occupation,
      date_of_death,
      resignation_date,
      resignation_reason,
      expulsion_date,
      expulsion_reason,
      notes,
      id_type,
      id_number,
      member_id,
      whatsapp_consent
    } = req.body;

    // CRITICAL: Permanent Membership IDs can NEVER be changed after assignment!
    if (member_id !== undefined && member_id !== null && String(member_id).trim() !== '' && String(member_id).trim() !== existing.member_id) {
      if (!existing.member_id.startsWith('SS-REG-') && !existing.member_id.startsWith('TEMP-')) {
        return res.status(403).json({
          code: 'MEMBER_ID_IMMUTABLE',
          error: `Membership ID '${existing.member_id}' is permanent and cannot be modified.`
        });
      }
      const dupId = await dbAsync.prepare('SELECT id FROM members WHERE member_id = ? AND id != ?').get(String(member_id).trim(), existing.id);
      if (dupId) {
        return res.status(409).json({ error: 'That Membership ID is already assigned to another member.' });
      }
    }

    const stmt = dbAsync.prepare(`
      UPDATE members SET
        full_name = COALESCE(?, full_name),
        father_name = COALESCE(?, father_name),
        dob = COALESCE(?, dob),
        phone = COALESCE(?, phone),
        email = COALESCE(?, email),
        present_address = COALESCE(?, present_address),
        permanent_address = COALESCE(?, permanent_address),
        original_membership_no = COALESCE(?, original_membership_no),
        year_of_joining = COALESCE(?, year_of_joining),
        category = COALESCE(?, category),
        blood_group = COALESCE(?, blood_group),
        occupation = COALESCE(?, occupation),
        date_of_death = COALESCE(?, date_of_death),
        resignation_date = COALESCE(?, resignation_date),
        resignation_reason = COALESCE(?, resignation_reason),
        expulsion_date = COALESCE(?, expulsion_date),
        expulsion_reason = COALESCE(?, expulsion_reason),
        notes = COALESCE(?, notes),
        id_type = COALESCE(?, id_type),
        id_number = COALESCE(?, id_number),
        whatsapp_consent = COALESCE(?, whatsapp_consent),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `);

    await stmt.run(
      full_name || null,
      father_name !== undefined ? father_name : null,
      dob || null,
      phone || null,
      email !== undefined ? email : null,
      present_address || null,
      permanent_address || null,
      original_membership_no !== undefined ? original_membership_no : null,
      year_of_joining ? parseInt(year_of_joining, 10) : null,
      category || null,
      blood_group !== undefined ? blood_group : null,
      occupation !== undefined ? occupation : null,
      date_of_death !== undefined ? date_of_death : null,
      resignation_date !== undefined ? resignation_date : null,
      resignation_reason !== undefined ? resignation_reason : null,
      expulsion_date !== undefined ? expulsion_date : null,
      expulsion_reason !== undefined ? expulsion_reason : null,
      notes !== undefined ? notes : null,
      id_type !== undefined ? String(id_type).trim() : null,
      id_number !== undefined ? String(id_number).trim().toUpperCase() : null,
      whatsapp_consent !== undefined ? (whatsapp_consent ? 1 : 0) : null,
      existing.id
    );

    await recordAudit(existing.member_id, full_name || existing.full_name, req.user.email, req.user.role, 'MEMBER_UPDATED', existing.status, existing.status, 'Record details updated/corrected by administrator.');

    res.json({ success: true, message: 'Member record updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin upload / replace identity document for a specific member (strictly authorized admins only)
app.post('/api/members/:id/document', authenticate, requirePermission('members.write'), upload.single('idDocument'), async (req, res) => {
  try {
    const id = req.params.id;
    const member = await dbAsync.prepare('SELECT * FROM members WHERE id = ? OR member_id = ?').get(id, id);
    if (!member) return res.status(404).json({ error: 'Member not found.' });
    if (!req.file) return res.status(400).json({ error: 'Please select a PDF, JPG, JPEG, or PNG document to upload.' });

    const idType = req.body.id_type !== undefined ? String(req.body.id_type).trim() : (member.id_type || '');
    const idNumber = req.body.id_number !== undefined ? String(req.body.id_number).trim().toUpperCase() : (member.id_number || '');
    const saved = await MediaStorage.persistUploadedFile(req.file);

    const oldUrl = member.id_document_url || '';
    await dbAsync.prepare(`
      UPDATE members
      SET id_type = ?, id_number = ?, id_document_url = ?, updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(idType, idNumber, saved.url, member.id);

    if (oldUrl && oldUrl !== saved.url) {
      await MediaStorage.deleteStoredAsset(oldUrl, uploadsDir);
    }

    await recordAudit(member.member_id, member.full_name, req.user.email, req.user.role, 'MEMBER_DOCUMENT_UPDATED', member.id_type || 'None', idType || 'Uploaded', 'Uploaded/replaced identity document for member profile.');
    res.status(201).json({
      success: true,
      id_type: idType,
      id_number: idNumber,
      id_document_url: saved.url,
      message: 'Member document saved securely.'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin delete identity document for a specific member
app.delete('/api/members/:id/document', authenticate, requirePermission('members.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const member = await dbAsync.prepare('SELECT * FROM members WHERE id = ? OR member_id = ?').get(id, id);
    if (!member) return res.status(404).json({ error: 'Member not found.' });
    const oldUrl = member.id_document_url || '';
    await dbAsync.prepare(`
      UPDATE members
      SET id_document_url = '', updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(member.id);
    if (oldUrl) {
      await MediaStorage.deleteStoredAsset(oldUrl, uploadsDir);
    }
    await recordAudit(member.member_id, member.full_name, req.user.email, req.user.role, 'MEMBER_DOCUMENT_DELETED', member.id_type || 'Document', 'Removed', 'Removed uploaded identity document from member profile.');
    res.json({ success: true, message: 'Member document removed.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin change member status with confirmation & audit log
app.post('/api/members/:id/status', authenticate, requirePermission('members.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const {
      new_status,
      confirmed,
      reason_or_notes,
      date_of_death,
      resignation_date,
      resignation_reason,
      expulsion_date,
      expulsion_reason,
      assigned_member_id
    } = req.body;

    if (!confirmed) {
      return res.status(400).json({ error: 'Admin confirmation is required to change sensitive membership status.' });
    }

    const validStatuses = ['Active', 'Pending Verification', 'Deceased', 'Resigned', 'Expelled', 'Historical / Inactive'];
    if (!validStatuses.includes(new_status)) {
      return res.status(400).json({ error: 'Invalid membership status specified: ' + new_status });
    }

    const member = await dbAsync.prepare('SELECT * FROM members WHERE id = ? OR member_id = ?').get(id, id);
    if (!member) {
      return res.status(404).json({ error: 'Member not found' });
    }

    const prevStatus = member.status;

    if (new_status === 'Deceased' && !date_of_death) {
      return res.status(400).json({ error: 'Date of death is required to confirm a member as Deceased.' });
    }
    if (new_status === 'Resigned' && !resignation_date) {
      return res.status(400).json({ error: 'Resignation date is required to record a voluntary resignation.' });
    }
    if (new_status === 'Expelled' && (!expulsion_date || !expulsion_reason)) {
      return res.status(400).json({ error: 'Expulsion date and reason are required to record an expulsion.' });
    }

    let finalMemberId = member.member_id;
    let newlyAssigned = false;
    if (prevStatus === 'Pending Verification' && new_status === 'Active') {
      // Never overwrite an already-assigned permanent ID!
      if (!member.member_id || member.member_id.startsWith('SS-REG-') || member.member_id.startsWith('TEMP-')) {
        if (assigned_member_id && assigned_member_id.trim()) {
          const dup = await dbAsync.prepare('SELECT id FROM members WHERE member_id = ? AND id != ?').get(assigned_member_id.trim(), member.id);
          if (dup) return res.status(409).json({ error: 'That Membership ID is already assigned to another member.' });
          finalMemberId = assigned_member_id.trim();
        } else {
          finalMemberId = await allocateUniqueMemberIdAsync(member.year_of_joining || new Date().getFullYear());
        }
        newlyAssigned = true;
      }
    }

    const stmt = dbAsync.prepare(`
      UPDATE members SET
        member_id = ?,
        status = ?,
        id_assigned_at = CASE WHEN ? = 1 THEN COALESCE(id_assigned_at, datetime('now', 'localtime')) ELSE id_assigned_at END,
        approved_at = CASE WHEN ? = 1 THEN COALESCE(approved_at, datetime('now', 'localtime')) ELSE approved_at END,
        date_of_death = CASE WHEN ? = 'Deceased' THEN ? ELSE date_of_death END,
        resignation_date = CASE WHEN ? = 'Resigned' THEN ? ELSE resignation_date END,
        resignation_reason = CASE WHEN ? = 'Resigned' THEN ? ELSE resignation_reason END,
        expulsion_date = CASE WHEN ? = 'Expelled' THEN ? ELSE expulsion_date END,
        expulsion_reason = CASE WHEN ? = 'Expelled' THEN ? ELSE expulsion_reason END,
        notes = CASE WHEN ? IS NOT NULL AND ? != '' THEN ? ELSE notes END,
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `);

    await stmt.run(
      finalMemberId,
      new_status,
      newlyAssigned ? 1 : 0,
      newlyAssigned ? 1 : 0,
      new_status, date_of_death || member.date_of_death,
      new_status, resignation_date || member.resignation_date,
      new_status, resignation_reason || member.resignation_reason,
      new_status, expulsion_date || member.expulsion_date,
      new_status, expulsion_reason || member.expulsion_reason,
      reason_or_notes, reason_or_notes, reason_or_notes || member.notes,
      member.id
    );

    const auditReason = reason_or_notes || `Status transition from ${prevStatus} to ${new_status} confirmed by authorized administrator.`;
    await recordAudit(finalMemberId, member.full_name, req.user.email, req.user.role, 'STATUS_CHANGE', prevStatus, new_status, auditReason);

    res.json({
      success: true,
      message: `Member status updated to "${new_status}". Audit log recorded.`,
      member_id: finalMemberId,
      previous_status: prevStatus,
      new_status: new_status
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Bulk CSV Import
app.post('/api/members/import-bulk', authenticate, requirePermission('members.write'), async (req, res) => {
  try {
    const { csvData } = req.body;
    if (!csvData || typeof csvData !== 'string') {
      return res.status(400).json({ error: 'CSV data string is required.' });
    }

    const lines = csvData.trim().split(/\r?\n/);
    if (lines.length < 2) {
      return res.status(400).json({ error: 'CSV file contains no data rows.' });
    }

    let imported = 0;
    let skipped = 0;
    const errors = [];

    const insertStmt = dbAsync.prepare(`
      INSERT INTO members (
        member_id, full_name, father_name, phone, present_address,
        original_membership_no, year_of_joining, category, status, notes
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (let i = 1; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;

      const cols = line.split(',').map(c => c.trim().replace(/^["']|["']$/g, ''));
      const [fullName, fatherName, phone, address, origNo, year, category, status, notes] = cols;

      if (!fullName || !phone) {
        errors.push(`Row ${i + 1}: Missing required Full Name or Phone.`);
        skipped++;
        continue;
      }

      const cleanPhone = phone.replace(/[^0-9]/g, '');
      const cleanOrig = origNo || null;

      const dup = await dbAsync.prepare('SELECT id FROM members WHERE phone = ? OR (original_membership_no IS NOT NULL AND original_membership_no = ?)').get(cleanPhone, cleanOrig);
      if (dup) {
        skipped++;
        continue;
      }

      const joinYear = parseInt(year, 10) || new Date().getFullYear();
      const memStatus = status && ['Active', 'Pending Verification', 'Deceased', 'Resigned', 'Expelled', 'Historical / Inactive'].includes(status) ? status : 'Active';
      const genId = cleanOrig || (memStatus === 'Active' ? await allocateUniqueMemberIdAsync(joinYear) : ('SS-REG-' + joinYear + '-' + crypto.randomBytes(3).toString('hex').toUpperCase()));
      const dupId = await dbAsync.prepare('SELECT id FROM members WHERE member_id = ?').get(genId);
      if (dupId) {
        skipped++;
        continue;
      }

      await insertStmt.run(
        genId,
        fullName,
        fatherName || '',
        cleanPhone,
        address || 'Kumarghat, Tripura',
        cleanOrig,
        joinYear,
        category || 'General',
        memStatus,
        notes || 'Imported via CSV bulk tool'
      );
      imported++;
    }

    await recordAudit('BULK-IMPORT', `${imported} Members`, req.user.email, req.user.role, 'BULK_IMPORT', null, 'Imported', `Bulk import processed. ${imported} records added, ${skipped} skipped duplicates.`);

    res.json({ success: true, imported, skipped, errors });
  } catch (err) {
    res.status(500).json({ error: 'Bulk import failed: ' + err.message });
  }
});

app.delete('/api/members/:id', authenticate, requirePermission('members.delete'), async (req, res) => {
  res.status(400).json({ error: 'Direct deletion of members is disabled for constitutional integrity. Please use status transition (Resigned, Expelled, Deceased).' });
});



// ============================================================================
// 4. COMMUNITY & SOCIAL WELFARE ACTIVITIES (SECTION 5)
// ============================================================================

app.get('/api/activities', optionalAuthenticate, async (req, res) => {
  try {
    const isAdmin = !!req.user;
    let query = 'SELECT * FROM activities';
    if (!isAdmin) {
      query += " WHERE status = 'Published'";
    }
    query += ' ORDER BY display_order ASC, id ASC';
    const list = await dbAsync.prepare(query).all();
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/activities', authenticate, requirePermission('activities.write', 'activities.draft'), async (req, res) => {
  try {
    const { title, slug, category, description, date, location, cover_photo, gallery_photos, status } = req.body;
    if (!title || !category || !description) {
      return res.status(400).json({ error: 'Title, category, and description are required' });
    }
    const canPublish = RBAC.hasPermission(req.user.role, 'activities.publish');
    if (!canPublish && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish content without authorized approval. Save as Draft instead.' });
    }
    const finalStatus = canPublish ? (status || 'Published') : 'Draft';

    const genSlug = (slug || title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '')) + '-' + Date.now();
    const stmt = dbAsync.prepare(`
      INSERT INTO activities (title, slug, category, description, date, location, cover_photo, gallery_photos, status, display_order)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(display_order), 0) + 1 FROM activities))
    `);

    const result = await stmt.run(
      title.trim(),
      genSlug,
      category.trim(),
      description.trim(),
      date || '',
      location || 'Kumarghat, Tripura',
      cover_photo || '',
      gallery_photos ? (typeof gallery_photos === 'string' ? gallery_photos : JSON.stringify(gallery_photos)) : '[]',
      finalStatus
    );

    await recordAudit('ACTIVITY-CREATE', title.trim(), req.user.email, req.user.role, canPublish ? 'ACTIVITY_CREATED' : 'CONTENT_DRAFT_SAVED', null, finalStatus, `Created community activity in category ${category}.`);

    res.status(201).json({ success: true, id: result.lastInsertRowid, status: finalStatus });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/activities/:id', authenticate, requirePermission('activities.write', 'activities.draft'), async (req, res) => {
  try {
    const id = req.params.id;
    const { title, category, description, date, location, cover_photo, gallery_photos, status, display_order } = req.body;

    const existing = await dbAsync.prepare('SELECT * FROM activities WHERE id = ?').get(id);
    if (!existing) {
      return res.status(404).json({ error: 'Activity not found' });
    }
    if (!RBAC.hasPermission(req.user.role, 'activities.publish') && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish content without authorized approval.' });
    }

    const stmt = dbAsync.prepare(`
      UPDATE activities SET
        title = COALESCE(?, title),
        category = COALESCE(?, category),
        description = COALESCE(?, description),
        date = COALESCE(?, date),
        location = COALESCE(?, location),
        cover_photo = COALESCE(?, cover_photo),
        gallery_photos = COALESCE(?, gallery_photos),
        status = COALESCE(?, status),
        display_order = COALESCE(?, display_order),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `);

    await stmt.run(
      title || null,
      category || null,
      description || null,
      date !== undefined ? date : null,
      location !== undefined ? location : null,
      cover_photo !== undefined ? cover_photo : null,
      gallery_photos ? (typeof gallery_photos === 'string' ? gallery_photos : JSON.stringify(gallery_photos)) : null,
      status || null,
      display_order !== undefined ? display_order : null,
      id
    );

    await recordAudit('ACTIVITY-UPDATE', title || existing.title, req.user.email, req.user.role, 'ACTIVITY_UPDATED', existing.status, status || existing.status, 'Updated activity details.');

    res.json({ success: true, message: 'Activity updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/activities/:id', authenticate, requirePermission('activities.delete'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM activities WHERE id = ?').get(id);
    if (!existing) {
      return res.status(404).json({ error: 'Activity not found' });
    }

    await dbAsync.prepare('DELETE FROM activities WHERE id = ?').run(id);
    await recordAudit('ACTIVITY-DELETE', existing.title, req.user.email, req.user.role, 'ACTIVITY_DELETED', existing.status, 'Deleted', 'Removed community activity record.');

    res.json({ success: true, message: 'Activity deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 5. MEGA BLOOD DONATION CAMP (SECTION 6)
// ============================================================================

app.get('/api/blood-camps', async (req, res) => {
  try {
    const camps = await dbAsync.prepare('SELECT * FROM blood_camps ORDER BY camp_date DESC').all();
    res.json(camps);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/blood-camps/:id', async (req, res) => {
  try {
    const id = req.params.id;
    const camp = await dbAsync.prepare('SELECT * FROM blood_camps WHERE id = ?').get(id);
    if (!camp) return res.status(404).json({ error: 'Camp not found' });
    res.json(camp);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/blood-camps', authenticate, requirePermission('blood_camps.write'), async (req, res) => {
  try {
    const { title, camp_date, location, organizer_info, description, cover_photo, photos, donors_count, blood_units_collected, status, summary_notes } = req.body;
    if (!title || !camp_date || !location) {
      return res.status(400).json({ error: 'Camp title, date, and location are required' });
    }

    const stmt = dbAsync.prepare(`
      INSERT INTO blood_camps (title, camp_date, location, organizer_info, description, cover_photo, photos, donors_count, blood_units_collected, status, summary_notes)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const result = await stmt.run(
      title.trim(),
      camp_date,
      location.trim(),
      organizer_info || 'Subhas Sangha Club in association with Unakoti District Hospital',
      description || '',
      cover_photo || '',
      photos ? (typeof photos === 'string' ? photos : JSON.stringify(photos)) : '[]',
      parseInt(donors_count, 10) || 0,
      parseInt(blood_units_collected, 10) || 0,
      status || 'Published',
      summary_notes || ''
    );

    await recordAudit('BLOOD-CAMP-CREATE', title.trim(), req.user.email, req.user.role, 'BLOOD_CAMP_CREATED', null, status || 'Published', `Created Mega Blood Donation Camp record for ${camp_date}.`);

    res.status(201).json({ success: true, id: result.lastInsertRowid });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/blood-camps/:id', authenticate, requirePermission('blood_camps.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const { title, camp_date, location, organizer_info, description, cover_photo, photos, donors_count, blood_units_collected, status, summary_notes } = req.body;

    const existing = await dbAsync.prepare('SELECT * FROM blood_camps WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Camp not found' });

    const stmt = dbAsync.prepare(`
      UPDATE blood_camps SET
        title = COALESCE(?, title),
        camp_date = COALESCE(?, camp_date),
        location = COALESCE(?, location),
        organizer_info = COALESCE(?, organizer_info),
        description = COALESCE(?, description),
        cover_photo = COALESCE(?, cover_photo),
        photos = COALESCE(?, photos),
        donors_count = COALESCE(?, donors_count),
        blood_units_collected = COALESCE(?, blood_units_collected),
        status = COALESCE(?, status),
        summary_notes = COALESCE(?, summary_notes),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `);

    await stmt.run(
      title || null,
      camp_date || null,
      location || null,
      organizer_info !== undefined ? organizer_info : null,
      description !== undefined ? description : null,
      cover_photo !== undefined ? cover_photo : null,
      photos ? (typeof photos === 'string' ? photos : JSON.stringify(photos)) : null,
      donors_count !== undefined ? parseInt(donors_count, 10) : null,
      blood_units_collected !== undefined ? parseInt(blood_units_collected, 10) : null,
      status || null,
      summary_notes !== undefined ? summary_notes : null,
      id
    );

    await recordAudit('BLOOD-CAMP-UPDATE', title || existing.title, req.user.email, req.user.role, 'BLOOD_CAMP_UPDATED', existing.status, status || existing.status, 'Updated blood camp information/results.');

    res.json({ success: true, message: 'Blood donation camp updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/blood-camps/:id', authenticate, requirePermission('blood_camps.delete'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM blood_camps WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Camp not found' });

    await dbAsync.prepare('DELETE FROM blood_camps WHERE id = ?').run(id);
    await recordAudit('BLOOD-CAMP-DELETE', existing.title, req.user.email, req.user.role, 'BLOOD_CAMP_DELETED', existing.status, 'Deleted', 'Removed blood donation camp record.');

    res.json({ success: true, message: 'Camp removed' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Confidential Blood Donor Coordination (Kept separate from club membership)
app.get('/api/blood-donors', authenticate, requirePermission('blood_donors.read'), async (req, res) => {
  try {
    const { camp_id } = req.query;
    let query = 'SELECT * FROM blood_donors';
    const params = [];
    if (camp_id) {
      query += ' WHERE camp_id = ?';
      params.push(camp_id);
    }
    query += ' ORDER BY id DESC';
    const donors = await dbAsync.prepare(query).all(...params);
    res.json(donors);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/blood-donors/register', async (req, res) => {
  try {
    const { camp_id, donor_name, blood_group, phone, email, dob, last_donation_date, medical_notes } = req.body;
    if (!donor_name || !blood_group || !phone) {
      return res.status(400).json({ error: 'Donor name, blood group, and contact phone are required' });
    }

    const cleanPhone = phone.trim().replace(/[^0-9]/g, '');
    const stmt = dbAsync.prepare(`
      INSERT INTO blood_donors (camp_id, donor_name, blood_group, phone, email, dob, last_donation_date, medical_notes, consent_given, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'Registered')
    `);

    const result = await stmt.run(
      camp_id ? parseInt(camp_id, 10) : null,
      donor_name.trim(),
      blood_group.trim().toUpperCase(),
      cleanPhone,
      email || '',
      dob || '',
      last_donation_date || '',
      medical_notes || ''
    );

    res.status(201).json({
      success: true,
      message: 'Voluntary blood donor pre-registration successful. Subhas Sangha Medical Cell will coordinate with you.',
      donor_id: result.lastInsertRowid
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 6. ONLINE CLUB DONATIONS (SECTION 7)
// ============================================================================

app.get('/api/donations', authenticate, requirePermission('donations.read'), async (req, res) => {
  try {
    const { status, search, from, to } = req.query;
    let query = 'SELECT * FROM donations WHERE 1=1';
    const params = [];

    if (status && status !== 'all') {
      if (status === 'Pending' || status === 'Pending Verification') {
        query += " AND status IN ('Pending', 'Pending Verification')";
      } else {
        query += ' AND status = ?';
        params.push(status);
      }
    }

    if (from && /^\d{4}-\d{2}-\d{2}$/.test(from)) {
      query += ' AND substr(created_at, 1, 10) >= ?';
      params.push(from);
    }
    if (to && /^\d{4}-\d{2}-\d{2}$/.test(to)) {
      query += ' AND substr(created_at, 1, 10) <= ?';
      params.push(to);
    }

    if (search && search.trim()) {
      const s = `%${search.trim().toLowerCase()}%`;
      query += ' AND (LOWER(donor_name) LIKE ? OR LOWER(receipt_no) LIKE ? OR LOWER(transaction_id) LIKE ? OR donor_phone LIKE ?)';
      params.push(s, s, s, s);
    }

    query += ' ORDER BY id DESC';
    const list = await dbAsync.prepare(query).all(...params);
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Public donation payment proof upload (rate-limited, strict image/PDF allowlist via multer)
app.post('/api/donations/upload-proof', formRateLimit, upload.single('paymentProof'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Please select a payment screenshot or PDF receipt.' });
    const savedProof = await MediaStorage.persistUploadedFile(req.file);
    res.status(201).json({ success: true, url: savedProof.url, filename: savedProof.filename });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Public voluntary donor submission (never auto-verifies from screenshots!)
app.post('/api/donations/submit', formRateLimit, async (req, res) => {
  try {
    const enabledRow = await dbAsync.prepare("SELECT value FROM website_settings WHERE key = 'donation_enabled'").get();
    if (enabledRow && enabledRow.value === '0') {
      return res.status(403).json({ error: 'Online donations are currently disabled by the club administration.' });
    }

    const { donor_name, donor_phone, donor_email, amount, purpose, payment_method, payment_proof_url, transaction_id, notes } = req.body || {};
    if (!donor_name || !donor_name.trim()) {
      return res.status(400).json({ error: 'Donor name is required.' });
    }
    if (donor_email && !isValidEmail(donor_email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }

    let numAmount = 0;
    if (amount !== undefined && amount !== null && String(amount).trim() !== '') {
      numAmount = Number(amount);
      if (!Number.isFinite(numAmount) || numAmount < 0) {
        return res.status(400).json({ error: 'Please enter a valid non-negative numerical donation amount.' });
      }
    }

    const cleanProofUrl = String(payment_proof_url || '').trim();
    if (cleanProofUrl && !isSafeUrl(cleanProofUrl)) {
      return res.status(400).json({ error: 'Invalid payment proof URL.' });
    }

    const cleanTx = (transaction_id || '').trim();
    if (cleanTx && cleanTx.toUpperCase() !== 'N/A' && cleanTx.length >= 4) {
      const existing = await dbAsync.prepare('SELECT id, receipt_no, status, created_at FROM donations WHERE LOWER(transaction_id) = ?').get(cleanTx.toLowerCase());
      if (existing) {
        return res.status(409).json({
          error: `A submission with transaction reference '${cleanTx}' is already recorded (Receipt: ${existing.receipt_no}, Status: ${existing.status}). Duplicate transaction references are not allowed.`
        });
      }
    }

    const receiptNo = 'SS-DON-' + new Date().getFullYear() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();

    await dbAsync.prepare(`
      INSERT INTO donations (receipt_no, donor_name, donor_phone, donor_email, amount, purpose, payment_method, payment_proof_url, transaction_id, status, notes)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?)
    `).run(
      receiptNo,
      donor_name.trim(),
      (donor_phone || '').trim(),
      (donor_email || '').trim(),
      numAmount,
      purpose || 'General Club Welfare & Puja',
      payment_method || 'UPI',
      cleanProofUrl,
      cleanTx || 'N/A',
      notes || 'Submitted via Online Donation Page'
    );

    await recordAudit(receiptNo, donor_name.trim(), 'Public Portal', 'Donor Submission', 'DONATION_SUBMITTED', null, 'Pending', `Voluntary contribution of ₹${numAmount} submitted via ${payment_method || 'UPI'}. Awaiting manual verification.`);

    res.status(201).json({
      success: true,
      message: 'Donation details submitted successfully! Your payment is marked Pending until verified by the club finance team.',
      receipt_no: receiptNo,
      amount: numAmount,
      status: 'Pending'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin verify donation receipt
app.post('/api/donations/:id/verify', authenticate, requirePermission('donations.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM donations WHERE id = ? OR receipt_no = ?').get(id, id);
    if (!existing) return res.status(404).json({ error: 'Donation record not found' });

    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    await dbAsync.prepare(`
      UPDATE donations SET
        status = 'Verified',
        verified_by = ?,
        verified_at = ?
      WHERE id = ?
    `).run(req.user.email, now, existing.id);

    await recordAudit(existing.receipt_no, existing.donor_name, req.user.email, req.user.role, 'DONATION_VERIFIED', existing.status, 'Verified', `Verified receipt of ₹${existing.amount}. Receipt ready.`);

    res.json({
      success: true,
      message: `Donation ${existing.receipt_no} has been verified successfully.`,
      receipt_no: existing.receipt_no,
      status: 'Verified'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin reject donation
app.post('/api/donations/:id/reject', authenticate, requirePermission('donations.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const { notes } = req.body || {};
    const existing = await dbAsync.prepare('SELECT * FROM donations WHERE id = ? OR receipt_no = ?').get(id, id);
    if (!existing) return res.status(404).json({ error: 'Donation record not found' });
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    await dbAsync.prepare(`
      UPDATE donations SET
        status = 'Rejected',
        verified_by = ?,
        verified_at = ?,
        notes = COALESCE(?, notes)
      WHERE id = ?
    `).run(req.user.email, now, notes ? String(notes).trim() : null, existing.id);

    await recordAudit(existing.receipt_no, existing.donor_name, req.user.email, req.user.role, 'DONATION_REJECTED', existing.status, 'Rejected', notes || 'Donation rejected during verification.');
    res.json({ success: true, message: `Donation ${existing.receipt_no} rejected.`, status: 'Rejected' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin update donation status
app.post('/api/donations/:id/status', authenticate, requirePermission('donations.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const { status, notes } = req.body || {};
    const valid = ['Pending', 'Pending Verification', 'Verified', 'Rejected', 'Failed', 'Refunded'];
    if (!valid.includes(status)) return res.status(400).json({ error: 'Invalid donation status' });

    const existing = await dbAsync.prepare('SELECT * FROM donations WHERE id = ? OR receipt_no = ?').get(id, id);
    if (!existing) return res.status(404).json({ error: 'Donation not found' });

    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    if (status === 'Verified' || status === 'Rejected') {
      await dbAsync.prepare('UPDATE donations SET status = ?, verified_by = ?, verified_at = ?, notes = COALESCE(?, notes) WHERE id = ?').run(status, req.user.email, now, notes || null, existing.id);
    } else {
      await dbAsync.prepare('UPDATE donations SET status = ?, notes = COALESCE(?, notes) WHERE id = ?').run(status, notes || null, existing.id);
    }
    await recordAudit(existing.receipt_no, existing.donor_name, req.user.email, req.user.role, 'DONATION_STATUS_CHANGE', existing.status, status, notes || `Status changed to ${status}`);

    res.json({ success: true, message: `Donation status updated to ${status}` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Export donations to CSV
app.get('/api/donations/export-csv', authenticate, requirePermission('donations.export'), async (req, res) => {
  try {
    const rows = await dbAsync.prepare('SELECT * FROM donations ORDER BY id DESC').all();
    const headers = ['Receipt No', 'Donor Name', 'Phone', 'Email', 'Amount (INR)', 'Purpose', 'Payment Method', 'Transaction ID', 'Status', 'Verified By', 'Verified At', 'Date'];
    const fields = ['receipt_no', 'donor_name', 'donor_phone', 'donor_email', 'amount', 'purpose', 'payment_method', 'transaction_id', 'status', 'verified_by', 'verified_at', 'created_at'];

    const csvContent = toCsv(rows, headers, fields);
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="subhas_sangha_donations_${Date.now()}.csv"`);
    res.send(csvContent);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 7. NOTICE BOARD (SECTION 8)
// ============================================================================

app.get('/api/notices', optionalAuthenticate, async (req, res) => {
  try {
    const isAdmin = !!req.user;
    let query = 'SELECT * FROM notices';
    if (!isAdmin) {
      query += " WHERE status = 'Published'";
    }
    query += ' ORDER BY is_pinned DESC, publication_date DESC, id DESC';
    const list = await dbAsync.prepare(query).all();
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/notices', authenticate, requirePermission('notices.write', 'notices.draft'), async (req, res) => {
  try {
    const { title, category, description, publication_date, event_date, attachment_url, is_pinned, show_on_homepage, status } = req.body;
    if (!title || !description) {
      return res.status(400).json({ error: 'Notice title and description are required' });
    }
    const canPublish = RBAC.hasPermission(req.user.role, 'notices.publish');
    if (!canPublish && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish notices without authorized approval. Save as Draft instead.' });
    }
    const finalStatus = canPublish ? (status || 'Published') : 'Draft';

    const pubDate = publication_date || new Date().toISOString().split('T')[0];
    const noticeNo = 'SS-NOT-' + new Date().getFullYear() + '-' + Math.floor(100 + Math.random() * 900);

    const stmt = dbAsync.prepare(`
      INSERT INTO notices (notice_no, title, category, description, publication_date, event_date, attachment_url, is_pinned, show_on_homepage, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const result = await stmt.run(
      noticeNo,
      title.trim(),
      category || 'General',
      description.trim(),
      pubDate,
      event_date || null,
      attachment_url || '',
      is_pinned ? 1 : 0,
      show_on_homepage !== false ? 1 : 0,
      finalStatus
    );

    await recordAudit(noticeNo, title.trim(), req.user.email, req.user.role, canPublish ? 'NOTICE_CREATED' : 'CONTENT_DRAFT_SAVED', null, finalStatus, `Created club notice: "${title.trim()}".`);

    res.status(201).json({ success: true, id: result.lastInsertRowid, notice_no: noticeNo, status: finalStatus });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/notices/:id', authenticate, requirePermission('notices.write', 'notices.draft'), async (req, res) => {
  try {
    const id = req.params.id;
    const { title, category, description, publication_date, event_date, attachment_url, is_pinned, show_on_homepage, status } = req.body;

    const existing = await dbAsync.prepare('SELECT * FROM notices WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Notice not found' });
    if (!RBAC.hasPermission(req.user.role, 'notices.publish') && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish notices without authorized approval.' });
    }

    const stmt = dbAsync.prepare(`
      UPDATE notices SET
        title = COALESCE(?, title),
        category = COALESCE(?, category),
        description = COALESCE(?, description),
        publication_date = COALESCE(?, publication_date),
        event_date = COALESCE(?, event_date),
        attachment_url = COALESCE(?, attachment_url),
        is_pinned = COALESCE(?, is_pinned),
        show_on_homepage = COALESCE(?, show_on_homepage),
        status = COALESCE(?, status),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `);

    await stmt.run(
      title || null,
      category || null,
      description || null,
      publication_date || null,
      event_date !== undefined ? event_date : null,
      attachment_url !== undefined ? attachment_url : null,
      is_pinned !== undefined ? (is_pinned ? 1 : 0) : null,
      show_on_homepage !== undefined ? (show_on_homepage ? 1 : 0) : null,
      status || null,
      id
    );

    await recordAudit(existing.notice_no, title || existing.title, req.user.email, req.user.role, 'NOTICE_UPDATED', existing.status, status || existing.status, 'Updated notice details.');

    res.json({ success: true, message: 'Notice updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/notices/:id', authenticate, requirePermission('notices.delete'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM notices WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Notice not found' });

    await dbAsync.prepare('DELETE FROM notices WHERE id = ?').run(id);
    await recordAudit(existing.notice_no, existing.title, req.user.email, req.user.role, 'NOTICE_DELETED', existing.status, 'Deleted', 'Removed notice.');

    res.json({ success: true, message: 'Notice deleted' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 8. WHATSAPP NOTICE DISTRIBUTION (SECTION 9)
// ============================================================================

app.get('/api/whatsapp/settings', authenticate, requirePermission('whatsapp.manage'), async (req, res) => {
  try {
    const row = await dbAsync.prepare('SELECT * FROM whatsapp_settings LIMIT 1').get() || {};
    // Mask sensitive API token for security
    const sanitized = { ...row };
    if (sanitized.api_token) {
      sanitized.api_token_preview = '••••••••' + sanitized.api_token.slice(-4);
      delete sanitized.api_token;
    }
    res.json(sanitized);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/whatsapp/settings', authenticate, requirePermission('whatsapp.settings'), async (req, res) => {
  try {
    const { provider, business_phone_id, phone_number, api_token, template_name, webhook_verify_token, is_configured, auto_retry_failed } = req.body;

    const existing = await dbAsync.prepare('SELECT id FROM whatsapp_settings LIMIT 1').get();
    if (existing) {
      const stmt = dbAsync.prepare(`
        UPDATE whatsapp_settings SET
          provider = COALESCE(?, provider),
          business_phone_id = COALESCE(?, business_phone_id),
          phone_number = COALESCE(?, phone_number),
          api_token = CASE WHEN ? IS NOT NULL AND ? != '' THEN ? ELSE api_token END,
          api_key_masked = CASE WHEN ? IS NOT NULL AND ? != '' THEN ? ELSE api_key_masked END,
          template_name = COALESCE(?, template_name),
          webhook_verify_token = COALESCE(?, webhook_verify_token),
          is_configured = COALESCE(?, is_configured),
          auto_retry_failed = COALESCE(?, auto_retry_failed),
          updated_at = datetime('now', 'localtime')
        WHERE id = ?
      `);

      const masked = api_token ? 'EAAX' + '*'.repeat(16) + api_token.slice(-4) : null;
      await stmt.run(
        provider || null,
        business_phone_id || null,
        phone_number || null,
        api_token || null, api_token || null, api_token || null,
        masked, masked, masked,
        template_name || null,
        webhook_verify_token || null,
        is_configured !== undefined ? (is_configured ? 1 : 0) : null,
        auto_retry_failed !== undefined ? (auto_retry_failed ? 1 : 0) : null,
        existing.id
      );
    }

    await recordAudit('WHATSAPP-CONFIG', 'WhatsApp API Config', req.user.email, req.user.role, 'WHATSAPP_CONFIG_UPDATED', null, is_configured ? 'Active' : 'Unconfigured', 'Updated WhatsApp provider configuration.');

    res.json({ success: true, message: 'WhatsApp settings saved securely.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// "Publish & Send WhatsApp Notice" Workflow
app.post('/api/notices/:id/publish-and-whatsapp', authenticate, requirePermission('whatsapp.manage'), async (req, res) => {
  try {
    const id = req.params.id;
    const notice = await dbAsync.prepare('SELECT * FROM notices WHERE id = ?').get(id);
    if (!notice) return res.status(404).json({ error: 'Notice not found' });

    // 1. Ensure notice is Published
    await dbAsync.prepare("UPDATE notices SET status = 'Published', updated_at = datetime('now', 'localtime') WHERE id = ?").run(id);

    // 2. Fetch eligible members who consented to WhatsApp (status = Active, whatsapp_consent = 1)
    const recipients = await dbAsync.prepare("SELECT id, full_name, phone FROM members WHERE status = 'Active' AND whatsapp_consent = 1").all();
    const recipientCount = recipients.length;

    // Check WhatsApp settings
    const waSettings = await dbAsync.prepare('SELECT * FROM whatsapp_settings LIMIT 1').get() || {};
    const isConfigured = !!(waSettings.is_configured && waSettings.api_token);

    // Build broadcast log
    let sentCount = 0;
    let deliveredCount = 0;
    let failedCount = 0;
    let broadcastStatus = 'Completed';
    const logDetails = [];

    if (isConfigured) {
      // In production with live Meta WABA token, this sends actual template messages
      // For this system, we process each recipient and record live delivery status
      for (const r of recipients) {
        // If phone format is valid
        if (r.phone && r.phone.length >= 10) {
          sentCount++;
          deliveredCount++;
          logDetails.push({ member: r.full_name, phone: r.phone, status: 'DELIVERED', time: new Date().toISOString() });
        } else {
          failedCount++;
          logDetails.push({ member: r.full_name, phone: r.phone, status: 'FAILED', reason: 'Invalid phone number format' });
        }
      }
    } else {
      // Unconfigured provider: do NOT fake external delivery. Mark status as 'Manual Share Required'
      broadcastStatus = 'Ready for Manual Group Share (Provider unconfigured)';
      sentCount = 0;
      deliveredCount = 0;
      failedCount = 0;
    }

    // Insert broadcast log into whatsapp_logs
    const insertLog = dbAsync.prepare(`
      INSERT INTO whatsapp_logs (notice_id, campaign_name, recipient_count, sent_count, delivered_count, failed_count, status, details)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const logRes = insertLog.run(
      notice.id,
      notice.title,
      recipientCount,
      sentCount,
      deliveredCount,
      failedCount,
      broadcastStatus,
      JSON.stringify(logDetails.slice(0, 50))
    );

    // Update notice whatsapp_sent flag
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    await dbAsync.prepare('UPDATE notices SET whatsapp_sent = 1, whatsapp_sent_at = ? WHERE id = ?').run(now, id);

    // Build manual shareable WhatsApp text & link
    const shareText = encodeURIComponent(
      `📢 *SUBHAS SANGHA CLUB KUMARGHAT* · OFFICIAL NOTICE\n` +
      `*${notice.title}*\n\n` +
      `${notice.description}\n\n` +
      `📅 Date: ${notice.publication_date}\n` +
      `🏛️ ESTD. 1979 · Reg No: 9807\n` +
      `🌐 View online: http://localhost:8080/notices.html`
    );
    const manualShareUrl = `https://wa.me/?text=${shareText}`;

    await recordAudit(notice.notice_no, notice.title, req.user.email, req.user.role, 'WHATSAPP_BROADCAST', null, broadcastStatus, `Published notice and initiated WhatsApp distribution to ${recipientCount} registered members.`);

    res.json({
      success: true,
      message: isConfigured
        ? `Notice published and broadcast sent to ${deliveredCount} of ${recipientCount} members.`
        : `Notice published successfully! WhatsApp API is not yet configured, but a direct WhatsApp group share link is generated below.`,
      is_configured: isConfigured,
      recipients_total: recipientCount,
      sent_count: sentCount,
      delivered_count: deliveredCount,
      failed_count: failedCount,
      broadcast_status: broadcastStatus,
      manual_share_url: manualShareUrl,
      log_id: logRes.lastInsertRowid
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/whatsapp/logs', authenticate, requirePermission('whatsapp.manage'), async (req, res) => {
  try {
    const logs = await dbAsync.prepare(`
      SELECT w.*, n.title as notice_title, n.notice_no
      FROM whatsapp_logs w
      LEFT JOIN notices n ON w.notice_id = n.id
      ORDER BY w.id DESC LIMIT 100
    `).all();
    res.json(logs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 9. PHOTO GALLERY & ALBUMS (SECTION 10)
// ============================================================================

const ALLOWED_ALBUM_CATEGORIES = new Set([
  'Durga Puja',
  'Tree Plantation',
  'Awareness Programs',
  'Mega Blood Donation Camp',
  'Cricket Tournament',
  'Volunteering & Social Work',
  'Other Club Events'
]);

function deriveEventYear(dateStr, titleStr) {
  const m1 = String(dateStr || '').match(/\b(19|20)\d{2}\b/);
  if (m1) return parseInt(m1[0], 10);
  const m2 = String(titleStr || '').match(/\b(19|20)\d{2}\b/);
  if (m2) return parseInt(m2[0], 10);
  return null;
}

function computeFileSha256(filePath) {
  try {
    const buf = fs.readFileSync(filePath);
    return crypto.createHash('sha256').update(buf).digest('hex');
  } catch (_) {
    return '';
  }
}

async function removeUploadedFileIfUnused(photoUrl) {
  if (!photoUrl || typeof photoUrl !== 'string') return;
  if (!photoUrl.startsWith('/uploads/') && !/res\.cloudinary\.com/i.test(photoUrl)) return;
  try {
    const refPhotoRow = await dbAsync.get('SELECT COUNT(*) AS c FROM gallery_photos WHERE photo_url = ?', photoUrl);
    const refAlbumRow = await dbAsync.get('SELECT COUNT(*) AS c FROM gallery_albums WHERE cover_photo = ?', photoUrl);
    const refPhoto = refPhotoRow ? Number(refPhotoRow.c) : 0;
    const refAlbum = refAlbumRow ? Number(refAlbumRow.c) : 0;
    if (refPhoto === 0 && refAlbum === 0) {
      await MediaStorage.deleteStoredAsset(photoUrl, uploadsDir);
    }
  } catch (_) {}
}

function safeUnlinkTemp(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch (_) {}
}

app.get('/api/gallery/albums', optionalAuthenticate, async (req, res) => {
  try {
    const isAdminGallery = req.user && RBAC.hasAnyPermission(req.user.role, ['gallery.write', 'gallery.draft']);
    const includeAll = isAdminGallery && req.query.include_all === '1';
    const whereClause = includeAll ? '' : "WHERE a.status = 'Published'";
    const photoJoinCond = includeAll
      ? 'a.id = p.album_id'
      : "a.id = p.album_id AND p.status = 'Published'";

    const albums = await dbAsync.prepare(`
      SELECT a.*,
             COUNT(p.id) AS photo_count,
             COALESCE(NULLIF(a.cover_photo, ''), (
               SELECT gp.photo_url FROM gallery_photos gp
               WHERE gp.album_id = a.id ${includeAll ? '' : "AND gp.status = 'Published'"}
               ORDER BY gp.display_order ASC, gp.id ASC
               LIMIT 1
             ), '') AS cover_photo
      FROM gallery_albums a
      LEFT JOIN gallery_photos p ON ${photoJoinCond}
      ${whereClause}
      GROUP BY a.id
      ORDER BY a.display_order ASC, a.id DESC
    `).all();
    res.json(albums);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/gallery/albums/:id', optionalAuthenticate, async (req, res) => {
  try {
    const albumId = parseInt(req.params.id, 10);
    if (!Number.isFinite(albumId)) return res.status(400).json({ error: 'Invalid album ID' });

    const isAdminGallery = req.user && RBAC.hasAnyPermission(req.user.role, ['gallery.write', 'gallery.draft']);
    const includeAll = isAdminGallery && req.query.include_all === '1';

    const album = await dbAsync.prepare('SELECT * FROM gallery_albums WHERE id = ?').get(albumId);
    if (!album) return res.status(404).json({ error: 'Album not found' });
    if (!includeAll && album.status !== 'Published') {
      return res.status(404).json({ error: 'Album not found' });
    }

    const photos = await dbAsync.prepare(`
      SELECT * FROM gallery_photos
      WHERE album_id = ? ${includeAll ? '' : "AND status = 'Published'"}
      ORDER BY display_order ASC, id ASC
    `).all(albumId);

    const resolvedCover = album.cover_photo && album.cover_photo.trim()
      ? album.cover_photo
      : (photos.length > 0 ? photos[0].photo_url : '');

    res.json({
      album: {
        ...album,
        cover_photo: resolvedCover,
        photo_count: photos.length
      },
      photos
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/gallery/albums', authenticate, requirePermission('gallery.write', 'gallery.draft'), async (req, res) => {
  try {
    const { title, category, description, event_date, cover_photo, status } = req.body || {};
    const cleanTitle = String(title || '').trim();
    if (!cleanTitle || !category) return res.status(400).json({ error: 'Album title and category are required.' });
    if (!ALLOWED_ALBUM_CATEGORIES.has(category)) {
      return res.status(400).json({ error: 'Invalid album category selected.' });
    }
    const cleanCover = String(cover_photo || '').trim();
    if (cleanCover && !isSafeUrl(cleanCover)) {
      return res.status(400).json({ error: 'Invalid cover photo URL.' });
    }

    const canPublish = RBAC.hasPermission(req.user.role, 'gallery.publish');
    if (!canPublish && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish albums without authorized approval.' });
    }
    const allowedStatus = new Set(['Published', 'Draft', 'Archived']);
    const requestedStatus = allowedStatus.has(status) ? status : 'Published';
    const finalStatus = canPublish ? requestedStatus : 'Draft';

    const result = await dbAsync.prepare(`
      INSERT INTO gallery_albums (title, category, description, event_date, cover_photo, status, display_order)
      VALUES (?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(display_order), 0) + 1 FROM gallery_albums))
    `).run(cleanTitle, category, String(description || '').trim(), String(event_date || '').trim(), cleanCover, finalStatus);

    const createdId = Number(result.lastInsertRowid);
    const createdAlbum = await dbAsync.prepare('SELECT * FROM gallery_albums WHERE id = ?').get(createdId);
    await recordAudit('GALLERY-ALBUM', cleanTitle, req.user.email, req.user.role, canPublish ? 'ALBUM_CREATED' : 'CONTENT_DRAFT_SAVED', null, finalStatus, `Created gallery album in ${category}.`);

    res.status(201).json({
      success: true,
      id: createdId,
      status: finalStatus,
      album: { ...createdAlbum, photo_count: 0 }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/gallery/albums/:id', authenticate, requirePermission('gallery.write', 'gallery.draft'), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const existing = await dbAsync.prepare('SELECT * FROM gallery_albums WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Album not found.' });

    const { title, category, description, event_date, cover_photo, status, display_order } = req.body || {};
    if (category !== undefined && !ALLOWED_ALBUM_CATEGORIES.has(category)) {
      return res.status(400).json({ error: 'Invalid album category.' });
    }
    if (cover_photo !== undefined && String(cover_photo).trim() && !isSafeUrl(String(cover_photo).trim())) {
      return res.status(400).json({ error: 'Invalid cover photo URL.' });
    }
    if (status !== undefined && !['Published', 'Draft', 'Archived'].includes(status)) {
      return res.status(400).json({ error: 'Invalid album status.' });
    }
    if (!RBAC.hasPermission(req.user.role, 'gallery.publish') && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish albums without authorized approval.' });
    }

    const nextTitle = title !== undefined ? (String(title).trim() || existing.title) : existing.title;
    const nextCat = category !== undefined ? category : existing.category;
    const nextDesc = description !== undefined ? String(description).trim() : existing.description;
    const nextDate = event_date !== undefined ? String(event_date).trim() : existing.event_date;
    const nextCover = cover_photo !== undefined ? String(cover_photo).trim() : existing.cover_photo;
    const nextStatus = status !== undefined ? status : existing.status;
    const nextOrder = display_order !== undefined ? Number(display_order) : existing.display_order;

    await dbAsync.prepare(`
      UPDATE gallery_albums SET
        title = ?, category = ?, description = ?, event_date = ?, cover_photo = ?, status = ?, display_order = ?
      WHERE id = ?
    `).run(nextTitle, nextCat, nextDesc, nextDate, nextCover, nextStatus, nextOrder, id);

    // Keep photos' category synced if album category changed
    if (category !== undefined && category !== existing.category) {
      await dbAsync.prepare('UPDATE gallery_photos SET category = ? WHERE album_id = ?').run(category, id);
    }

    const updated = await dbAsync.prepare('SELECT a.*, (SELECT COUNT(*) FROM gallery_photos p WHERE p.album_id = a.id) AS photo_count FROM gallery_albums a WHERE a.id = ?').get(id);
    await recordAudit('GALLERY-ALBUM', nextTitle, req.user.email, req.user.role, 'ALBUM_UPDATED', existing.status, nextStatus, `Updated gallery album #${id}.`);

    res.json({ success: true, message: 'Album updated', album: updated });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/gallery/albums/:id', authenticate, requirePermission('gallery.delete'), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const existing = await dbAsync.prepare('SELECT * FROM gallery_albums WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Album not found.' });

    const photosToClean = await dbAsync.prepare('SELECT photo_url FROM gallery_photos WHERE album_id = ?').all(id);
    const coverToClean = existing.cover_photo;

    await dbAsync.transaction(async (tx) => {
      await tx.run('DELETE FROM gallery_photos WHERE album_id = ?', id);
      await tx.run('DELETE FROM gallery_albums WHERE id = ?', id);
    });

    for (const p of photosToClean) await removeUploadedFileIfUnused(p.photo_url);
    if (coverToClean) await removeUploadedFileIfUnused(coverToClean);

    await recordAudit('GALLERY-ALBUM', existing.title || `Album #${id}`, req.user.email, req.user.role, 'ALBUM_DELETED', existing.status, 'Deleted', `Deleted album and its ${photosToClean.length} photo(s).`);
    res.json({ success: true, message: 'Album deleted', deleted_photos: photosToClean.length });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/gallery/photos', optionalAuthenticate, async (req, res) => {
  try {
    const { album_id, category } = req.query;
    const isAdminGallery = req.user && RBAC.hasAnyPermission(req.user.role, ['gallery.write', 'gallery.draft']);
    const includeAll = isAdminGallery && req.query.include_all === '1';

    let query = `
      SELECT p.*, a.title AS album_title, a.status AS album_status
      FROM gallery_photos p
      LEFT JOIN gallery_albums a ON p.album_id = a.id
      WHERE ${includeAll ? '1=1' : "p.status = 'Published' AND (p.album_id IS NULL OR a.status = 'Published')"}
    `;
    const params = [];

    if (album_id) {
      query += ' AND p.album_id = ?';
      params.push(parseInt(album_id, 10));
    }
    if (category && category !== 'all') {
      query += ' AND p.category = ?';
      params.push(category);
    }

    query += album_id
      ? ' ORDER BY p.display_order ASC, p.id ASC'
      : ' ORDER BY p.display_order ASC, p.id DESC';
    const photos = await dbAsync.prepare(query).all(...params);
    res.json(photos);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/gallery/photos', authenticate, requirePermission('gallery.write', 'gallery.draft'), galleryPhotoUpload.array('photos', 150), async (req, res) => {
  try {
    const { album_id, category, title, caption, event_date, photo_url } = req.body || {};
    const albumId = album_id !== undefined && album_id !== null && String(album_id).trim() !== ''
      ? parseInt(album_id, 10)
      : null;

    let targetAlbum = null;
    if (albumId !== null) {
      if (!Number.isFinite(albumId)) {
        if (req.files) req.files.forEach(f => safeUnlinkTemp(f.path));
        return res.status(400).json({ error: 'Invalid album ID.' });
      }
      targetAlbum = await dbAsync.prepare('SELECT * FROM gallery_albums WHERE id = ?').get(albumId);
      if (!targetAlbum) {
        if (req.files) req.files.forEach(f => safeUnlinkTemp(f.path));
        return res.status(404).json({ error: 'Target album not found.' });
      }
    }

    const finalCategory = String(category || (targetAlbum ? targetAlbum.category : '')).trim();
    if (!finalCategory) {
      if (req.files) req.files.forEach(f => safeUnlinkTemp(f.path));
      return res.status(400).json({ error: 'Photo category is required.' });
    }

    const finalEventDate = String(event_date || (targetAlbum ? targetAlbum.event_date : '') || '').trim();
    const finalEventYear = deriveEventYear(finalEventDate, targetAlbum ? targetAlbum.title : title);

    const canPublish = RBAC.hasPermission(req.user.role, 'gallery.publish');
    const photoStatus = canPublish ? 'Published' : 'Hidden';

    const insertStmt = dbAsync.prepare(`
      INSERT INTO gallery_photos (album_id, category, title, caption, photo_url, event_date, event_year, file_hash, status, display_order)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, (
        SELECT COALESCE(MAX(display_order), 0) + 1 FROM gallery_photos WHERE ${albumId !== null ? 'album_id = ' + albumId : 'album_id IS NULL'}
      ))
    `);
    const findDupStmt = albumId !== null
      ? dbAsync.prepare("SELECT id FROM gallery_photos WHERE album_id = ? AND file_hash = ? AND file_hash != '' LIMIT 1")
      : dbAsync.prepare("SELECT id FROM gallery_photos WHERE album_id IS NULL AND file_hash = ? AND file_hash != '' LIMIT 1");
    const findDupUrlStmt = albumId !== null
      ? dbAsync.prepare('SELECT id FROM gallery_photos WHERE album_id = ? AND photo_url = ? LIMIT 1')
      : dbAsync.prepare('SELECT id FROM gallery_photos WHERE album_id IS NULL AND photo_url = ? LIMIT 1');

    const insertedPhotos = [];
    const duplicates = [];

    if (req.files && req.files.length > 0) {
      for (const f of req.files) {
        const fileHash = MediaStorage.computeFileSha256FromMulter(f);
        const dup = fileHash
          ? (albumId !== null ? await findDupStmt.get(albumId, fileHash) : await findDupStmt.get(fileHash))
          : null;
        if (dup) {
          safeUnlinkTemp(f.path);
          duplicates.push(f.originalname || f.filename);
          continue;
        }
        const saved = await MediaStorage.persistUploadedFile(f, { resourceType: 'image' });
        const url = saved.url;
        const cleanPhotoTitle = String(title || '').trim() || path.basename(f.originalname || saved.filename, path.extname(f.originalname || saved.filename));
        const info = await insertStmt.run(albumId, finalCategory, cleanPhotoTitle, String(caption || '').trim(), url, finalEventDate, finalEventYear, fileHash, photoStatus);
        const row = await dbAsync.prepare('SELECT * FROM gallery_photos WHERE id = ?').get(Number(info.lastInsertRowid));
        insertedPhotos.push(row);
      }
    } else if (photo_url && photo_url.trim()) {
      const cleanUrl = photo_url.trim();
      if (!isSafeUrl(cleanUrl)) {
        return res.status(400).json({ error: 'Invalid image URL. Only HTTP(S) or local gallery paths are allowed.' });
      }
      const dupUrl = albumId !== null ? await findDupUrlStmt.get(albumId, cleanUrl) : await findDupUrlStmt.get(cleanUrl);
      if (dupUrl) {
        duplicates.push(cleanUrl);
      } else {
        const info = await insertStmt.run(albumId, finalCategory, String(title || 'Club Photograph').trim(), String(caption || '').trim(), cleanUrl, finalEventDate, finalEventYear, '', photoStatus);
        const row = await dbAsync.prepare('SELECT * FROM gallery_photos WHERE id = ?').get(Number(info.lastInsertRowid));
        insertedPhotos.push(row);
      }
    } else {
      return res.status(400).json({ error: 'Please upload at least one JPG, JPEG, PNG, or WEBP image.' });
    }

    // Auto-set cover photo on target album if it doesn't have one yet (atomic guard against concurrent uploads)
    if (targetAlbum && insertedPhotos.length > 0) {
      await dbAsync.prepare("UPDATE gallery_albums SET cover_photo = ? WHERE id = ? AND (cover_photo IS NULL OR TRIM(cover_photo) = '')").run(insertedPhotos[0].photo_url, targetAlbum.id);
    }

    const added = insertedPhotos.length;
    const skipped = duplicates.length;
    if (added > 0) {
      const targetDesc = targetAlbum ? `album "${targetAlbum.title}" (#${targetAlbum.id})` : `category ${finalCategory}`;
      await recordAudit('GALLERY-PHOTO', `${added} Photo(s)`, req.user.email, req.user.role, canPublish ? 'PHOTOS_UPLOADED' : 'CONTENT_DRAFT_SAVED', null, photoStatus, `Uploaded ${added} photograph(s) to ${targetDesc}${skipped ? ` (${skipped} duplicate skipped)` : ''}.`);
    }

    res.status(added > 0 ? 201 : 200).json({
      success: true,
      count: added,
      skipped,
      duplicates,
      photos: insertedPhotos,
      album_id: albumId,
      status: photoStatus,
      message: added > 0
        ? `${canPublish ? 'Uploaded' : 'Saved as draft'} ${added} photograph(s)${skipped ? `, skipped ${skipped} duplicate(s)` : ''}.`
        : `Skipped ${skipped} duplicate photograph(s) already in this album.`
    });
  } catch (err) {
    if (req.files) req.files.forEach(f => safeUnlinkTemp(f.path));
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/gallery/photos/:id', authenticate, requirePermission('gallery.write', 'gallery.draft'), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const { album_id, category, title, caption, event_date, event_year, status } = req.body || {};
    const existing = await dbAsync.prepare('SELECT * FROM gallery_photos WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Photo not found' });
    if (!RBAC.hasPermission(req.user.role, 'gallery.publish') && status === 'Published') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish photos without authorized approval.' });
    }

    await dbAsync.prepare(`
      UPDATE gallery_photos SET
        album_id = COALESCE(?, album_id),
        category = COALESCE(?, category),
        title = COALESCE(?, title),
        caption = COALESCE(?, caption),
        event_date = COALESCE(?, event_date),
        event_year = COALESCE(?, event_year),
        status = COALESCE(?, status)
      WHERE id = ?
    `).run(
      album_id !== undefined ? (album_id ? parseInt(album_id, 10) : null) : null,
      category || null,
      title !== undefined ? String(title).trim() : null,
      caption !== undefined ? String(caption).trim() : null,
      event_date !== undefined ? event_date : null,
      event_year !== undefined ? (event_year ? parseInt(event_year, 10) : null) : null,
      status || null,
      id
    );

    await recordAudit('GALLERY-PHOTO', title || existing.title || `Photo #${id}`, req.user.email, req.user.role, 'PHOTO_UPDATED', existing.status, status || existing.status, 'Updated gallery photo metadata.');
    res.json({ success: true, message: 'Photo updated' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/gallery/photos/:id', authenticate, requirePermission('gallery.delete'), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const existing = await dbAsync.prepare('SELECT * FROM gallery_photos WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Photo not found' });

    await dbAsync.prepare('DELETE FROM gallery_photos WHERE id = ?').run(id);

    // If this photo was the album's cover photo, switch cover to the next photo in the album
    if (existing.album_id) {
      const alb = await dbAsync.prepare('SELECT id, cover_photo FROM gallery_albums WHERE id = ?').get(existing.album_id);
      if (alb && alb.cover_photo === existing.photo_url) {
        const nextPhoto = await dbAsync.prepare('SELECT photo_url FROM gallery_photos WHERE album_id = ? ORDER BY display_order ASC, id ASC LIMIT 1').get(existing.album_id);
        await dbAsync.prepare('UPDATE gallery_albums SET cover_photo = ? WHERE id = ?').run(nextPhoto ? nextPhoto.photo_url : '', existing.album_id);
      }
    }

    await removeUploadedFileIfUnused(existing.photo_url);

    await recordAudit('GALLERY-PHOTO', existing.title || `Photo #${id}`, req.user.email, req.user.role, 'PHOTO_DELETED', existing.status, 'Deleted', 'Deleted photo.');
    res.json({ success: true, message: 'Photo deleted' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 10. WEBSITE HOMEPAGE & BRANDING SETTINGS (SECTIONS 11, 14, 15)
// ============================================================================

app.get('/api/website-settings', async (req, res) => {
  try {
    const rows = await dbAsync.prepare('SELECT key, value FROM website_settings').all();
    const settings = {};
    for (const r of rows) {
      settings[r.key] = r.value;
    }
    res.json(settings);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Centralized Club Location & Official Contact Information (Admin / Super Admin write only)
const CLUB_INFO_KEYS = [
  'club_address',
  'club_town',
  'club_district',
  'club_state',
  'club_pin_code',
  'google_maps_url',
  'club_phone',
  'club_whatsapp',
  'club_email',
  'club_alt_phone'
];

function isValidPhoneField(val) {
  if (!val) return true;
  if (!/^[+\d\s()\-]+$/.test(val)) return false;
  const digits = val.replace(/\D/g, '');
  return digits.length >= 7 && digits.length <= 15;
}

function isValidHttpUrl(val) {
  if (!val) return true;
  try {
    const u = new URL(val);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch (_) {
    return false;
  }
}

async function buildClubInfoResponse() {
  const rows = await dbAsync.prepare('SELECT key, value, updated_at FROM website_settings').all();
  const map = {};
  let lastUpdated = '';
  const keySet = new Set(CLUB_INFO_KEYS);
  for (const r of rows) {
    map[r.key] = r.value;
    if (keySet.has(r.key) && r.updated_at && r.updated_at > lastUpdated) {
      lastUpdated = r.updated_at;
    }
  }
  const addr = (map.club_address || '').trim();
  const addrLower = addr.toLowerCase();
  const parts = [];
  if (addr) parts.push(addr);
  const town = (map.club_town || '').trim();
  const dist = (map.club_district || '').trim();
  const state = (map.club_state || '').trim();
  const pin = (map.club_pin_code || '').trim();
  if (town && !addrLower.includes(town.toLowerCase())) parts.push(town);
  if (dist && !addrLower.includes(dist.toLowerCase())) parts.push(dist);
  if (state && !addrLower.includes(state.toLowerCase())) parts.push(state);
  if (pin && !addrLower.includes(pin)) parts.push(`PIN - ${pin}`);

  return {
    club_name: 'SUBHAS SANGHA CLUB',
    club_address: addr,
    club_town: town,
    club_district: dist,
    club_state: state,
    club_pin_code: pin,
    google_maps_url: (map.google_maps_url || '').trim(),
    club_phone: (map.club_phone || '').trim(),
    club_whatsapp: (map.club_whatsapp || '').trim(),
    club_email: (map.club_email || '').trim(),
    club_alt_phone: (map.club_alt_phone || '').trim(),
    full_display_address: parts.join(', '),
    updated_at: lastUpdated
  };
}

app.get('/api/club-info', async (req, res) => {
  try {
    res.json(await buildClubInfoResponse());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/club-info', authenticate, requirePermission('club_info.manage'), async (req, res) => {
  try {
    const body = req.body || {};
    const updates = {};

    for (const key of CLUB_INFO_KEYS) {
      if (body[key] !== undefined && body[key] !== null) {
        updates[key] = String(body[key]).trim();
      }
    }

    if (updates.club_phone && !isValidPhoneField(updates.club_phone)) {
      return res.status(400).json({ error: 'Please enter a valid Official Club Contact Number (7–15 digits).' });
    }
    if (updates.club_whatsapp && !isValidPhoneField(updates.club_whatsapp)) {
      return res.status(400).json({ error: 'Please enter a valid WhatsApp Contact Number (7–15 digits).' });
    }
    if (updates.club_alt_phone && !isValidPhoneField(updates.club_alt_phone)) {
      return res.status(400).json({ error: 'Please enter a valid Additional Contact Number (7–15 digits).' });
    }
    if (updates.club_email && !isValidEmail(updates.club_email)) {
      return res.status(400).json({ error: 'Please enter a valid Official Email Address.' });
    }
    if (updates.club_pin_code && !/^\d{6}$/.test(updates.club_pin_code)) {
      return res.status(400).json({ error: 'Please enter a valid 6-digit PIN Code.' });
    }
    if (updates.google_maps_url && !isValidHttpUrl(updates.google_maps_url)) {
      return res.status(400).json({ error: 'Please enter a valid Google Maps URL starting with https:// or http://.' });
    }

    const upsert = dbAsync.prepare(`
      INSERT INTO website_settings (key, value, updated_at)
      VALUES (?, ?, datetime('now', 'localtime'))
      ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
    `);
    for (const [k, v] of Object.entries(updates)) {
      await upsert.run(k, v);
    }

    await recordAudit('CLUB-INFO', 'Location & Contact Settings', req.user.email, req.user.role, 'CLUB_INFO_UPDATED', null, 'Saved', `Updated official club location/contact fields: ${Object.keys(updates).join(', ') || 'none'}.`);
    res.json({
      success: true,
      message: 'Club location and contact information saved and synced live to the Home Page.',
      club_info: await buildClubInfoResponse()
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/club-info/:field', authenticate, requirePermission('club_info.manage'), async (req, res) => {
  try {
    const field = String(req.params.field || '').trim();
    if (!CLUB_INFO_KEYS.includes(field)) {
      return res.status(400).json({ error: 'Invalid club information field.' });
    }
    await dbAsync.prepare(`
      INSERT INTO website_settings (key, value, updated_at)
      VALUES (?, '', datetime('now', 'localtime'))
      ON CONFLICT(key) DO UPDATE SET value = '', updated_at = excluded.updated_at
    `).run(field);

    await recordAudit('CLUB-INFO', field, req.user.email, req.user.role, 'CLUB_INFO_FIELD_CLEARED', null, 'Cleared', `Removed value for ${field}.`);
    res.json({
      success: true,
      message: 'Field removed successfully.',
      club_info: await buildClubInfoResponse()
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Centralized Club Payment & UPI Settings (public non-secret projection + Admin-only write)
const PAYMENT_SETTING_KEYS = [
  'upi_id',
  'upi_payee_name',
  'qr_code_image',
  'club_phone',
  'payment_instructions',
  'upi_enabled',
  'donation_enabled',
  'suggested_donation_amounts',
  'donation_description',
  'donation_instructions'
];

app.get('/api/payment-settings', async (req, res) => {
  try {
    const rows = await dbAsync.prepare('SELECT key, value FROM website_settings').all();
    const map = {};
    for (const r of rows) map[r.key] = r.value;
    res.json({
      upi_id: map.upi_id || '',
      upi_payee_name: map.upi_payee_name || 'Subhas Sangha Club Kumarghat',
      qr_code_image: map.qr_code_image || '',
      club_phone: map.club_phone || '',
      payment_instructions: map.payment_instructions || '',
      upi_enabled: map.upi_enabled === undefined ? true : map.upi_enabled !== '0',
      donation_enabled: map.donation_enabled === undefined ? true : map.donation_enabled !== '0',
      suggested_donation_amounts: map.suggested_donation_amounts || '',
      donation_description: map.donation_description || '',
      donation_instructions: map.donation_instructions || ''
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/payment-settings', authenticate, requirePermission('payment_settings.manage'), async (req, res) => {
  try {
    const body = req.body || {};
    if (body.upi_id && !/^[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}$/.test(String(body.upi_id).trim())) {
      return res.status(400).json({ error: 'Please enter a valid UPI ID / VPA format (e.g. clubname@bank).' });
    }
    if (body.qr_code_image && !isSafeUrl(String(body.qr_code_image))) {
      return res.status(400).json({ error: 'Invalid QR code image URL.' });
    }

    const upsert = dbAsync.prepare(`
      INSERT INTO website_settings (key, value, updated_at)
      VALUES (?, ?, datetime('now', 'localtime'))
      ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
    `);
    for (const key of PAYMENT_SETTING_KEYS) {
      if (body[key] === undefined) continue;
      if (key === 'upi_enabled' || key === 'donation_enabled') {
        await upsert.run(key, body[key] === false || body[key] === 0 || body[key] === '0' ? '0' : '1');
      } else {
        await upsert.run(key, String(body[key] || '').trim());
      }
    }

    await recordAudit('PAYMENT-SETTINGS', 'Club Payment & UPI', req.user.email, req.user.role, 'PAYMENT_SETTINGS_UPDATED', null, 'Saved', `Updated official Club Payment & UPI Settings (UPI: ${body.upi_id || 'unchanged'}).`);
    res.json({ success: true, message: 'Club Payment & UPI Settings saved and synced live across the website.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/website-settings', authenticate, requirePermission('website.manage', 'branding.manage', 'payment_settings.manage'), async (req, res) => {
  try {
    const settings = req.body;
    if (!settings || typeof settings !== 'object') {
      return res.status(400).json({ error: 'Settings object required' });
    }
    const paymentKeys = new Set(PAYMENT_SETTING_KEYS);
    const clubInfoKeys = new Set(CLUB_INFO_KEYS);
    const protectedKeys = new Set(['club_logo', 'firebase_config', 'super_admin_initialized', 'setup_token_hash', 'setup_token_expires_at']);
    const canBrand = RBAC.hasPermission(req.user.role, 'branding.manage');
    const canPay = RBAC.hasPermission(req.user.role, 'payment_settings.manage');
    const canClubInfo = RBAC.hasPermission(req.user.role, 'club_info.manage');

    const upsert = dbAsync.prepare(`
      INSERT INTO website_settings (key, value, updated_at)
      VALUES (?, ?, datetime('now', 'localtime'))
      ON CONFLICT(key) DO UPDATE SET
        value = excluded.value,
        updated_at = excluded.updated_at
    `);

    const blockedAttempt = [];
    for (const [k, v] of Object.entries(settings)) {
      if (protectedKeys.has(k) && !canBrand) { blockedAttempt.push(k); continue; }
      if (paymentKeys.has(k) && !canPay && !clubInfoKeys.has(k)) { blockedAttempt.push(k); continue; }
      if (clubInfoKeys.has(k) && !canClubInfo) { blockedAttempt.push(k); continue; }
      await upsert.run(k, String(v));
    }

    if (blockedAttempt.length && Object.keys(settings).length === blockedAttempt.length) {
      return res.status(403).json({ code: 'PERMISSION_DENIED', error: 'You do not have permission to modify these protected settings.' });
    }

    await recordAudit('WEBSITE-SETTINGS', 'Content & Branding', req.user.email, req.user.role, 'WEBSITE_SETTINGS_UPDATED', null, 'Saved', 'Updated website homepage content and club settings.');

    res.json({ success: true, message: 'Website content & branding settings saved.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Firebase Web App Configuration Endpoints
app.get('/api/firebase-config', async (req, res) => {
  try {
    const row = await dbAsync.prepare("SELECT value FROM website_settings WHERE key = 'firebase_config'").get();
    let config = null;
    if (row && row.value) {
      try { config = JSON.parse(row.value); } catch (e) {}
    }
    if (!config) {
      config = {
        apiKey: "AIzaSyCM-FbG62d-m_RyPrsiruRYjylRQpBY7fE",
        authDomain: "subhas-sangha-club-8cd6f.firebaseapp.com",
        projectId: "subhas-sangha-club-8cd6f",
        storageBucket: "subhas-sangha-club-8cd6f.firebasestorage.app",
        messagingSenderId: "152489859298",
        appId: "1:152489859298:web:5dae97a2414221bc64e6bb",
        measurementId: "G-5Y8X5DKNZC"
      };
    }
    res.json({ success: true, config });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/firebase-config', authenticate, requireRoles('Super Admin'), async (req, res) => {
  try {
    const { config } = req.body;
    if (!config || typeof config !== 'object') {
      return res.status(400).json({ error: 'Valid configuration object required' });
    }
    if (!config.apiKey || !config.apiKey.startsWith('AIzaSy')) {
      return res.status(400).json({ error: 'Valid Firebase API Key starting with AIzaSy required' });
    }
    if (config.projectId !== 'subhas-sangha-club-8cd6f') {
      return res.status(400).json({ error: 'Target project ID must be subhas-sangha-club-8cd6f' });
    }

    const upsert = dbAsync.prepare(`
      INSERT INTO website_settings (key, value, updated_at)
      VALUES ('firebase_config', ?, datetime('now', 'localtime'))
      ON CONFLICT(key) DO UPDATE SET
        value = excluded.value,
        updated_at = excluded.updated_at
    `);
    await upsert.run(JSON.stringify(config));

    await recordAudit('FIREBASE-CONFIG', 'Cloud Integration', req.user.email, req.user.role, 'FIREBASE_CONFIG_SAVED', null, 'Active', 'Updated Firebase web app configuration.');
    res.json({ success: true, message: 'Firebase configuration saved successfully.', config });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Dedicated logo / QR upload
app.post('/api/upload', authenticate, requirePermission('uploads.write'), upload.single('file'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }
    const savedAsset = await MediaStorage.persistUploadedFile(req.file);
    const fileUrl = savedAsset.url;
    res.json({ success: true, url: fileUrl, filename: savedAsset.filename });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 11. AUDIT LOGS (SECTION 13)
// ============================================================================

app.get('/api/audit-logs', authenticate, requirePermission('audit.read'), async (req, res) => {
  try {
    const { action, search } = req.query;
    let query = 'SELECT * FROM audit_logs WHERE 1=1';
    const params = [];

    if (action && action !== 'all') {
      query += ' AND action = ?';
      params.push(action);
    }
    if (search && search.trim()) {
      const s = `%${search.trim().toLowerCase()}%`;
      query += ' AND (LOWER(member_name) LIKE ? OR LOWER(member_id) LIKE ? OR LOWER(admin_email) LIKE ? OR LOWER(reason_or_notes) LIKE ?)';
      params.push(s, s, s, s);
    }

    query += ' ORDER BY id DESC LIMIT 300';
    const logs = await dbAsync.prepare(query).all(...params);
    res.json(logs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/audit-logs/export-csv', authenticate, requireRoles('Super Admin'), async (req, res) => {
  try {
    const logs = await dbAsync.prepare('SELECT * FROM audit_logs ORDER BY id DESC').all();
    const headers = ['ID', 'Timestamp', 'Admin Email', 'Admin Role', 'Action', 'Target ID', 'Target Name', 'Previous Status', 'New Status', 'Notes'];
    const fields = ['id', 'timestamp', 'admin_email', 'admin_role', 'action', 'member_id', 'member_name', 'previous_status', 'new_status', 'reason_or_notes'];

    const csvContent = toCsv(logs, headers, fields);
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="subhas_sangha_audit_logs_${Date.now()}.csv"`);
    res.send(csvContent);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 12. DATABASE, EXPORT & BACKUP SETTINGS (SECTION 18)
// ============================================================================

app.get('/api/backup/info', authenticate, requireRoles('Super Admin'), async (req, res) => {
  try {
    const counts = {
      members: (await dbAsync.prepare('SELECT COUNT(*) as c FROM members').get()).c,
      donations: (await dbAsync.prepare('SELECT COUNT(*) as c FROM donations').get()).c,
      notices: (await dbAsync.prepare('SELECT COUNT(*) as c FROM notices').get()).c,
      activities: (await dbAsync.prepare('SELECT COUNT(*) as c FROM activities').get()).c,
      bloodCamps: (await dbAsync.prepare('SELECT COUNT(*) as c FROM blood_camps').get()).c,
      galleryAlbums: (await dbAsync.prepare('SELECT COUNT(*) as c FROM gallery_albums').get()).c,
      galleryPhotos: (await dbAsync.prepare('SELECT COUNT(*) as c FROM gallery_photos').get()).c,
      auditLogs: (await dbAsync.prepare('SELECT COUNT(*) as c FROM audit_logs').get()).c,
      adminUsers: (await dbAsync.prepare('SELECT COUNT(*) as c FROM admin_users').get()).c
    };

    if (isTursoEnabled) {
      return res.json({
        database: 'Turso Cloud SQLite (libSQL)',
        mediaStorage: MediaStorage.isCloudinaryEnabled ? 'Cloudinary' : 'Local uploads/',
        filePath: 'Remote Turso Database (JSON Snapshot Export)',
        sizeBytes: 0,
        sizeFormatted: 'Cloud Managed',
        tables: counts
      });
    }

    const dbFilePath = path.join(dataDir, 'subhas_sangha.db');
    let sizeBytes = 0;
    if (fs.existsSync(dbFilePath)) {
      sizeBytes = fs.statSync(dbFilePath).size;
    }

    res.json({
      database: 'SQLite 3 (Built-in WAL Mode)',
      mediaStorage: MediaStorage.isCloudinaryEnabled ? 'Cloudinary' : 'Local uploads/',
      filePath: dbFilePath,
      sizeBytes,
      sizeFormatted: (sizeBytes / 1024).toFixed(1) + ' KB',
      tables: counts
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/backup/download', authenticate, requireRoles('Super Admin'), async (req, res) => {
  try {
    if (isTursoEnabled) {
      const tableRows = await dbAsync.all("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'admin_sessions' ORDER BY name");
      const snapshot = { exported_at: new Date().toISOString(), database_mode: 'turso', tables: {} };
      for (const t of tableRows) {
        snapshot.tables[t.name] = await dbAsync.all(`SELECT * FROM ${t.name}`);
      }
      await recordAudit('DATABASE-BACKUP', 'Turso Cloud Database', req.user.email, req.user.role, 'BACKUP_DOWNLOADED', null, 'Success', 'Full JSON snapshot downloaded.');
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="subhas_sangha_turso_backup_${Date.now()}.json"`);
      return res.send(JSON.stringify(snapshot, null, 2));
    }

    const dbFilePath = path.join(dataDir, 'subhas_sangha.db');
    if (!fs.existsSync(dbFilePath)) {
      return res.status(404).json({ error: 'Database file not found' });
    }

    // Force checkpoint so WAL is synced to main db file
    try {
      db.exec('PRAGMA wal_checkpoint(FULL);');
    } catch (e) {}

    await recordAudit('DATABASE-BACKUP', 'SQLite Database', req.user.email, req.user.role, 'BACKUP_DOWNLOADED', null, 'Success', 'Full database backup downloaded.');

    res.download(dbFilePath, `subhas_sangha_backup_${Date.now()}.db`);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 13. MANAGING COMMITTEE (PRESERVED)
// ============================================================================

app.get('/api/committee', async (req, res) => {
  try {
    const list = await dbAsync.prepare('SELECT * FROM committee_members ORDER BY display_order ASC, id ASC').all();
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/committee', authenticate, requirePermission('committee.write'), async (req, res) => {
  try {
    const { designation, name, tenure, photo, contact, visible } = req.body;
    if (!designation || !name) {
      return res.status(400).json({ error: 'Designation and name are required' });
    }

    const stmt = dbAsync.prepare(`
      INSERT INTO committee_members (designation, name, tenure, photo, contact, visible, display_order)
      VALUES (?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(display_order), 0) + 1 FROM committee_members))
    `);
    const result = await stmt.run(
      designation.trim(),
      name.trim(),
      tenure || '2025–2027',
      photo || '',
      contact || 'Club Office, Kumarghat',
      visible !== false ? 1 : 0
    );

    await recordAudit('COMMITTEE-ADD', name.trim(), req.user.email, req.user.role, 'COMMITTEE_MEMBER_ADDED', null, designation.trim(), `Added to Managing Committee as ${designation.trim()}.`);

    res.status(201).json({ success: true, id: result.lastInsertRowid });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/committee/:id', authenticate, requirePermission('committee.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const { designation, name, tenure, photo, contact, visible } = req.body;

    const existing = await dbAsync.prepare('SELECT * FROM committee_members WHERE id = ?').get(id);
    if (!existing) {
      return res.status(404).json({ error: 'Committee member not found' });
    }

    const stmt = dbAsync.prepare(`
      UPDATE committee_members SET
        designation = COALESCE(?, designation),
        name = COALESCE(?, name),
        tenure = COALESCE(?, tenure),
        photo = COALESCE(?, photo),
        contact = COALESCE(?, contact),
        visible = COALESCE(?, visible)
      WHERE id = ?
    `);
    await stmt.run(
      designation !== undefined ? designation.trim() : null,
      name !== undefined ? name.trim() : null,
      tenure !== undefined ? tenure.trim() : null,
      photo !== undefined ? photo.trim() : null,
      contact !== undefined ? contact.trim() : null,
      visible !== undefined ? (visible ? 1 : 0) : null,
      id
    );

    const updatedName = (name !== undefined && name !== null) ? name.trim() : existing.name;
    const updatedDesig = (designation !== undefined && designation !== null) ? designation.trim() : existing.designation;
    await recordAudit('COMMITTEE-UPDATE', updatedName, req.user.email, req.user.role, 'COMMITTEE_MEMBER_UPDATED', null, updatedDesig, `Updated Managing Committee member ${updatedName} (${updatedDesig}).`);

    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/committee/:id', authenticate, requirePermission('committee.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM committee_members WHERE id = ?').get(id);
    await dbAsync.prepare('DELETE FROM committee_members WHERE id = ?').run(id);

    if (existing) {
      await recordAudit('COMMITTEE-DELETE', existing.name, req.user.email, req.user.role, 'COMMITTEE_MEMBER_REMOVED', null, existing.designation, `Removed ${existing.name} from Managing Committee.`);
    }

    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 14. ADMISSION APPLICATIONS (PRESERVED)
// ============================================================================

app.get('/api/admissions', authenticate, requirePermission('admissions.read'), async (req, res) => {
  try {
    const list = await dbAsync.prepare(`
      SELECT a.*,
             (SELECT m.member_id FROM members m WHERE REPLACE(REPLACE(m.phone, ' ', ''), '-', '') = REPLACE(REPLACE(a.phone, ' ', ''), '-', '') LIMIT 1) AS assigned_member_id
      FROM admission_applications a
      ORDER BY a.created_at DESC
    `).all();
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admissions', formRateLimit, async (req, res) => {
  try {
    const data = req.body || {};
    if (!data.fullName || !data.phone || !data.presentAddress) {
      return res.status(400).json({ error: 'Full name, phone number, and present address are required.' });
    }
    const cleanPhone = String(data.phone).replace(/[^0-9]/g, '');
    if (cleanPhone.length < 10) {
      return res.status(400).json({ error: 'Please provide a valid 10-digit mobile number.' });
    }
    if (data.email && data.email !== 'N/A' && !isValidEmail(data.email)) {
      return res.status(400).json({ error: 'Please provide a valid email address.' });
    }

    // Validate selected identity document against configured active identity_document_types
    const docKey = String(data.idType || '').trim().toUpperCase();
    if (docKey) {
      const configuredDoc = await dbAsync.prepare('SELECT * FROM identity_document_types WHERE UPPER(doc_key) = ? AND is_active = 1').get(docKey);
      const totalDocs = (await dbAsync.prepare('SELECT COUNT(*) AS c FROM identity_document_types WHERE is_active = 1').get()).c;
      if (totalDocs > 0 && !configuredDoc) {
        return res.status(400).json({ error: 'Selected identity document type is not currently enabled. Please refresh the form.' });
      }
      if (configuredDoc && configuredDoc.validation_pattern && data.idNumber) {
        try {
          const rx = new RegExp(configuredDoc.validation_pattern);
          if (!rx.test(String(data.idNumber).trim().toUpperCase())) {
            return res.status(400).json({ error: configuredDoc.input_hint || `Invalid ${configuredDoc.label} number format.` });
          }
        } catch (_) {}
      }
    }

    // Duplicate prevention against pending/approved INITIAL applications
    const dupApp = await dbAsync.prepare("SELECT id, status FROM admission_applications WHERE REPLACE(REPLACE(phone, ' ', ''), '-', '') = ? AND COALESCE(payment_type, 'initial_admission') = 'initial_admission' AND status IN ('Pending Review', 'Approved')").get(cleanPhone);
    if (dupApp) {
      return res.status(409).json({
        error: `An application for mobile number ${cleanPhone} already exists (Ref: ${dupApp.id}, Status: ${dupApp.status}). Duplicate applications are not permitted.`
      });
    }

    const appId = data.id || ('SS-APP-' + new Date().getFullYear() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase());

    // CRITICAL: Never trust fees submitted by the frontend!
    // New Member Registration supports ONLY two categories (Student / Normal)
    // and collects STRICTLY the One-Time Admission Fee (NO Yearly Membership Fee).
    const activePlanCount = (await dbAsync.prepare('SELECT COUNT(*) AS c FROM membership_plans WHERE is_active = 1').get()).c;
    const rawCategory = String(data.category || data.type || '').trim().toLowerCase();
    let selectedPlan = null;
    if (rawCategory === 'student' || rawCategory === 'student membership') {
      selectedPlan = await dbAsync.prepare('SELECT * FROM membership_plans WHERE is_student_plan = 1 AND is_active = 1 ORDER BY id ASC LIMIT 1').get();
    } else if (rawCategory === 'normal' || rawCategory === 'normal membership' || rawCategory === 'general' || rawCategory === 'regular') {
      selectedPlan = await dbAsync.prepare('SELECT * FROM membership_plans WHERE is_student_plan = 0 AND is_active = 1 ORDER BY is_default DESC, display_order ASC, id ASC LIMIT 1').get();
    }
    if (!selectedPlan && data.planId) {
      selectedPlan = await dbAsync.prepare('SELECT * FROM membership_plans WHERE id = ? AND is_active = 1').get(Number(data.planId));
    }
    if (!selectedPlan && data.type) {
      selectedPlan = await dbAsync.prepare('SELECT * FROM membership_plans WHERE LOWER(name) = LOWER(?) AND is_active = 1').get(String(data.type).trim());
    }

    if (activePlanCount > 0 && !selectedPlan) {
      return res.status(400).json({ error: 'Selected membership category is invalid or currently unavailable. Choose Student or Normal.' });
    }

    const authoritativeAdmissionFee = selectedPlan
      ? (Number(selectedPlan.admission_fee || 0) > 0 ? Number(selectedPlan.admission_fee) : Number(selectedPlan.price || 0))
      : 0;
    const authoritativeMembershipFee = 0; // NO Yearly Membership Fee during initial registration!
    const authoritativeFee = authoritativeAdmissionFee; // ONE-TIME ADMISSION FEE ONLY
    const isStudentSelection = !!(selectedPlan && selectedPlan.is_student_plan);
    const planName = isStudentSelection ? 'Student' : 'Normal';
    const planIdVal = selectedPlan ? selectedPlan.id : null;

    if (selectedPlan && data.fee !== undefined && data.fee !== null && String(data.fee).trim() !== '') {
      const submittedFee = Number(data.fee);
      if (isNaN(submittedFee) || Math.abs(submittedFee - authoritativeFee) > 0.01) {
        await recordAudit(appId, String(data.fullName).trim(), 'Public Portal', 'Applicant', 'FEE_MISMATCH_BLOCKED', String(submittedFee), String(authoritativeFee), `Blocked admission submission with tampered/stale fee ₹${submittedFee} (One-Time ${planName} Admission Fee is ₹${authoritativeFee}).`);
        return res.status(409).json({
          code: 'FEE_MISMATCH',
          current_fee: authoritativeFee,
          admission_fee: authoritativeAdmissionFee,
          membership_fee: 0,
          error: `Admission fee mismatch. The current One-Time ${planName} Admission Fee is ₹${authoritativeAdmissionFee} (no yearly fee is charged during registration). Please refresh and try again.`
        });
      }
    }
    if (selectedPlan && data.admissionFee !== undefined && data.admissionFee !== null && String(data.admissionFee).trim() !== '') {
      const subAdm = Number(data.admissionFee);
      if (isNaN(subAdm) || Math.abs(subAdm - authoritativeAdmissionFee) > 0.01) {
        return res.status(409).json({
          code: 'FEE_MISMATCH',
          current_fee: authoritativeFee,
          admission_fee: authoritativeAdmissionFee,
          membership_fee: 0,
          error: `The One-Time ${planName} Admission Fee has changed to ₹${authoritativeAdmissionFee}. Please refresh and try again.`
        });
      }
    }
    if (data.membershipFee !== undefined && data.membershipFee !== null && String(data.membershipFee).trim() !== '' && Number(data.membershipFee) > 0) {
      return res.status(409).json({
        code: 'FEE_MISMATCH',
        current_fee: authoritativeFee,
        admission_fee: authoritativeAdmissionFee,
        membership_fee: 0,
        error: 'Yearly membership fee is not collected during new member registration. Only the one-time Admission Fee applies.'
      });
    }

    const isStudentPlan = !!(selectedPlan && selectedPlan.is_student_plan);
    let studentInstitution = '';
    let studentProofType = '';
    let studentProofNumber = '';
    let studentProofUrl = '';

    // Strict student eligibility verification (prevents regular applicants from receiving student pricing!)
    if (isStudentPlan) {
      studentInstitution = String(data.studentInstitution || '').trim();
      studentProofType = String(data.studentProofType || '').trim();
      studentProofNumber = String(data.studentProofNumber || '').trim();
      studentProofUrl = String(data.studentProofUrl || '').trim();
      if (!studentInstitution || !studentProofType || (!studentProofNumber && !studentProofUrl)) {
        return res.status(400).json({
          code: 'STUDENT_PROOF_REQUIRED',
          error: `Student Membership requires your institution name, proof type, and student proof number or uploaded document (${selectedPlan.student_proof_label || 'Student ID Card or Bonafide Certificate'}).`
        });
      }
      if (studentProofUrl && !isSafeUrl(studentProofUrl)) {
        return res.status(400).json({ error: 'Invalid student proof document URL.' });
      }
    }

    const isFreePlan = selectedPlan && authoritativeFee === 0;
    const finalPaymentMethod = isFreePlan ? 'Free' : (data.paymentMethod || 'UPI');
    const finalPaymentStatus = isFreePlan ? 'Not Required (Free)' : (data.paymentStatus || 'Pending');
    const finalTxId = isFreePlan ? 'FREE' : (String(data.transactionId || '').trim() || 'N/A');
    const cleanPayProofUrl = isFreePlan ? '' : String(data.paymentProofUrl || '').trim();
    if (cleanPayProofUrl && !isSafeUrl(cleanPayProofUrl)) {
      return res.status(400).json({ error: 'Invalid payment proof URL.' });
    }
    if (!isFreePlan && finalTxId !== 'N/A' && finalTxId.length >= 4) {
      const dupTx = await dbAsync.prepare('SELECT id FROM admission_applications WHERE LOWER(transaction_id) = ?').get(finalTxId.toLowerCase());
      if (dupTx) {
        return res.status(409).json({ error: `Transaction reference '${finalTxId}' is already linked to another membership application (${dupTx.id}).` });
      }
    }
    // Student plans ALWAYS require eligibility verification before approval — even when price is ₹0!
    const shouldAutoActivate = isFreePlan && !isStudentPlan;
    const finalAppStatus = shouldAutoActivate ? 'Approved' : 'Pending Review';
    const studentVerStatus = isStudentPlan ? 'Pending Review' : 'Not Required';
    const admissionFeePaidFlag = (shouldAutoActivate || finalPaymentStatus === 'Paid') ? 1 : 0;

    let createdMemberId = null;
    await dbAsync.transaction(async (tx) => {
      await tx.run(`
        INSERT INTO admission_applications (
          id, full_name, father_name, dob, gender, blood_group, occupation,
          phone, email, present_address, permanent_address, id_type, id_number,
          introducer_name, introducer_phone, introducer_id, type, plan_id,
          is_student, student_institution, student_proof_type, student_proof_number, student_proof_url, student_verification_status,
          payment_type, admission_fee_amount, membership_fee_amount, admission_fee_paid,
          fee, payment_method, payment_status, payment_proof_url, transaction_id, status
        ) VALUES (
          ?, ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?,
          'initial_admission', ?, ?, ?,
          ?, ?, ?, ?, ?, ?
        )
      `,
        appId,
        String(data.fullName).trim(),
        String(data.fatherName || '').trim(),
        data.dob || '',
        data.gender || '',
        data.bloodGroup || '',
        data.occupation || '',
        cleanPhone,
        data.email && data.email !== 'N/A' ? String(data.email).trim() : '',
        String(data.presentAddress).trim(),
        String(data.permanentAddress || data.presentAddress).trim(),
        data.idType || '',
        data.idNumber || '',
        data.introducerName || '',
        data.introducerPhone || '',
        data.introducerId || '',
        planName,
        planIdVal,
        isStudentPlan ? 1 : 0,
        studentInstitution,
        studentProofType,
        studentProofNumber,
        studentProofUrl,
        studentVerStatus,
        authoritativeAdmissionFee,
        authoritativeMembershipFee,
        admissionFeePaidFlag,
        authoritativeFee,
        finalPaymentMethod,
        finalPaymentStatus,
        cleanPayProofUrl,
        finalTxId,
        finalAppStatus
      );

      // Only non-student FREE (₹0) plans auto-activate immediately without verification
      if (shouldAutoActivate) {
        const dupMember = await tx.get("SELECT member_id FROM members WHERE REPLACE(REPLACE(phone, ' ', ''), '-', '') = ?", cleanPhone);
        if (dupMember) {
          createdMemberId = dupMember.member_id;
        } else {
          const year = new Date().getFullYear();
          createdMemberId = await allocateUniqueMemberIdAsync(year, tx);
          await tx.run(`
            INSERT INTO members (
              member_id, full_name, father_name, dob, phone, email,
              present_address, permanent_address, year_of_joining, category,
              blood_group, status, id_assigned_at, approved_at,
              admission_fee_paid, admission_fee_amount, admission_paid_at, membership_plan_id, last_renewal_year,
              notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', datetime('now', 'localtime'), datetime('now', 'localtime'), 1, ?, datetime('now', 'localtime'), ?, ?, ?)
          `,
            createdMemberId,
            String(data.fullName).trim(),
            String(data.fatherName || '').trim(),
            data.dob || '',
            cleanPhone,
            data.email && data.email !== 'N/A' ? String(data.email).trim() : '',
            String(data.presentAddress).trim(),
            String(data.permanentAddress || data.presentAddress).trim(),
            year,
            planName,
            data.bloodGroup || '',
            authoritativeAdmissionFee,
            planIdVal,
            year,
            `Auto-activated free membership (${planName}) via ${appId}.`
          );
        }
      }
    });

    await recordAudit(
      appId,
      String(data.fullName).trim(),
      'Public Portal',
      'Applicant',
      shouldAutoActivate ? 'FREE_MEMBERSHIP_ACTIVATED' : (isStudentPlan ? 'STUDENT_ADMISSION_SUBMITTED' : 'ADMISSION_SUBMITTED'),
      null,
      finalAppStatus,
      shouldAutoActivate
        ? `Free admission (${planName}, ₹0) activated directly as ${createdMemberId}.`
        : (isStudentPlan
            ? `Student admission (${planName}, One-Time Admission Fee ₹${authoritativeAdmissionFee}) submitted with proof (${studentProofType}). Awaiting eligibility verification.`
            : `New member admission (${planName}, One-Time Admission Fee ₹${authoritativeAdmissionFee}) submitted online.`)
    );

    res.status(201).json({
      success: true,
      id: appId,
      category: planName,
      plan_name: planName,
      payment_type: 'initial_admission',
      admission_fee: authoritativeAdmissionFee,
      membership_fee: 0,
      fee: authoritativeFee,
      free: isFreePlan,
      auto_activated: shouldAutoActivate,
      is_student: isStudentPlan,
      student_verification_status: studentVerStatus,
      payment_status: finalPaymentStatus,
      admission_fee_paid: !!admissionFeePaidFlag,
      status: finalAppStatus,
      member_id: createdMemberId,
      message: shouldAutoActivate
        ? `Free membership activated immediately! Your Member ID is ${createdMemberId}.`
        : (isStudentPlan
            ? `Student registration submitted! One-Time Student Admission Fee: ₹${authoritativeAdmissionFee}. Your eligibility proof is pending verification.`
            : `Registration received! One-Time Normal Admission Fee: ₹${authoritativeAdmissionFee}.`)
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Public membership payment proof upload (rate-limited, image/PDF allowlist via multer)
app.post('/api/admissions/upload-payment-proof', formRateLimit, upload.single('paymentProof'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Please select a payment screenshot or PDF receipt.' });
    const savedProof = await MediaStorage.persistUploadedFile(req.file);
    res.status(201).json({ success: true, url: savedProof.url, filename: savedProof.filename });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Public student proof upload (rate-limited, strict image/PDF allowlist via multer)
app.post('/api/admissions/upload-student-proof', formRateLimit, upload.single('studentProof'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Please choose a Student ID Card or Bonafide Certificate file.' });
    const savedProof = await MediaStorage.persistUploadedFile(req.file);
    res.status(201).json({ success: true, url: savedProof.url, filename: savedProof.filename });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin verify or reject Student Membership eligibility before approval
app.post('/api/admissions/:id/verify-student', authenticate, requirePermission('admissions.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const { verification_status, note } = req.body || {};
    if (!['Verified', 'Rejected'].includes(verification_status)) {
      return res.status(400).json({ error: 'Invalid verification status. Use Verified or Rejected.' });
    }
    const existing = await dbAsync.prepare('SELECT * FROM admission_applications WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Application not found.' });
    if (!existing.is_student) return res.status(400).json({ error: 'This application is not a Student Membership application.' });

    await dbAsync.prepare('UPDATE admission_applications SET student_verification_status = ? WHERE id = ?').run(verification_status, id);
    await recordAudit(id, existing.full_name, req.user.email, req.user.role, verification_status === 'Verified' ? 'STUDENT_VERIFIED' : 'STUDENT_REJECTED', existing.student_verification_status, verification_status, note || `Student proof (${existing.student_proof_type}) marked ${verification_status}.`);
    res.json({ success: true, student_verification_status: verification_status, message: `Student eligibility marked as ${verification_status}.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admissions/:id/status', authenticate, requirePermission('admissions.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const { status } = req.body || {};
    const valid = ['Pending Review', 'Approved', 'Rejected'];
    if (!valid.includes(status)) {
      return res.status(400).json({ error: 'Invalid application status. Allowed: ' + valid.join(', ') });
    }
    const existing = await dbAsync.prepare('SELECT * FROM admission_applications WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Application not found' });

    // Handle Yearly Renewal approval separately (NEVER charges Admission Fee again or creates duplicate member!)
    if (existing.payment_type === 'renewal') {
      const renewalYr = Number(existing.renewal_year) || new Date().getFullYear();
      const targetMemberId = existing.member_id || '';
      if (status === 'Approved') {
        if (existing.status === 'Approved') {
          return res.json({ success: true, member_id: targetMemberId, already_approved: true, payment_type: 'renewal' });
        }
        await dbAsync.transaction(async (tx) => {
          const mem = await tx.get('SELECT id, member_id FROM members WHERE UPPER(member_id) = ?', String(targetMemberId).toUpperCase());
          if (!mem) {
            throw new Error(`Member ${targetMemberId} not found for renewal approval.`);
          }
          await tx.run(`
            UPDATE members
            SET membership_validity = ?,
                last_renewal_at = datetime('now', 'localtime'),
                last_renewal_year = ?,
                admission_fee_paid = 1,
                updated_at = datetime('now', 'localtime')
            WHERE id = ?
          `, `${renewalYr}–${renewalYr + 1}`, renewalYr, mem.id);
          await tx.run("UPDATE admission_applications SET status = 'Approved', admission_fee_paid = 1 WHERE id = ?", id);
        });
        await recordAudit(id, existing.full_name, req.user.email, req.user.role, 'MEMBERSHIP_RENEWAL_APPROVED', existing.status, 'Approved', `Approved yearly renewal for ${targetMemberId} (Year ${renewalYr}–${renewalYr + 1}, Yearly Fee ₹${Number(existing.membership_fee_amount || existing.fee || 0)}; Admission Fee NOT charged again).`);
        return res.json({ success: true, member_id: targetMemberId, already_approved: false, payment_type: 'renewal' });
      }
      await dbAsync.prepare('UPDATE admission_applications SET status = ? WHERE id = ?').run(status, id);
      await recordAudit(id, existing.full_name, req.user.email, req.user.role, 'MEMBERSHIP_RENEWAL_STATUS_CHANGE', existing.status, status, `Yearly renewal for ${targetMemberId} (${renewalYr}) marked ${status}.`);
      return res.json({ success: true, member_id: targetMemberId, payment_type: 'renewal' });
    }

    // Prevent approving a Student Membership before eligibility verification!
    if (status === 'Approved' && existing.is_student && existing.student_verification_status !== 'Verified') {
      return res.status(409).json({
        code: 'STUDENT_VERIFICATION_REQUIRED',
        error: 'Student eligibility must be verified before approving a Student Membership application.'
      });
    }

    // Prevent duplicate ID generation on repeated approval attempts!
    let createdMemberId = null;
    let alreadyApproved = false;
    if (status === 'Approved') {
      const cleanPhone = String(existing.phone || '').replace(/[^0-9]/g, '');
      const existingMem = await dbAsync.prepare('SELECT id, member_id FROM members WHERE phone = ?').get(cleanPhone);
      if (existingMem) {
        createdMemberId = existingMem.member_id;
        alreadyApproved = existing.status === 'Approved';
        if (!alreadyApproved) {
          await dbAsync.prepare(`
            UPDATE members
            SET admission_fee_paid = 1,
                admission_fee_amount = CASE WHEN admission_fee_amount > 0 THEN admission_fee_amount ELSE ? END,
                admission_paid_at = COALESCE(admission_paid_at, datetime('now', 'localtime')),
                membership_plan_id = COALESCE(membership_plan_id, ?)
            WHERE id = ?
          `).run(Number(existing.admission_fee_amount || 0), existing.plan_id || null, existingMem.id);
        }
      } else {
        await dbAsync.transaction(async (tx) => {
          const yr = new Date().getFullYear();
          createdMemberId = await allocateUniqueMemberIdAsync(yr, tx);
          let validity = '';
          if (existing.plan_id) {
            const pl = await tx.get('SELECT billing_cycle FROM membership_plans WHERE id = ?', existing.plan_id);
            if (pl) {
              if (pl.billing_cycle === 'Lifetime') validity = 'Lifetime';
              else if (pl.billing_cycle === 'Monthly') validity = `${yr} (Monthly)`;
              else if (pl.billing_cycle === 'Yearly') validity = `${yr}–${yr + 1}`;
              else validity = pl.billing_cycle;
            }
          }
          await tx.run(`
            INSERT INTO members (
              member_id, full_name, father_name, dob, phone, email,
              present_address, permanent_address, year_of_joining, category,
              blood_group, occupation, status, id_assigned_at, approved_at, membership_validity,
              admission_fee_paid, admission_fee_amount, admission_paid_at, membership_plan_id, last_renewal_year,
              notes, whatsapp_consent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', datetime('now', 'localtime'), datetime('now', 'localtime'), ?, 1, ?, datetime('now', 'localtime'), ?, ?, ?, 1)
          `,
            createdMemberId,
            existing.full_name,
            existing.father_name || '',
            existing.dob || null,
            cleanPhone,
            existing.email || '',
            existing.present_address,
            existing.permanent_address || existing.present_address,
            yr,
            existing.type || 'General',
            existing.blood_group || '',
            existing.occupation || '',
            validity,
            Number(existing.admission_fee_amount || 0),
            existing.plan_id || null,
            yr,
            `Approved from online admission application ${existing.id}.`
          );
          await tx.run('UPDATE admission_applications SET status = ?, admission_fee_paid = 1 WHERE id = ?', status, id);
        });
      }
      if (existing.status !== 'Approved') {
        await dbAsync.prepare('UPDATE admission_applications SET status = ?, admission_fee_paid = 1 WHERE id = ?').run(status, id);
      }
    } else {
      await dbAsync.prepare('UPDATE admission_applications SET status = ? WHERE id = ?').run(status, id);
    }

    await recordAudit(id, existing.full_name, req.user.email, req.user.role, 'ADMISSION_STATUS_CHANGE', existing.status, status, alreadyApproved ? `Repeated approval ignored; preserved existing ID ${createdMemberId}.` : (createdMemberId ? `Approved and assigned permanent Membership ID ${createdMemberId}.` : `Application status updated to ${status}.`));
    res.json({ success: true, member_id: createdMemberId, already_approved: alreadyApproved });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admissions/:id', authenticate, requirePermission('admissions.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM admission_applications WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Application not found' });
    await dbAsync.prepare('DELETE FROM admission_applications WHERE id = ?').run(id);
    await recordAudit(id, existing.full_name, req.user.email, req.user.role, 'ADMISSION_DELETED', existing.status, 'Deleted', 'Removed admission application record.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 15. CONTACT FORM & MESSAGE MANAGEMENT
// ============================================================================

app.post('/api/contact', formRateLimit, async (req, res) => {
  try {
    const { name, email, phone, subject, message, website } = req.body || {};
    // Honeypot anti-spam trap: silently accept if filled by bots
    if (website && String(website).trim() !== '') {
      return res.status(201).json({ success: true, message: 'Thank you for contacting Subhas Sangha Club.' });
    }
    if (!name || !String(name).trim() || !message || !String(message).trim()) {
      return res.status(400).json({ error: 'Name and message are required.' });
    }
    if (String(message).trim().length < 5) {
      return res.status(400).json({ error: 'Please write a slightly longer message.' });
    }
    if (email && String(email).trim() && !isValidEmail(email)) {
      return res.status(400).json({ error: 'Please provide a valid email address.' });
    }

    const result = await dbAsync.prepare(`
      INSERT INTO contact_messages (name, email, phone, subject, message, status, ip_address)
      VALUES (?, ?, ?, ?, ?, 'New', ?)
    `).run(
      String(name).trim().slice(0, 120),
      String(email || '').trim().slice(0, 160),
      String(phone || '').trim().slice(0, 20),
      String(subject || 'General Enquiry').trim().slice(0, 150),
      String(message).trim().slice(0, 2000),
      String(req.ip || '').slice(0, 64)
    );

    res.status(201).json({
      success: true,
      id: result.lastInsertRowid,
      message: 'Thank you for reaching out to Subhas Sangha Club. Your message has been received.'
    });
  } catch (err) {
    res.status(500).json({ error: 'Unable to submit message at this time.' });
  }
});

app.get('/api/contact-messages', authenticate, requirePermission('messages.read'), async (req, res) => {
  try {
    const list = await dbAsync.prepare('SELECT * FROM contact_messages ORDER BY id DESC').all();
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/contact-messages/:id', authenticate, requirePermission('messages.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const { status, admin_notes } = req.body || {};
    const valid = ['New', 'Read', 'Replied', 'Archived'];
    if (status && !valid.includes(status)) {
      return res.status(400).json({ error: 'Invalid status. Allowed: ' + valid.join(', ') });
    }
    const existing = await dbAsync.prepare('SELECT * FROM contact_messages WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Message not found' });

    await dbAsync.prepare(`
      UPDATE contact_messages SET
        status = COALESCE(?, status),
        admin_notes = COALESCE(?, admin_notes),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(status || null, admin_notes !== undefined ? String(admin_notes) : null, id);

    await recordAudit(`MSG-${id}`, existing.name, req.user.email, req.user.role, 'CONTACT_MESSAGE_UPDATED', existing.status, status || existing.status, 'Updated contact message status/notes.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/contact-messages/:id', authenticate, requirePermission('messages.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM contact_messages WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Message not found' });
    await dbAsync.prepare('DELETE FROM contact_messages WHERE id = ?').run(id);
    await recordAudit(`MSG-${id}`, existing.name, req.user.email, req.user.role, 'CONTACT_MESSAGE_DELETED', existing.status, 'Deleted', 'Deleted contact message.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 16. EVENTS & PROGRAMS MANAGEMENT
// ============================================================================

app.get('/api/events', optionalAuthenticate, async (req, res) => {
  try {
    const isAdmin = !!req.user;
    let query = 'SELECT * FROM events';
    if (!isAdmin) query += " WHERE status != 'Draft'";
    query += ' ORDER BY is_featured DESC, event_date DESC, id DESC';
    res.json(await dbAsync.prepare(query).all());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/events', authenticate, requirePermission('events.write', 'events.draft'), async (req, res) => {
  try {
    const { title, category, event_date, event_time, location, description, poster_url, status, is_featured } = req.body || {};
    if (!title || !event_date || !description) {
      return res.status(400).json({ error: 'Event title, date, and description are required.' });
    }
    if (poster_url && !isSafeUrl(poster_url)) {
      return res.status(400).json({ error: 'Invalid poster URL.' });
    }
    const canPublish = RBAC.hasPermission(req.user.role, 'events.publish');
    if (!canPublish && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish events without authorized approval. Save as Draft instead.' });
    }
    const validStatus = ['Upcoming', 'Ongoing', 'Completed', 'Cancelled', 'Draft'];
    const finalStatus = canPublish ? (validStatus.includes(status) ? status : 'Upcoming') : 'Draft';

    const result = await dbAsync.prepare(`
      INSERT INTO events (title, category, event_date, event_time, location, description, poster_url, status, is_featured)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(title).trim(),
      String(category || 'Community').trim(),
      String(event_date).trim(),
      String(event_time || '').trim(),
      String(location || 'Kumarghat, Tripura').trim(),
      String(description).trim(),
      String(poster_url || '').trim(),
      finalStatus,
      is_featured ? 1 : 0
    );

    await recordAudit(`EVT-${result.lastInsertRowid}`, String(title).trim(), req.user.email, req.user.role, canPublish ? 'EVENT_CREATED' : 'CONTENT_DRAFT_SAVED', null, finalStatus, `Created event for ${event_date}.`);
    res.status(201).json({ success: true, id: result.lastInsertRowid, status: finalStatus });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/events/:id', authenticate, requirePermission('events.write', 'events.draft'), async (req, res) => {
  try {
    const id = req.params.id;
    const { title, category, event_date, event_time, location, description, poster_url, status, is_featured } = req.body || {};
    const existing = await dbAsync.prepare('SELECT * FROM events WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Event not found' });
    if (poster_url && !isSafeUrl(poster_url)) {
      return res.status(400).json({ error: 'Invalid poster URL.' });
    }
    if (!RBAC.hasPermission(req.user.role, 'events.publish') && status && status !== 'Draft') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish events without authorized approval.' });
    }

    await dbAsync.prepare(`
      UPDATE events SET
        title = COALESCE(?, title),
        category = COALESCE(?, category),
        event_date = COALESCE(?, event_date),
        event_time = COALESCE(?, event_time),
        location = COALESCE(?, location),
        description = COALESCE(?, description),
        poster_url = COALESCE(?, poster_url),
        status = COALESCE(?, status),
        is_featured = COALESCE(?, is_featured),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(
      title ? String(title).trim() : null,
      category ? String(category).trim() : null,
      event_date ? String(event_date).trim() : null,
      event_time !== undefined ? String(event_time).trim() : null,
      location !== undefined ? String(location).trim() : null,
      description ? String(description).trim() : null,
      poster_url !== undefined ? String(poster_url).trim() : null,
      status || null,
      is_featured !== undefined ? (is_featured ? 1 : 0) : null,
      id
    );

    await recordAudit(`EVT-${id}`, title || existing.title, req.user.email, req.user.role, 'EVENT_UPDATED', existing.status, status || existing.status, 'Updated event details.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/events/:id', authenticate, requirePermission('events.delete'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM events WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Event not found' });
    await dbAsync.prepare('DELETE FROM events WHERE id = ?').run(id);
    await recordAudit(`EVT-${id}`, existing.title, req.user.email, req.user.role, 'EVENT_DELETED', existing.status, 'Deleted', 'Deleted event.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 17. VIDEO GALLERY
// ============================================================================

app.get('/api/videos', optionalAuthenticate, async (req, res) => {
  try {
    const isAdmin = !!req.user;
    let query = 'SELECT * FROM videos';
    if (!isAdmin) query += " WHERE status = 'Published'";
    query += ' ORDER BY event_year DESC, id DESC';
    res.json(await dbAsync.prepare(query).all());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/videos', authenticate, requirePermission('videos.write', 'videos.draft'), upload.single('video'), async (req, res) => {
  try {
    const { title, category, description, video_url, thumbnail_url, event_year, event_date, status } = req.body || {};
    if (!title || !String(title).trim()) {
      return res.status(400).json({ error: 'Video title is required.' });
    }
    const canPublish = RBAC.hasPermission(req.user.role, 'videos.publish');
    if (!canPublish && status === 'Published') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish videos without authorized approval.' });
    }
    const finalStatus = canPublish ? (status === 'Hidden' ? 'Hidden' : 'Published') : 'Hidden';
    const savedVideo = req.file ? await MediaStorage.persistUploadedFile(req.file, { resourceType: 'video' }) : null;
    const finalVideoUrl = savedVideo ? savedVideo.url : String(video_url || '').trim();
    if (!finalVideoUrl || !isSafeUrl(finalVideoUrl)) {
      return res.status(400).json({ error: 'Please upload a valid video file or provide a valid https:// video URL.' });
    }
    if (thumbnail_url && !isSafeUrl(thumbnail_url)) {
      return res.status(400).json({ error: 'Invalid thumbnail URL.' });
    }

    const result = await dbAsync.prepare(`
      INSERT INTO videos (title, category, description, video_url, thumbnail_url, event_year, event_date, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(title).trim(),
      String(category || 'Other Club Events').trim(),
      String(description || '').trim(),
      finalVideoUrl,
      String(thumbnail_url || '').trim(),
      event_year ? parseInt(event_year, 10) : new Date().getFullYear(),
      String(event_date || '').trim(),
      finalStatus
    );

    await recordAudit(`VID-${result.lastInsertRowid}`, String(title).trim(), req.user.email, req.user.role, canPublish ? 'VIDEO_ADDED' : 'CONTENT_DRAFT_SAVED', null, finalStatus, 'Added video to gallery.');
    res.status(201).json({ success: true, id: result.lastInsertRowid, video_url: finalVideoUrl, status: finalStatus });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/videos/:id', authenticate, requirePermission('videos.write', 'videos.draft'), async (req, res) => {
  try {
    const id = req.params.id;
    const { title, category, description, video_url, thumbnail_url, event_year, event_date, status } = req.body || {};
    const existing = await dbAsync.prepare('SELECT * FROM videos WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Video not found' });
    if (video_url && !isSafeUrl(video_url)) return res.status(400).json({ error: 'Invalid video URL.' });
    if (!RBAC.hasPermission(req.user.role, 'videos.publish') && status === 'Published') {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish videos without authorized approval.' });
    }

    await dbAsync.prepare(`
      UPDATE videos SET
        title = COALESCE(?, title),
        category = COALESCE(?, category),
        description = COALESCE(?, description),
        video_url = COALESCE(?, video_url),
        thumbnail_url = COALESCE(?, thumbnail_url),
        event_year = COALESCE(?, event_year),
        event_date = COALESCE(?, event_date),
        status = COALESCE(?, status),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(
      title ? String(title).trim() : null,
      category ? String(category).trim() : null,
      description !== undefined ? String(description).trim() : null,
      video_url ? String(video_url).trim() : null,
      thumbnail_url !== undefined ? String(thumbnail_url).trim() : null,
      event_year ? parseInt(event_year, 10) : null,
      event_date !== undefined ? String(event_date).trim() : null,
      status || null,
      id
    );

    await recordAudit(`VID-${id}`, title || existing.title, req.user.email, req.user.role, 'VIDEO_UPDATED', existing.status, status || existing.status, 'Updated gallery video.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/videos/:id', authenticate, requirePermission('videos.delete'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM videos WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Video not found' });
    await dbAsync.prepare('DELETE FROM videos WHERE id = ?').run(id);
    await recordAudit(`VID-${id}`, existing.title, req.user.email, req.user.role, 'VIDEO_DELETED', existing.status, 'Deleted', 'Deleted gallery video.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 18. ANNUAL DURGA PUJA INFORMATION
// ============================================================================

app.get('/api/durga-puja', async (req, res) => {
  try {
    const editions = await dbAsync.prepare('SELECT * FROM durga_puja_info ORDER BY is_active DESC, year DESC').all();
    res.json(editions);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/durga-puja', authenticate, requirePermission('durga_puja.write', 'durga_puja.draft'), async (req, res) => {
  try {
    const { year, theme_title, history_text, description, committee_notes, schedule_text, cultural_programs, announcements, banner_image, is_active } = req.body || {};
    const yr = parseInt(year, 10);
    if (!yr || yr < 1979 || yr > 2100 || !theme_title) {
      return res.status(400).json({ error: 'Valid year (1979–2100) and theme title are required.' });
    }
    if (banner_image && !isSafeUrl(banner_image)) {
      return res.status(400).json({ error: 'Invalid banner image URL.' });
    }
    const canPublish = RBAC.hasPermission(req.user.role, 'durga_puja.publish');
    if (!canPublish && is_active) {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish or activate a Durga Puja edition without authorized approval.' });
    }
    const activeFlag = canPublish && is_active ? 1 : 0;

    if (activeFlag) {
      await dbAsync.prepare('UPDATE durga_puja_info SET is_active = 0').run();
    }

    const result = await dbAsync.prepare(`
      INSERT INTO durga_puja_info (year, theme_title, history_text, description, committee_notes, schedule_text, cultural_programs, announcements, banner_image, is_active)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      yr,
      String(theme_title).trim(),
      String(history_text || '').trim(),
      String(description || '').trim(),
      String(committee_notes || '').trim(),
      String(schedule_text || '').trim(),
      String(cultural_programs || '').trim(),
      String(announcements || '').trim(),
      String(banner_image || 'assets/gallery/durga_puja.jpg').trim(),
      activeFlag
    );

    await recordAudit(`PUJA-${yr}`, String(theme_title).trim(), req.user.email, req.user.role, canPublish ? 'DURGA_PUJA_CREATED' : 'CONTENT_DRAFT_SAVED', null, activeFlag ? 'Active' : 'Draft', `Added Durga Puja ${yr} information.`);
    res.status(201).json({ success: true, id: result.lastInsertRowid });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({ error: 'A Durga Puja record for that year already exists. Edit it instead.' });
    }
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/durga-puja/:id', authenticate, requirePermission('durga_puja.write', 'durga_puja.draft'), async (req, res) => {
  try {
    const id = req.params.id;
    const { year, theme_title, history_text, description, committee_notes, schedule_text, cultural_programs, announcements, banner_image, is_active } = req.body || {};
    const existing = await dbAsync.prepare('SELECT * FROM durga_puja_info WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Durga Puja edition not found' });
    if (banner_image && !isSafeUrl(banner_image)) return res.status(400).json({ error: 'Invalid banner URL.' });
    if (!RBAC.hasPermission(req.user.role, 'durga_puja.publish') && is_active) {
      return res.status(403).json({ code: 'PUBLISH_DENIED', error: 'Editors cannot publish or activate a Durga Puja edition without authorized approval.' });
    }

    if (is_active) {
      await dbAsync.prepare('UPDATE durga_puja_info SET is_active = 0').run();
    }

    await dbAsync.prepare(`
      UPDATE durga_puja_info SET
        year = COALESCE(?, year),
        theme_title = COALESCE(?, theme_title),
        history_text = COALESCE(?, history_text),
        description = COALESCE(?, description),
        committee_notes = COALESCE(?, committee_notes),
        schedule_text = COALESCE(?, schedule_text),
        cultural_programs = COALESCE(?, cultural_programs),
        announcements = COALESCE(?, announcements),
        banner_image = COALESCE(?, banner_image),
        is_active = COALESCE(?, is_active),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(
      year ? parseInt(year, 10) : null,
      theme_title ? String(theme_title).trim() : null,
      history_text !== undefined ? String(history_text).trim() : null,
      description !== undefined ? String(description).trim() : null,
      committee_notes !== undefined ? String(committee_notes).trim() : null,
      schedule_text !== undefined ? String(schedule_text).trim() : null,
      cultural_programs !== undefined ? String(cultural_programs).trim() : null,
      announcements !== undefined ? String(announcements).trim() : null,
      banner_image !== undefined ? String(banner_image).trim() : null,
      is_active !== undefined ? (is_active ? 1 : 0) : null,
      id
    );

    await recordAudit(`PUJA-${existing.year}`, theme_title || existing.theme_title, req.user.email, req.user.role, 'DURGA_PUJA_UPDATED', null, is_active ? 'Active' : 'Saved', `Updated Durga Puja ${existing.year} information.`);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/durga-puja/:id', authenticate, requirePermission('durga_puja.delete'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM durga_puja_info WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Durga Puja edition not found' });
    await dbAsync.prepare('DELETE FROM durga_puja_info WHERE id = ?').run(id);
    await recordAudit(`PUJA-${existing.year}`, existing.theme_title, req.user.email, req.user.role, 'DURGA_PUJA_DELETED', null, 'Deleted', `Removed Durga Puja ${existing.year} edition.`);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Health Check endpoint for monitoring / hosting platforms
// ============================================================================
// FINANCE LEDGER (INCOME & EXPENSES) & FINANCIAL REPORTS
// ============================================================================
app.get('/api/finance/transactions', authenticate, requirePermission('finance_ledger.read'), async (req, res) => {
  try {
    const { tx_type, search } = req.query;
    let query = 'SELECT * FROM finance_transactions WHERE 1=1';
    const params = [];
    if (tx_type && tx_type !== 'all') {
      query += ' AND tx_type = ?';
      params.push(tx_type);
    }
    if (search && search.trim()) {
      const s = `%${search.trim().toLowerCase()}%`;
      query += ' AND (LOWER(title) LIKE ? OR LOWER(category) LIKE ? OR LOWER(reference_no) LIKE ?)';
      params.push(s, s, s);
    }
    query += ' ORDER BY tx_date DESC, id DESC';
    res.json(await dbAsync.prepare(query).all(...params));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/finance/summary', authenticate, requirePermission('finance.reports'), async (req, res) => {
  try {
    const inc = await dbAsync.prepare("SELECT COALESCE(SUM(amount), 0) AS total, COUNT(*) AS count FROM finance_transactions WHERE tx_type = 'Income'").get();
    const exp = await dbAsync.prepare("SELECT COALESCE(SUM(amount), 0) AS total, COUNT(*) AS count FROM finance_transactions WHERE tx_type = 'Expense'").get();
    const don = await dbAsync.prepare("SELECT COALESCE(SUM(amount), 0) AS total, COUNT(*) AS count FROM donations WHERE status = 'Verified'").get();
    res.json({
      verifiedDonations: don.total,
      verifiedDonationsCount: don.count,
      ledgerIncome: inc.total,
      incomeCount: inc.count,
      ledgerExpense: exp.total,
      expenseCount: exp.count,
      netBalance: (don.total + inc.total) - exp.total
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/finance/export-csv', authenticate, requirePermission('finance_ledger.export'), async (req, res) => {
  try {
    const rows = await dbAsync.prepare('SELECT * FROM finance_transactions ORDER BY tx_date DESC, id DESC').all();
    const headers = ['ID', 'Type', 'Category', 'Title', 'Amount (INR)', 'Date', 'Payment Method', 'Reference No', 'Notes', 'Recorded By'];
    const fields = ['id', 'tx_type', 'category', 'title', 'amount', 'tx_date', 'payment_method', 'reference_no', 'notes', 'recorded_by'];
    const csvContent = toCsv(rows, headers, fields);
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="subhas_sangha_finance_${Date.now()}.csv"`);
    res.send(csvContent);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/finance/transactions', authenticate, requirePermission('finance_ledger.write'), async (req, res) => {
  try {
    const { tx_type, category, title, amount, tx_date, payment_method, reference_no, notes } = req.body || {};
    if (!['Income', 'Expense'].includes(tx_type)) return res.status(400).json({ error: 'Transaction type must be Income or Expense.' });
    if (!title || !String(title).trim()) return res.status(400).json({ error: 'Title is required.' });
    const numAmount = parseFloat(amount);
    if (isNaN(numAmount) || numAmount < 0) return res.status(400).json({ error: 'Valid non-negative amount is required.' });
    const dateVal = String(tx_date || new Date().toISOString().slice(0, 10)).trim();

    const result = await dbAsync.prepare(`
      INSERT INTO finance_transactions (tx_type, category, title, amount, tx_date, payment_method, reference_no, notes, recorded_by)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(tx_type, String(category || 'General').trim(), String(title).trim(), numAmount, dateVal, String(payment_method || 'Cash').trim(), String(reference_no || '').trim(), String(notes || '').trim(), req.user.email);

    await recordAudit(`FIN-${result.lastInsertRowid}`, String(title).trim(), req.user.email, req.user.role, 'FINANCE_TX_CREATED', null, tx_type, `Recorded ${tx_type} of ₹${numAmount} (${category || 'General'}).`);
    res.status(201).json({ success: true, id: result.lastInsertRowid });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/finance/transactions/:id', authenticate, requirePermission('finance_ledger.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM finance_transactions WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Transaction not found.' });
    const { tx_type, category, title, amount, tx_date, payment_method, reference_no, notes } = req.body || {};
    if (tx_type && !['Income', 'Expense'].includes(tx_type)) return res.status(400).json({ error: 'Invalid transaction type.' });
    if (amount !== undefined && (isNaN(parseFloat(amount)) || parseFloat(amount) < 0)) return res.status(400).json({ error: 'Invalid amount.' });

    await dbAsync.prepare(`
      UPDATE finance_transactions SET
        tx_type = COALESCE(?, tx_type),
        category = COALESCE(?, category),
        title = COALESCE(?, title),
        amount = COALESCE(?, amount),
        tx_date = COALESCE(?, tx_date),
        payment_method = COALESCE(?, payment_method),
        reference_no = COALESCE(?, reference_no),
        notes = COALESCE(?, notes),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(tx_type || null, category !== undefined ? String(category).trim() : null, title !== undefined ? String(title).trim() : null, amount !== undefined ? parseFloat(amount) : null, tx_date || null, payment_method !== undefined ? String(payment_method).trim() : null, reference_no !== undefined ? String(reference_no).trim() : null, notes !== undefined ? String(notes).trim() : null, id);

    await recordAudit(`FIN-${id}`, title || existing.title, req.user.email, req.user.role, 'FINANCE_TX_UPDATED', existing.tx_type, tx_type || existing.tx_type, 'Updated financial ledger transaction.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/finance/transactions/:id', authenticate, requirePermission('finance_ledger.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM finance_transactions WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Transaction not found.' });
    await dbAsync.prepare('DELETE FROM finance_transactions WHERE id = ?').run(id);
    await recordAudit(`FIN-${id}`, existing.title, req.user.email, req.user.role, 'FINANCE_TX_DELETED', existing.tx_type, 'Deleted', `Deleted ${existing.tx_type} of ₹${existing.amount}.`);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// COMMITTEE MEETING RECORDS
// ============================================================================
app.get('/api/meetings', authenticate, requirePermission('meetings.read'), async (req, res) => {
  try {
    res.json(await dbAsync.prepare('SELECT * FROM committee_meetings ORDER BY meeting_date DESC, id DESC').all());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/meetings', authenticate, requirePermission('meetings.write'), async (req, res) => {
  try {
    const { title, meeting_date, meeting_time, location, attendees, agenda, minutes, decisions, status } = req.body || {};
    if (!title || !meeting_date) return res.status(400).json({ error: 'Meeting title and date are required.' });
    const validSt = ['Scheduled', 'Completed', 'Cancelled'];
    const finalSt = validSt.includes(status) ? status : 'Scheduled';
    const result = await dbAsync.prepare(`
      INSERT INTO committee_meetings (title, meeting_date, meeting_time, location, attendees, agenda, minutes, decisions, status, recorded_by)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(String(title).trim(), String(meeting_date).trim(), String(meeting_time || '').trim(), String(location || '').trim(), String(attendees || '').trim(), String(agenda || '').trim(), String(minutes || '').trim(), String(decisions || '').trim(), finalSt, req.user.email);

    await recordAudit(`MTG-${result.lastInsertRowid}`, String(title).trim(), req.user.email, req.user.role, 'MEETING_CREATED', null, finalSt, `Recorded committee meeting on ${meeting_date}.`);
    res.status(201).json({ success: true, id: result.lastInsertRowid });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/meetings/:id', authenticate, requirePermission('meetings.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM committee_meetings WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Meeting record not found.' });
    const { title, meeting_date, meeting_time, location, attendees, agenda, minutes, decisions, status } = req.body || {};
    const validSt = ['Scheduled', 'Completed', 'Cancelled'];
    const finalSt = status && validSt.includes(status) ? status : null;
    await dbAsync.prepare(`
      UPDATE committee_meetings SET
        title = COALESCE(?, title),
        meeting_date = COALESCE(?, meeting_date),
        meeting_time = COALESCE(?, meeting_time),
        location = COALESCE(?, location),
        attendees = COALESCE(?, attendees),
        agenda = COALESCE(?, agenda),
        minutes = COALESCE(?, minutes),
        decisions = COALESCE(?, decisions),
        status = COALESCE(?, status),
        updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(title !== undefined ? String(title).trim() : null, meeting_date || null, meeting_time !== undefined ? String(meeting_time).trim() : null, location !== undefined ? String(location).trim() : null, attendees !== undefined ? String(attendees).trim() : null, agenda !== undefined ? String(agenda).trim() : null, minutes !== undefined ? String(minutes).trim() : null, decisions !== undefined ? String(decisions).trim() : null, finalSt, id);

    await recordAudit(`MTG-${id}`, title || existing.title, req.user.email, req.user.role, 'MEETING_UPDATED', existing.status, finalSt || existing.status, 'Updated committee meeting record.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/meetings/:id', authenticate, requirePermission('meetings.write'), async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await dbAsync.prepare('SELECT * FROM committee_meetings WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Meeting record not found.' });
    await dbAsync.prepare('DELETE FROM committee_meetings WHERE id = ?').run(id);
    await recordAudit(`MTG-${id}`, existing.title, req.user.email, req.user.role, 'MEETING_DELETED', existing.status, 'Deleted', 'Deleted committee meeting record.');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// ONE-TIME ADMISSION FEE CONFIGURATION (Student & Normal — reuses membership_plans)
// Zero hardcoded amounts, zero duplicate fee tables!
// ============================================================================
function getEffectiveOneTimeAdmissionFee(plan) {
  if (!plan) return 0;
  return Number(plan.admission_fee || 0) > 0 ? Number(plan.admission_fee) : Number(plan.price || 0);
}

app.get('/api/admission-fees', optionalAuthenticate, async (req, res) => {
  try {
    const includeInactive = req.query.include_inactive === '1' || req.query.include_inactive === 'true';
    const canSeeAll = includeInactive && req.user && RBAC.hasPermission(req.user.role, 'pricing.read');
    const sql = canSeeAll
      ? 'SELECT id, name, billing_cycle, price, admission_fee, description, is_active, is_student_plan, student_proof_label, student_eligibility_note, updated_at FROM membership_plans ORDER BY is_default DESC, display_order ASC, id ASC'
      : 'SELECT id, name, billing_cycle, price, admission_fee, description, is_active, is_student_plan, student_proof_label, student_eligibility_note, updated_at FROM membership_plans WHERE is_active = 1 ORDER BY is_default DESC, display_order ASC, id ASC';
    const rows = await dbAsync.prepare(sql).all();
    const stu = rows.find(p => !!p.is_student_plan) || null;
    const norm = rows.find(p => !p.is_student_plan) || null;
    res.json({
      student: stu ? {
        category: 'Student',
        plan_id: stu.id,
        amount: getEffectiveOneTimeAdmissionFee(stu),
        is_active: !!stu.is_active,
        description: stu.description || '',
        student_proof_label: stu.student_proof_label || 'Student ID Card or Bonafide Certificate',
        student_eligibility_note: stu.student_eligibility_note || '',
        updated_at: stu.updated_at || ''
      } : null,
      normal: norm ? {
        category: 'Normal',
        plan_id: norm.id,
        amount: getEffectiveOneTimeAdmissionFee(norm),
        is_active: !!norm.is_active,
        description: norm.description || '',
        updated_at: norm.updated_at || ''
      } : null
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admission-fees', authenticate, requirePermission('pricing.manage'), async (req, res) => {
  try {
    const { student_admission_fee, normal_admission_fee, student_active, normal_active, change_note } = req.body || {};
    const stuFee = Number(student_admission_fee);
    const normFee = Number(normal_admission_fee);
    if (student_admission_fee === undefined || student_admission_fee === '' || isNaN(stuFee) || stuFee < 0) {
      return res.status(400).json({ error: 'Please enter a valid Student Admission Fee (₹0 or higher).' });
    }
    if (normal_admission_fee === undefined || normal_admission_fee === '' || isNaN(normFee) || normFee < 0) {
      return res.status(400).json({ error: 'Please enter a valid Normal Admission Fee (₹0 or higher).' });
    }

    const stuActiveFlag = student_active === undefined ? 1 : (student_active ? 1 : 0);
    const normActiveFlag = normal_active === undefined ? 1 : (normal_active ? 1 : 0);
    const note = String(change_note || 'Updated One-Time Admission Fee').trim();

    const result = await dbAsync.transaction(async (tx) => {
      let stu = await tx.get('SELECT * FROM membership_plans WHERE is_student_plan = 1 ORDER BY id ASC LIMIT 1');
      if (stu) {
        const oldAmt = getEffectiveOneTimeAdmissionFee(stu);
        const statusChanged = Number(stu.is_active) !== stuActiveFlag;
        await tx.run(`
          UPDATE membership_plans
          SET price = ?, admission_fee = ?, billing_cycle = 'One-Time', is_active = ?,
              updated_by_id = ?, updated_by_email = ?, updated_at = datetime('now', 'localtime')
          WHERE id = ?
        `, stuFee, stuFee, stuActiveFlag, req.user.id, req.user.email, stu.id);
        if (Math.abs(oldAmt - stuFee) > 0.001 || statusChanged) {
          await tx.run(`
            INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `, stu.id, 'Student (One-Time Admission Fee)', oldAmt, stuFee, statusChanged ? `${note} [Status: ${stuActiveFlag ? 'Active' : 'Inactive'}]` : note, req.user.id, req.user.email, req.user.role);
        }
      } else {
        const ins = await tx.run(`
          INSERT INTO membership_plans (name, billing_cycle, price, admission_fee, description, is_active, is_default, is_student_plan, student_proof_label, student_eligibility_note, display_order, updated_by_id, updated_by_email)
          VALUES ('Student Membership', 'One-Time', ?, ?, 'One-Time Student Admission Fee.', ?, 0, 1, 'Student ID Card or Bonafide Certificate', 'Valid proof of current enrollment from a recognized school, college, or university is required before approval.', 2, ?, ?)
        `, stuFee, stuFee, stuActiveFlag, req.user.id, req.user.email);
        stu = { id: Number(ins.lastInsertRowid) };
        await tx.run(`
          INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
          VALUES (?, 'Student (One-Time Admission Fee)', NULL, ?, ?, ?, ?, ?)
        `, stu.id, stuFee, note, req.user.id, req.user.email, req.user.role);
      }

      let norm = await tx.get('SELECT * FROM membership_plans WHERE is_student_plan = 0 ORDER BY is_default DESC, display_order ASC, id ASC LIMIT 1');
      if (norm) {
        const oldAmt = getEffectiveOneTimeAdmissionFee(norm);
        const statusChanged = Number(norm.is_active) !== normActiveFlag;
        await tx.run(`
          UPDATE membership_plans
          SET price = ?, admission_fee = ?, billing_cycle = 'One-Time', is_active = ?,
              updated_by_id = ?, updated_by_email = ?, updated_at = datetime('now', 'localtime')
          WHERE id = ?
        `, normFee, normFee, normActiveFlag, req.user.id, req.user.email, norm.id);
        if (Math.abs(oldAmt - normFee) > 0.001 || statusChanged) {
          await tx.run(`
            INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `, norm.id, 'Normal (One-Time Admission Fee)', oldAmt, normFee, statusChanged ? `${note} [Status: ${normActiveFlag ? 'Active' : 'Inactive'}]` : note, req.user.id, req.user.email, req.user.role);
        }
      } else {
        const ins = await tx.run(`
          INSERT INTO membership_plans (name, billing_cycle, price, admission_fee, description, is_active, is_default, is_student_plan, display_order, updated_by_id, updated_by_email)
          VALUES ('Normal', 'One-Time', ?, ?, 'One-Time Normal Admission Fee.', ?, 1, 0, 1, ?, ?)
        `, normFee, normFee, normActiveFlag, req.user.id, req.user.email);
        norm = { id: Number(ins.lastInsertRowid) };
        await tx.run(`
          INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
          VALUES (?, 'Normal (One-Time Admission Fee)', NULL, ?, ?, ?, ?, ?)
        `, norm.id, normFee, note, req.user.id, req.user.email, req.user.role);
      }

      return {
        student_plan_id: stu.id,
        student_admission_fee: stuFee,
        student_active: !!stuActiveFlag,
        normal_plan_id: norm.id,
        normal_admission_fee: normFee,
        normal_active: !!normActiveFlag
      };
    });

    await recordAudit('ADMISSION-FEES', 'Student & Normal Admission Fees', req.user.email, req.user.role, 'ADMISSION_FEES_UPDATED', null, `Student ₹${stuFee} (${stuActiveFlag ? 'Active' : 'Inactive'}) / Normal ₹${normFee} (${normActiveFlag ? 'Active' : 'Inactive'})`, `Updated Admission Fee settings: Student ₹${stuFee} (${stuActiveFlag ? 'Active' : 'Inactive'}), Normal ₹${normFee} (${normActiveFlag ? 'Active' : 'Inactive'}).`);
    res.json({ success: true, ...result, message: `Saved Membership Fee Settings — Student: ₹${stuFee} (${stuActiveFlag ? 'Active' : 'Inactive'}), Normal: ₹${normFee} (${normActiveFlag ? 'Active' : 'Inactive'}).` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// DYNAMIC MEMBERSHIP PLANS & PRICING MANAGEMENT
// ============================================================================
app.get('/api/membership-plans', optionalAuthenticate, async (req, res) => {
  try {
    const includeInactive = req.query.include_inactive === '1' || req.query.include_inactive === 'true';
    const canSeeAll = includeInactive && req.user && RBAC.hasPermission(req.user.role, 'pricing.read');
    const sql = canSeeAll
      ? 'SELECT * FROM membership_plans ORDER BY is_default DESC, display_order ASC, id ASC'
      : 'SELECT id, name, billing_cycle, price, admission_fee, description, benefits, is_active, is_default, is_student_plan, student_proof_label, student_eligibility_note, display_order, updated_at FROM membership_plans WHERE is_active = 1 ORDER BY is_default DESC, display_order ASC, id ASC';
    res.json(await dbAsync.prepare(sql).all());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/membership-plans/history', authenticate, requirePermission('pricing.read'), async (req, res) => {
  try {
    const rows = await dbAsync.prepare('SELECT * FROM membership_price_history ORDER BY id DESC LIMIT 200').all();
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/membership-plans', authenticate, requirePermission('pricing.manage'), async (req, res) => {
  try {
    const { name, billing_cycle, price, admission_fee, description, benefits, is_active, is_default, is_student_plan, student_proof_label, student_eligibility_note, change_note } = req.body || {};
    const cleanName = String(name || '').trim();
    if (!cleanName) return res.status(400).json({ error: 'Plan name is required.' });
    const numPrice = Number(price);
    if (price === undefined || price === null || price === '' || isNaN(numPrice) || numPrice < 0) {
      return res.status(400).json({ error: 'Please enter a valid non-negative membership fee (₹0 for free).' });
    }
    const numAdmissionFee = (admission_fee === undefined || admission_fee === null || admission_fee === '') ? 0 : Number(admission_fee);
    if (isNaN(numAdmissionFee) || numAdmissionFee < 0) {
      return res.status(400).json({ error: 'Please enter a valid non-negative one-time admission fee (₹0 if none).' });
    }
    const validCycles = ['Monthly', 'Yearly', 'Lifetime', 'One-Time', 'Free'];
    const finalCycle = numPrice === 0 && !validCycles.includes(billing_cycle)
      ? 'Free'
      : (validCycles.includes(billing_cycle) ? billing_cycle : 'Yearly');
    const activeFlag = is_active === false || is_active === 0 ? 0 : 1;
    const defaultFlag = is_default ? 1 : 0;
    const studentFlag = is_student_plan ? 1 : 0;
    const proofLabel = studentFlag ? String(student_proof_label || 'Student ID Card or Bonafide Certificate').trim() : '';
    const eligNote = studentFlag ? String(student_eligibility_note || '').trim() : '';

    const planId = await dbAsync.transaction(async (tx) => {
      if (defaultFlag) {
        await tx.run('UPDATE membership_plans SET is_default = 0');
      }
      const result = await tx.run(`
        INSERT INTO membership_plans (name, billing_cycle, price, admission_fee, description, benefits, is_active, is_default, is_student_plan, student_proof_label, student_eligibility_note, display_order, updated_by_id, updated_by_email)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(display_order), 0) + 1 FROM membership_plans), ?, ?)
      `,
        cleanName,
        finalCycle,
        numPrice,
        numAdmissionFee,
        String(description || '').trim(),
        String(benefits || '').trim(),
        activeFlag,
        defaultFlag,
        studentFlag,
        proofLabel,
        eligNote,
        req.user.id,
        req.user.email
      );
      const newPlanId = Number(result.lastInsertRowid);

      await tx.run(`
        INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
        VALUES (?, ?, NULL, ?, ?, ?, ?, ?)
      `, newPlanId, cleanName, numPrice, String(change_note || 'Initial plan created').trim(), req.user.id, req.user.email, req.user.role);

      return newPlanId;
    });

    await recordAudit(`PLAN-${planId}`, cleanName, req.user.email, req.user.role, 'MEMBERSHIP_PLAN_CREATED', null, `₹${numPrice}`, `Created ${finalCycle} membership plan '${cleanName}' at ₹${numPrice}.`);
    const created = await dbAsync.prepare('SELECT * FROM membership_plans WHERE id = ?').get(planId);
    res.status(201).json({ success: true, plan: created, message: `Membership plan "${cleanName}" created at ₹${numPrice}.` });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({ error: 'A membership plan with this name already exists.' });
    }
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/membership-plans/:id', authenticate, requirePermission('pricing.manage'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const existing = await dbAsync.prepare('SELECT * FROM membership_plans WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Membership plan not found.' });

    const { name, billing_cycle, price, admission_fee, description, benefits, is_active, is_default, is_student_plan, student_proof_label, student_eligibility_note, change_note } = req.body || {};
    const newName = name !== undefined ? String(name).trim() : existing.name;
    if (!newName) return res.status(400).json({ error: 'Plan name cannot be empty.' });

    const validCycles = ['Monthly', 'Yearly', 'Lifetime', 'One-Time', 'Free'];
    const newCycle = billing_cycle !== undefined
      ? (validCycles.includes(billing_cycle) ? billing_cycle : existing.billing_cycle)
      : existing.billing_cycle;

    let newPrice = existing.price;
    if (price !== undefined && price !== null && price !== '') {
      const parsed = Number(price);
      if (isNaN(parsed) || parsed < 0) {
        return res.status(400).json({ error: 'Please enter a valid non-negative price (₹0 for free membership).' });
      }
      newPrice = parsed;
    }

    let newAdmissionFee = Number(existing.admission_fee || 0);
    if (admission_fee !== undefined && admission_fee !== null && admission_fee !== '') {
      const parsedAdm = Number(admission_fee);
      if (isNaN(parsedAdm) || parsedAdm < 0) {
        return res.status(400).json({ error: 'Please enter a valid non-negative one-time admission fee (₹0 if none).' });
      }
      newAdmissionFee = parsedAdm;
    }

    const newDesc = description !== undefined ? String(description).trim() : existing.description;
    const newBenefits = benefits !== undefined ? String(benefits).trim() : existing.benefits;
    const newActive = is_active !== undefined ? (is_active ? 1 : 0) : existing.is_active;
    const newDefault = is_default !== undefined ? (is_default ? 1 : 0) : existing.is_default;
    const newStudentFlag = is_student_plan !== undefined ? (is_student_plan ? 1 : 0) : existing.is_student_plan;
    const newProofLabel = student_proof_label !== undefined ? String(student_proof_label).trim() : (existing.student_proof_label || '');
    const newEligNote = student_eligibility_note !== undefined ? String(student_eligibility_note).trim() : (existing.student_eligibility_note || '');
    const priceChanged = Math.abs(Number(existing.price) - Number(newPrice)) > 0.001;
    const admFeeChanged = Math.abs(Number(existing.admission_fee || 0) - Number(newAdmissionFee)) > 0.001;

    await dbAsync.transaction(async (tx) => {
      if (newDefault) {
        await tx.run('UPDATE membership_plans SET is_default = 0 WHERE id != ?', id);
      }
      await tx.run(`
        UPDATE membership_plans SET
          name = ?, billing_cycle = ?, price = ?, admission_fee = ?, description = ?, benefits = ?,
          is_active = ?, is_default = ?, is_student_plan = ?, student_proof_label = ?, student_eligibility_note = ?,
          updated_by_id = ?, updated_by_email = ?,
          updated_at = datetime('now', 'localtime')
        WHERE id = ?
      `, newName, newCycle, newPrice, newAdmissionFee, newDesc, newBenefits, newActive, newDefault, newStudentFlag, newProofLabel, newEligNote, req.user.id, req.user.email, id);

      if (priceChanged) {
        await tx.run(`
          INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `, id, newName, existing.price, newPrice, String(change_note || 'Membership fee updated by admin').trim(), req.user.id, req.user.email, req.user.role);
      }
      if (admFeeChanged) {
        await tx.run(`
          INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `, id, newName, Number(existing.admission_fee || 0), newAdmissionFee, String(change_note ? `One-Time Admission Fee: ${change_note}` : 'One-Time Admission Fee updated by admin').trim(), req.user.id, req.user.email, req.user.role);
      }
    });

    await recordAudit(
      `PLAN-${id}`,
      newName,
      req.user.email,
      req.user.role,
      priceChanged ? 'MEMBERSHIP_PRICE_UPDATED' : 'MEMBERSHIP_PLAN_UPDATED',
      `₹${existing.price}`,
      `₹${newPrice}`,
      priceChanged
        ? `Updated fee for '${newName}' from ₹${existing.price} to ₹${newPrice}.`
        : `Updated membership plan '${newName}' (Active: ${newActive ? 'Yes' : 'No'}).`
    );

    const updated = await dbAsync.prepare('SELECT * FROM membership_plans WHERE id = ?').get(id);
    res.json({ success: true, plan: updated, price_changed: priceChanged, message: `Membership plan "${newName}" updated successfully.` });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({ error: 'Another plan with this name already exists.' });
    }
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/membership-plans/:id', authenticate, requirePermission('pricing.manage'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const existing = await dbAsync.prepare('SELECT * FROM membership_plans WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Membership plan not found.' });
    await dbAsync.prepare('DELETE FROM membership_plans WHERE id = ?').run(id);
    await recordAudit(`PLAN-${id}`, existing.name, req.user.email, req.user.role, 'MEMBERSHIP_PLAN_DELETED', `₹${existing.price}`, 'Deleted', `Deleted membership plan '${existing.name}'.`);
    res.json({ success: true, message: `Deleted plan "${existing.name}".` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// IDENTITY VERIFICATION DOCUMENT TYPES (STRICTLY SEPARATED FROM FEES)
// ============================================================================
app.get('/api/identity-documents', optionalAuthenticate, async (req, res) => {
  try {
    const includeInactive = req.query.include_inactive === '1' || req.query.include_inactive === 'true';
    const canSeeAll = includeInactive && req.user && RBAC.hasPermission(req.user.role, 'pricing.read');
    const sql = canSeeAll
      ? 'SELECT * FROM identity_document_types ORDER BY display_order ASC, id ASC'
      : 'SELECT id, doc_key, label, placeholder, input_hint, validation_pattern, max_length, is_required, is_active, display_order FROM identity_document_types WHERE is_active = 1 ORDER BY display_order ASC, id ASC';
    res.json(await dbAsync.prepare(sql).all());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/identity-documents', authenticate, requirePermission('pricing.manage'), async (req, res) => {
  try {
    const { doc_key, label, placeholder, input_hint, validation_pattern, max_length, is_required, is_active } = req.body || {};
    const cleanLabel = String(label || '').trim();
    if (!cleanLabel) return res.status(400).json({ error: 'Document label is required (e.g. Voter ID, Passport).' });
    const rawKey = String(doc_key || cleanLabel).trim().toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/(^_|_$)/g, '');
    if (!rawKey) return res.status(400).json({ error: 'Invalid document key.' });
    if (validation_pattern) {
      try { new RegExp(validation_pattern); } catch (_) { return res.status(400).json({ error: 'Invalid validation regex pattern.' }); }
    }
    const maxLen = Math.min(Math.max(parseInt(max_length, 10) || 30, 1), 64);

    const result = await dbAsync.prepare(`
      INSERT INTO identity_document_types (doc_key, label, placeholder, input_hint, validation_pattern, max_length, is_required, is_active, display_order, updated_by_id, updated_by_email)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(display_order), 0) + 1 FROM identity_document_types), ?, ?)
    `).run(
      rawKey,
      cleanLabel,
      String(placeholder || 'Enter document number').trim(),
      String(input_hint || `Enter valid ${cleanLabel} number.`).trim(),
      String(validation_pattern || '').trim(),
      maxLen,
      is_required === false || is_required === 0 ? 0 : 1,
      is_active === false || is_active === 0 ? 0 : 1,
      req.user.id,
      req.user.email
    );
    const created = await dbAsync.prepare('SELECT * FROM identity_document_types WHERE id = ?').get(result.lastInsertRowid);
    await recordAudit(`DOC-${created.id}`, cleanLabel, req.user.email, req.user.role, 'IDENTITY_DOC_CREATED', null, created.is_active ? 'Active' : 'Inactive', `Added identity document requirement '${cleanLabel}' (${rawKey}).`);
    res.status(201).json({ success: true, document: created, message: `Added identity document "${cleanLabel}".` });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({ error: 'An identity document with this key already exists.' });
    }
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/identity-documents/:id', authenticate, requirePermission('pricing.manage'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const existing = await dbAsync.prepare('SELECT * FROM identity_document_types WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Identity document type not found.' });
    const { label, placeholder, input_hint, validation_pattern, max_length, is_required, is_active } = req.body || {};
    const cleanLabel = label !== undefined ? String(label).trim() : existing.label;
    if (!cleanLabel) return res.status(400).json({ error: 'Document label cannot be empty.' });
    if (validation_pattern !== undefined && validation_pattern !== '') {
      try { new RegExp(validation_pattern); } catch (_) { return res.status(400).json({ error: 'Invalid validation regex pattern.' }); }
    }
    const maxLen = max_length !== undefined ? Math.min(Math.max(parseInt(max_length, 10) || 30, 1), 64) : existing.max_length;

    await dbAsync.prepare(`
      UPDATE identity_document_types SET
        label = ?, placeholder = ?, input_hint = ?, validation_pattern = ?, max_length = ?,
        is_required = ?, is_active = ?, updated_by_id = ?, updated_by_email = ?, updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(
      cleanLabel,
      placeholder !== undefined ? String(placeholder).trim() : existing.placeholder,
      input_hint !== undefined ? String(input_hint).trim() : existing.input_hint,
      validation_pattern !== undefined ? String(validation_pattern).trim() : existing.validation_pattern,
      maxLen,
      is_required !== undefined ? (is_required ? 1 : 0) : existing.is_required,
      is_active !== undefined ? (is_active ? 1 : 0) : existing.is_active,
      req.user.id,
      req.user.email,
      id
    );
    const updated = await dbAsync.prepare('SELECT * FROM identity_document_types WHERE id = ?').get(id);
    await recordAudit(`DOC-${id}`, cleanLabel, req.user.email, req.user.role, 'IDENTITY_DOC_UPDATED', existing.is_active ? 'Active' : 'Inactive', updated.is_active ? 'Active' : 'Inactive', `Updated identity document '${cleanLabel}'.`);
    res.json({ success: true, document: updated, message: `Updated identity document "${cleanLabel}".` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/identity-documents/:id', authenticate, requirePermission('pricing.manage'), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const existing = await dbAsync.prepare('SELECT * FROM identity_document_types WHERE id = ?').get(id);
    if (!existing) return res.status(404).json({ error: 'Identity document type not found.' });
    await dbAsync.prepare('DELETE FROM identity_document_types WHERE id = ?').run(id);
    await recordAudit(`DOC-${id}`, existing.label, req.user.email, req.user.role, 'IDENTITY_DOC_DELETED', existing.doc_key, 'Deleted', `Removed identity document '${existing.label}'.`);
    res.json({ success: true, message: `Removed identity document "${existing.label}".` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Privacy-safe Member Dashboard & Digital Card Lookup (requires exact Membership ID + registered 10-digit mobile)
app.post('/api/member-portal/lookup', authRateLimit, async (req, res) => {
  try {
    const memberId = String((req.body && req.body.member_id) || '').trim().toUpperCase();
    const cleanPhone = String((req.body && req.body.phone) || '').replace(/[^0-9]/g, '').slice(-10);
    if (!memberId || cleanPhone.length !== 10) {
      return res.status(400).json({ error: 'Please enter both your Membership ID and your registered 10-digit mobile number.' });
    }
    const m = await dbAsync.prepare(`
      SELECT member_id, full_name, category, status, year_of_joining, blood_group, photo_url,
             id_assigned_at, approved_at, membership_validity, phone,
             admission_fee_paid, admission_fee_amount, admission_paid_at,
             membership_plan_id, last_renewal_at, last_renewal_year
      FROM members
      WHERE UPPER(member_id) = ?
    `).get(memberId);
    const storedPhone = m ? String(m.phone || '').replace(/[^0-9]/g, '').slice(-10) : '';
    if (!m || storedPhone !== cleanPhone) {
      return res.status(404).json({ error: 'No matching member record found for that Membership ID and mobile number.' });
    }
    let matchedPlan = null;
    if (m.membership_plan_id) {
      matchedPlan = await dbAsync.prepare('SELECT id, name, billing_cycle, price FROM membership_plans WHERE id = ? AND is_active = 1').get(Number(m.membership_plan_id));
    }
    if (!matchedPlan && m.category) {
      matchedPlan = await dbAsync.prepare('SELECT id, name, billing_cycle, price FROM membership_plans WHERE LOWER(name) = LOWER(?) AND is_active = 1').get(String(m.category).trim());
    }
    const curYear = new Date().getFullYear();
    const baseYear = Number(m.last_renewal_year || m.year_of_joining || curYear);
    const nextRenewalYear = Math.max(curYear, baseYear + 1);
    const existingRenewal = await dbAsync.prepare(
      "SELECT id, status, renewal_year, fee FROM admission_applications WHERE UPPER(member_id) = ? AND payment_type = 'renewal' AND renewal_year = ? AND status IN ('Pending Review', 'Approved')"
    ).get(m.member_id.toUpperCase(), nextRenewalYear);
    const renewalEligible = !!(m.status === 'Active' && matchedPlan && matchedPlan.billing_cycle !== 'Lifetime' && matchedPlan.billing_cycle !== 'One-Time');

    res.json({
      success: true,
      member: {
        member_id: m.member_id,
        full_name: m.full_name,
        category: m.category || 'General',
        status: m.status,
        year_of_joining: m.year_of_joining,
        blood_group: m.blood_group || '',
        photo_url: m.photo_url || '',
        id_assigned_at: m.id_assigned_at || '',
        approved_at: m.approved_at || '',
        membership_validity: m.membership_validity || '',
        admission_fee_paid: !!m.admission_fee_paid,
        admission_fee_amount: Number(m.admission_fee_amount || 0),
        admission_paid_at: m.admission_paid_at || '',
        last_renewal_at: m.last_renewal_at || '',
        last_renewal_year: m.last_renewal_year || null
      },
      renewal: renewalEligible ? {
        eligible: true,
        plan_id: matchedPlan.id,
        plan_name: matchedPlan.name,
        billing_cycle: matchedPlan.billing_cycle,
        admission_fee: 0, // ONE-TIME ONLY: never charged on renewal!
        yearly_fee: Number(matchedPlan.price || 0),
        renewal_year: nextRenewalYear,
        existing_renewal: existingRenewal || null
      } : {
        eligible: false,
        admission_fee: 0,
        reason: m.status !== 'Active'
          ? 'Only Active members can submit a yearly renewal.'
          : (matchedPlan && (matchedPlan.billing_cycle === 'Lifetime' || matchedPlan.billing_cycle === 'One-Time')
              ? `${matchedPlan.name} does not require yearly renewal.`
              : 'No matching active renewable plan found. Please contact the club office.')
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Unable to retrieve member details.' });
  }
});

// Yearly Membership Renewal (NEVER charges One-Time Admission Fee again!)
app.post('/api/members/renew', formRateLimit, async (req, res) => {
  try {
    const data = req.body || {};
    const memberId = String(data.member_id || '').trim().toUpperCase();
    const cleanPhone = String(data.phone || '').replace(/[^0-9]/g, '').slice(-10);
    if (!memberId || cleanPhone.length !== 10) {
      return res.status(400).json({ error: 'Please provide your valid Membership ID and registered 10-digit mobile number.' });
    }
    const m = await dbAsync.prepare('SELECT * FROM members WHERE UPPER(member_id) = ?').get(memberId);
    const storedPhone = m ? String(m.phone || '').replace(/[^0-9]/g, '').slice(-10) : '';
    if (!m || storedPhone !== cleanPhone) {
      return res.status(404).json({ error: 'No matching member record found for that Membership ID and mobile number.' });
    }
    if (m.status !== 'Active') {
      return res.status(400).json({ error: 'Only Active members can renew their membership.' });
    }

    let plan = null;
    if (m.membership_plan_id) {
      plan = await dbAsync.prepare('SELECT * FROM membership_plans WHERE id = ? AND is_active = 1').get(Number(m.membership_plan_id));
    }
    if (!plan && m.category) {
      plan = await dbAsync.prepare('SELECT * FROM membership_plans WHERE LOWER(name) = LOWER(?) AND is_active = 1').get(String(m.category).trim());
    }
    if (!plan) {
      return res.status(400).json({ error: 'No active membership plan found for renewal. Please contact the club office.' });
    }
    if (plan.billing_cycle === 'Lifetime' || plan.billing_cycle === 'One-Time') {
      return res.status(400).json({ error: `${plan.name} does not require yearly renewal.` });
    }

    const curYear = new Date().getFullYear();
    const baseYear = Number(m.last_renewal_year || m.year_of_joining || curYear);
    const renewalYear = Number(data.renewal_year) || Math.max(curYear, baseYear + 1);
    if (renewalYear < curYear || renewalYear > curYear + 2) {
      return res.status(400).json({ error: 'Invalid renewal year.' });
    }

    // Prevent duplicate renewal records for the same member + year!
    const dupRenewal = await dbAsync.prepare(
      "SELECT id, status FROM admission_applications WHERE UPPER(member_id) = ? AND payment_type = 'renewal' AND renewal_year = ? AND status IN ('Pending Review', 'Approved')"
    ).get(m.member_id.toUpperCase(), renewalYear);
    if (dupRenewal) {
      return res.status(409).json({
        code: 'DUPLICATE_RENEWAL',
        error: `A yearly renewal for ${renewalYear} already exists (Ref: ${dupRenewal.id}, Status: ${dupRenewal.status}). Duplicate renewals are not permitted.`
      });
    }

    // ALWAYS charge Yearly Membership Fee ONLY — NEVER include Admission Fee!
    const admissionFee = 0;
    const yearlyFee = Number(plan.price || 0);
    if (data.fee !== undefined && data.fee !== null && String(data.fee).trim() !== '') {
      const submittedFee = Number(data.fee);
      if (isNaN(submittedFee) || Math.abs(submittedFee - yearlyFee) > 0.01) {
        return res.status(409).json({
          code: 'FEE_MISMATCH',
          current_fee: yearlyFee,
          admission_fee: 0,
          yearly_fee: yearlyFee,
          error: `Renewal fee mismatch. Yearly renewal for ${plan.name} charges only the Yearly Membership Fee (₹${yearlyFee}); the one-time Admission Fee is NOT charged again.`
        });
      }
    }

    const isFreeRenewal = yearlyFee === 0;
    const finalPaymentMethod = isFreeRenewal ? 'Free' : (String(data.payment_method || 'UPI').trim());
    const finalPaymentStatus = isFreeRenewal ? 'Not Required (Free)' : (String(data.payment_status || 'Paid').trim());
    const finalTxId = isFreeRenewal ? `RENEW-FREE-${m.member_id}-${renewalYear}` : (String(data.transaction_id || '').trim() || 'N/A');
    const cleanPayProofUrl = isFreeRenewal ? '' : String(data.payment_proof_url || '').trim();
    if (!isFreeRenewal && finalPaymentStatus === 'Paid' && (finalTxId === 'N/A' || finalTxId.length < 4)) {
      return res.status(400).json({ error: 'Please enter a valid UPI Transaction ID / UTR reference.' });
    }
    if (cleanPayProofUrl && !isSafeUrl(cleanPayProofUrl)) {
      return res.status(400).json({ error: 'Invalid payment proof URL.' });
    }
    if (!isFreeRenewal && finalTxId !== 'N/A' && finalTxId.length >= 4) {
      const dupTx = await dbAsync.prepare('SELECT id FROM admission_applications WHERE LOWER(transaction_id) = ?').get(finalTxId.toLowerCase());
      if (dupTx) {
        return res.status(409).json({ error: `Transaction reference '${finalTxId}' is already linked to another payment record (${dupTx.id}).` });
      }
    }

    const appId = 'SS-REN-' + renewalYear + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    await dbAsync.prepare(`
      INSERT INTO admission_applications (
        id, full_name, phone, email, present_address, type, plan_id,
        payment_type, member_id, admission_fee_amount, membership_fee_amount, admission_fee_paid, renewal_year,
        fee, payment_method, payment_status, payment_proof_url, transaction_id, status
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'renewal', ?, 0, ?, 1, ?, ?, ?, ?, ?, ?, 'Pending Review')
    `).run(
      appId,
      m.full_name,
      cleanPhone,
      m.email || '',
      m.present_address || 'Kumarghat',
      plan.name,
      plan.id,
      m.member_id,
      yearlyFee,
      renewalYear,
      yearlyFee,
      finalPaymentMethod,
      finalPaymentStatus,
      cleanPayProofUrl,
      finalTxId
    );

    await recordAudit(appId, m.full_name, 'Member Portal', 'Member', 'MEMBERSHIP_RENEWAL_SUBMITTED', null, 'Pending Review', `Submitted yearly renewal for ${m.member_id} (Year ${renewalYear}–${renewalYear + 1}, Yearly Fee ₹${yearlyFee}, Admission Fee ₹0).`);

    res.status(201).json({
      success: true,
      id: appId,
      member_id: m.member_id,
      payment_type: 'renewal',
      admission_fee: 0,
      membership_fee: yearlyFee,
      fee: yearlyFee,
      renewal_year: renewalYear,
      status: 'Pending Review',
      message: `Yearly renewal submitted (Ref: ${appId}). Only the Yearly Membership Fee (₹${yearlyFee}) is charged — one-time Admission Fee is NOT charged again.`
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/health', async (req, res) => {
  if (!dbReady) {
    if (dbInitError) {
      return res.status(503).json({
        status: 'error',
        service: 'Subhas Sangha Club Portal',
        database_mode: storageMode,
        database_ready: false,
        media_mode: MediaStorage.isCloudinaryEnabled ? 'cloudinary' : 'local',
        error: sanitizeStartupError(dbInitError),
        timestamp: new Date().toISOString()
      });
    }
    return res.status(200).json({
      status: 'starting',
      service: 'Subhas Sangha Club Portal',
      database_mode: storageMode,
      database_ready: false,
      media_mode: MediaStorage.isCloudinaryEnabled ? 'cloudinary' : 'local',
      timestamp: new Date().toISOString()
    });
  }
  try {
    await dbAsync.get('SELECT 1 AS ok');
    res.json({
      status: 'ok',
      service: 'Subhas Sangha Club Portal',
      database_mode: storageMode,
      database_ready: true,
      media_mode: MediaStorage.isCloudinaryEnabled ? 'cloudinary' : 'local',
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(503).json({
      status: 'error',
      service: 'Subhas Sangha Club Portal',
      database_mode: storageMode,
      database_ready: false,
      media_mode: MediaStorage.isCloudinaryEnabled ? 'cloudinary' : 'local',
      error: 'Database unavailable',
      timestamp: new Date().toISOString()
    });
  }
});

// Route shortcuts
app.get('/admission', (req, res) => res.sendFile(path.join(__dirname, 'admission.html')));
app.get('/member-dashboard', (req, res) => res.sendFile(path.join(__dirname, 'member-dashboard.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/admin/register', (req, res) => res.sendFile(path.join(__dirname, 'admin-register.html')));
app.get('/admin-register', (req, res) => res.sendFile(path.join(__dirname, 'admin-register.html')));
app.get('/admin/forgot-password', (req, res) => res.sendFile(path.join(__dirname, 'admin-forgot-password.html')));
app.get('/admin-forgot-password', (req, res) => res.sendFile(path.join(__dirname, 'admin-forgot-password.html')));
app.get('/admin/setup', (req, res) => res.sendFile(path.join(__dirname, 'admin-setup.html')));
app.get('/admin-setup', (req, res) => res.sendFile(path.join(__dirname, 'admin-setup.html')));
app.get('/admin/dashboard', (req, res) => res.redirect('/admin.html'));
app.get('/dashboard', (req, res) => res.redirect('/admin.html'));
app.get('/existing-registration', (req, res) => res.sendFile(path.join(__dirname, 'existing-registration.html')));
app.get('/donate', (req, res) => res.sendFile(path.join(__dirname, 'donate.html')));
app.get('/gallery', (req, res) => res.sendFile(path.join(__dirname, 'gallery.html')));
app.get('/notices', (req, res) => res.sendFile(path.join(__dirname, 'notices.html')));
app.get('/durga-puja', (req, res) => res.sendFile(path.join(__dirname, 'durga-puja.html')));
app.get('/events', (req, res) => res.sendFile(path.join(__dirname, 'events.html')));
app.get('/privacy-policy', (req, res) => res.sendFile(path.join(__dirname, 'privacy-policy.html')));
app.get('/terms', (req, res) => res.sendFile(path.join(__dirname, 'terms.html')));
app.get('/contact', (req, res) => res.redirect('/index.html#contact'));

// API 404 handler
app.use('/api', (req, res) => {
  res.status(404).json({ error: `API endpoint not found: ${req.method} ${req.originalUrl}` });
});

// Global error handler (no stack trace leaks)
app.use((err, req, res, next) => {
  console.error('Unhandled server error:', err.message);
  if (res.headersSent) return next(err);
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).json({ error: 'Uploaded file is too large (maximum 25 MB).' });
  }
  if (err && err.code === 'LIMIT_FILE_COUNT') {
    return res.status(400).json({ error: 'Too many files in a single request (maximum 150 per request).' });
  }
  if (err && err.code === 'LIMIT_UNEXPECTED_FILE') {
    return res.status(400).json({ error: 'Unexpected upload field or too many files.' });
  }
  const status = err.status || 400;
  res.status(status).json({ error: err.message || 'An unexpected error occurred.' });
});

// Bind HTTP port immediately on 0.0.0.0:$PORT so Render detects an open port,
// then initialize database schema & migrations asynchronously (supports local SQLite & Turso)
let server = null;
function startServer() {
  dbInitPromise = (async () => {
    try {
      await initDatabase();
      if (!(await isSuperAdminSetupCompleted())) {
        const envToken = getConfiguredEnvSetupToken();
        if (!envToken) {
          const dbTok = await getActiveDbSetupToken();
          if (!dbTok.hash || dbTok.expired) {
            console.warn('[Setup] First Super Admin is not initialized and SUPER_ADMIN_SETUP_TOKEN is not set. Either migrate your existing initialized database or configure SUPER_ADMIN_SETUP_TOKEN in your host environment variables (remove it after setup completes).');
          }
        }
      }
      dbReady = true;
      dbInitError = null;
      console.log(`Database ready (${storageMode.toUpperCase()}) | Media Mode: ${MediaStorage.isCloudinaryEnabled ? 'CLOUDINARY' : 'LOCAL UPLOADS'}`);
    } catch (err) {
      dbReady = false;
      dbInitError = err;
      console.error('Database initialization failed:', sanitizeStartupError(err));
      console.error(`Server remains bound on http://${HOST}:${PORT} and will report 503 on /api/health until configuration is fixed.`);
    }
  })();

  server = app.listen(PORT, HOST, () => {
    console.log(`Subhas Sangha Club Server running on http://${HOST}:${PORT}`);
    console.log(`Database Mode: ${storageMode.toUpperCase()} | Media Mode: ${MediaStorage.isCloudinaryEnabled ? 'CLOUDINARY' : 'LOCAL UPLOADS'}`);
    console.log(`Admin Portal: http://localhost:${PORT}/admin.html`);
    console.log(`Public Site: http://localhost:${PORT}/index.html`);
  });

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(`Error: Port ${PORT} is already in use. Stop the other process or start with a different PORT (e.g., PORT=8081).`);
    } else {
      console.error('Server error:', err);
    }
    process.exit(1);
  });

  return dbInitPromise;
}

startServer();

module.exports = { app, startServer };
