/**
 * Subhas Sangha Club Kumarghat
 * Safe, Resumable One-Time Migration Script: Local SQLite + uploads/ -> Turso + Cloudinary
 *
 * SAFETY BY DEFAULT:
 *   - Runs in DRY-RUN mode unless you explicitly pass --execute!
 *   - NEVER modifies, deletes, or overwrites your local SQLite DB or uploads/.
 *   - Saves a validated atomic JSON checkpoint (urlMap) after every successful upload
 *     so interrupted runs resume safely without re-uploading or overwriting assets.
 *   - Migrates tables strictly in parent-first foreign-key order using atomic write
 *     batches (no reliance on PRAGMA foreign_keys = OFF over remote Turso HTTP).
 *   - Uses INSERT OR REPLACE preserving exact primary keys and relationships so
 *     interrupted or repeated DB migrations are safely idempotent.
 *
 * Usage:
 *   Dry-run (default, safe inspection):
 *     node scripts/migrate_to_turso_cloudinary.js
 *
 *   Live migration (ONLY after creating free Turso & Cloudinary accounts and approving!):
 *     TURSO_DATABASE_URL=... TURSO_AUTH_TOKEN=... CLOUDINARY_URL=... node scripts/migrate_to_turso_cloudinary.js --execute
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const { loadEnvSafe, uploadsDir, dataDir } = require('../db.js');
const { isCloudinaryEnabled, uploadLocalFileToCloudinary, CLOUDINARY_FOLDER } = require('../storage.js');

loadEnvSafe();

const DEFAULT_CHECKPOINT_FILE = path.join(dataDir, 'backups', 'cloudinary_url_checkpoint.json');
const DEFAULT_BATCH_SIZE = 50;

// Strict parent-first dependency order matching ALL 6 FOREIGN KEYs in schema.sql:
//   membership_plans -> membership_price_history
//   admin_users      -> password_resets, admin_sessions
//   blood_camps      -> blood_donors
//   notices          -> whatsapp_logs
//   gallery_albums   -> gallery_photos
const TABLE_ORDER = [
  'admin_invitations',
  'admin_users',
  'website_settings',
  'whatsapp_settings',
  'identity_document_types',
  'membership_plans',
  'membership_price_history',
  'member_id_sequences',
  'committee_members',
  'committee_meetings',
  'members',
  'admission_applications',
  'activities',
  'blood_camps',
  'blood_donors',
  'donations',
  'finance_transactions',
  'notices',
  'whatsapp_logs',
  'gallery_albums',
  'gallery_photos',
  'videos',
  'events',
  'durga_puja_info',
  'contact_messages',
  'password_resets',
  'audit_logs'
];

function computeSha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function isValidHttpsUrl(urlStr) {
  if (!urlStr || typeof urlStr !== 'string') return false;
  try {
    const u = new URL(urlStr.trim());
    return u.protocol === 'https:';
  } catch (_) {
    return false;
  }
}

/**
 * Loads and strictly validates a persistent local JSON checkpoint file.
 * Rejects malformed entries, non-HTTPS URLs, missing public_ids, or entries whose
 * local file size/SHA-256 no longer matches disk.
 */
function loadAndValidateCheckpoint(checkpointFile, targetUploadsDir) {
  const validEntries = {};
  const invalidKeys = [];

  if (!fs.existsSync(checkpointFile)) {
    return { validEntries, invalidKeys, existed: false };
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(checkpointFile, 'utf8'));
  } catch (err) {
    throw new Error(`Checkpoint file is corrupted JSON (${checkpointFile}): ${err.message}`);
  }

  const rawMap = (parsed && typeof parsed === 'object' && parsed.entries && typeof parsed.entries === 'object')
    ? parsed.entries
    : (parsed && typeof parsed === 'object' ? parsed : {});

  for (const [key, entry] of Object.entries(rawMap)) {
    if (
      !entry ||
      typeof entry !== 'object' ||
      entry.original_path !== key ||
      !key.startsWith('/uploads/') ||
      typeof entry.public_id !== 'string' ||
      !entry.public_id.trim() ||
      !isValidHttpsUrl(entry.secure_url)
    ) {
      invalidKeys.push({ key, reason: 'invalid_schema_or_url' });
      continue;
    }

    const fname = path.basename(key);
    const localFull = path.join(targetUploadsDir, fname);
    if (!fs.existsSync(localFull)) {
      invalidKeys.push({ key, reason: 'missing_local_file' });
      continue;
    }

    const stat = fs.statSync(localFull);
    if (Number(entry.size) !== stat.size) {
      invalidKeys.push({ key, reason: 'size_mismatch' });
      continue;
    }
    const diskHash = computeSha256File(localFull);
    if (!entry.sha256 || entry.sha256 !== diskHash) {
      invalidKeys.push({ key, reason: 'sha256_mismatch' });
      continue;
    }

    validEntries[key] = {
      original_path: key,
      filename: fname,
      size: stat.size,
      sha256: diskHash,
      public_id: entry.public_id.trim(),
      secure_url: entry.secure_url.trim(),
      uploaded_at: entry.uploaded_at || ''
    };
  }

  return { validEntries, invalidKeys, existed: true };
}

/**
 * Atomically saves the checkpoint file (write to .tmp, then rename)
 * so an interrupted crash can never corrupt saved progress.
 */
function saveCheckpointAtomic(checkpointFile, entries) {
  fs.mkdirSync(path.dirname(checkpointFile), { recursive: true });
  const tmpFile = `${checkpointFile}.tmp`;
  const payload = {
    version: 1,
    updated_at: new Date().toISOString(),
    count: Object.keys(entries).length,
    entries
  };
  fs.writeFileSync(tmpFile, JSON.stringify(payload, null, 2), 'utf8');
  fs.renameSync(tmpFile, checkpointFile);
}

/**
 * Uploads files with resumable checkpoint support. Never overwrites existing assets.
 * Accepts an injectable uploadFn for offline unit testing.
 */
async function uploadWithCheckpoint({ files, targetUploadsDir, checkpointFile, folder = CLOUDINARY_FOLDER, uploadFn = uploadLocalFileToCloudinary }) {
  const { validEntries, invalidKeys } = loadAndValidateCheckpoint(checkpointFile, targetUploadsDir);
  const entries = { ...validEntries };
  const urlMap = new Map();

  for (const [origPath, e] of Object.entries(entries)) {
    urlMap.set(origPath, e.secure_url);
  }

  let reused = 0;
  let uploaded = 0;
  for (const fname of files) {
    const origPath = '/uploads/' + fname;
    if (entries[origPath]) {
      reused++;
      continue;
    }
    const fullPath = path.join(targetUploadsDir, fname);
    const stat = fs.statSync(fullPath);
    const sha256 = computeSha256File(fullPath);
    const res = await uploadFn(fullPath, fname, { folder, resourceType: 'auto' });
    if (!res || !res.secure_url || !isValidHttpsUrl(res.secure_url) || !res.public_id) {
      throw new Error(`Upload did not return a valid public_id and https secure_url for ${fname}`);
    }
    entries[origPath] = {
      original_path: origPath,
      filename: fname,
      size: stat.size,
      sha256,
      public_id: res.public_id,
      secure_url: res.secure_url,
      uploaded_at: new Date().toISOString()
    };
    urlMap.set(origPath, res.secure_url);
    saveCheckpointAtomic(checkpointFile, entries);
    uploaded++;
    if (uploaded % 10 === 0 || (reused + uploaded) === files.length) {
      console.log(`Upload progress: ${reused + uploaded}/${files.length} (uploaded=${uploaded}, reused=${reused})`);
    }
  }

  return { urlMap, reused, uploaded, invalidCount: invalidKeys.length, entries };
}

/**
 * Migrates all tables in strict parent-first FK order using atomic write batches
 * (works cleanly over remote Turso HTTP without PRAGMA foreign_keys = OFF).
 */
async function ensureTargetColumns(client, table, sourceCols, schemaMeta) {
  const info = await client.execute(`PRAGMA table_info(${table})`);
  const existing = new Set(info.rows.map(r => String(r.name)));
  for (const col of sourceCols) {
    if (existing.has(col)) continue;
    const meta = (schemaMeta && schemaMeta[table] && schemaMeta[table][col]) || { type: 'TEXT' };
    const colType = meta.type || 'TEXT';
    const defClause = meta.dflt_value !== null && meta.dflt_value !== undefined
      ? ` DEFAULT ${meta.dflt_value}`
      : (meta.notnull ? (colType.toUpperCase().includes('INT') ? ' DEFAULT 0' : " DEFAULT ''") : '');
    await client.execute(`ALTER TABLE ${table} ADD COLUMN ${col} ${colType}${defClause}`);
  }
}

async function migrateTablesWithClient({ client, schemaSql, tableData, schemaMeta = {}, urlMap, batchSize = DEFAULT_BATCH_SIZE }) {
  if (schemaSql) {
    await client.executeMultiple(schemaSql);
  }

  const verification = {};
  for (const table of TABLE_ORDER) {
    const rows = tableData[table];
    if (!rows || rows.length === 0) continue;

    const cols = Object.keys(rows[0]);
    await ensureTargetColumns(client, table, cols, schemaMeta);
    const placeholders = cols.map(() => '?').join(', ');
    const sql = `INSERT OR REPLACE INTO ${table} (${cols.join(', ')}) VALUES (${placeholders})`;

    for (let i = 0; i < rows.length; i += batchSize) {
      const chunk = rows.slice(i, i + batchSize);
      const stmts = chunk.map(r => ({
        sql,
        args: cols.map(c => {
          const v = r[c];
          if (typeof v === 'string' && urlMap.has(v)) return urlMap.get(v);
          return v === undefined ? null : v;
        })
      }));
      await client.batch(stmts, 'write');
    }

    const verify = await client.execute(`SELECT COUNT(*) AS c FROM ${table}`);
    const remoteCount = Number(verify.rows[0].c);
    verification[table] = { local: rows.length, remote: remoteCount };
    if (remoteCount < rows.length) {
      throw new Error(`Row count mismatch on ${table}: local=${rows.length}, remote=${remoteCount}`);
    }
    console.log(`[VERIFIED] ${table}: local=${rows.length}, remote=${remoteCount}`);
  }

  return verification;
}

function readSourceDatabase(sourceDbPath) {
  const src = new DatabaseSync(sourceDbPath, { readOnly: true });
  try {
    const existingTables = new Set(
      src.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all().map(r => r.name)
    );
    const referencedFiles = new Set();
    const tableData = {};
    const schemaMeta = {};
    for (const t of TABLE_ORDER) {
      if (!existingTables.has(t)) continue;
      const colInfo = src.prepare(`PRAGMA table_info(${t})`).all();
      schemaMeta[t] = {};
      for (const c of colInfo) schemaMeta[t][c.name] = { type: c.type, notnull: c.notnull, dflt_value: c.dflt_value };
      const rows = src.prepare(`SELECT * FROM ${t}`).all().map(r => ({ ...r }));
      tableData[t] = rows;
      for (const r of rows) {
        for (const val of Object.values(r)) {
          if (typeof val === 'string' && val.startsWith('/uploads/')) {
            referencedFiles.add(path.basename(val));
          }
        }
      }
    }
    return { tableData, schemaMeta, referencedFiles };
  } finally {
    src.close();
  }
}

async function run() {
  const EXECUTE = process.argv.includes('--execute');
  const INCLUDE_UNREFERENCED = process.argv.includes('--include-unreferenced');
  const sourceDbPath = process.env.MIGRATE_SOURCE_DB
    ? path.resolve(process.env.MIGRATE_SOURCE_DB)
    : path.join(dataDir, 'subhas_sangha.db');
  const checkpointFile = process.env.MIGRATE_CHECKPOINT_FILE
    ? path.resolve(process.env.MIGRATE_CHECKPOINT_FILE)
    : DEFAULT_CHECKPOINT_FILE;

  console.log(`=== Subhas Sangha Migration Script (${EXECUTE ? 'LIVE EXECUTE MODE' : 'DRY-RUN MODE'}) ===`);
  if (!fs.existsSync(sourceDbPath)) {
    throw new Error(`Source SQLite DB not found: ${sourceDbPath}`);
  }

  const { tableData, schemaMeta, referencedFiles } = readSourceDatabase(sourceDbPath);
  const allDiskFiles = fs.existsSync(uploadsDir)
    ? fs.readdirSync(uploadsDir).filter(f => fs.statSync(path.join(uploadsDir, f)).isFile()).sort()
    : [];
  const filesToUpload = INCLUDE_UNREFERENCED
    ? allDiskFiles
    : allDiskFiles.filter(f => referencedFiles.has(f));

  const cpCheck = loadAndValidateCheckpoint(checkpointFile, uploadsDir);
  const validReused = filesToUpload.filter(f => cpCheck.validEntries['/uploads/' + f]).length;

  console.log('Source DB:', sourceDbPath);
  console.log('Checkpoint file:', checkpointFile, cpCheck.existed ? '(found)' : '(not created yet)');
  console.log('Tables queued (parent-first FK order):', Object.keys(tableData).length);
  for (const [t, rows] of Object.entries(tableData)) {
    if (rows.length > 0) console.log(`  - ${t}: ${rows.length} row(s)`);
  }
  console.log(`Referenced upload files: ${referencedFiles.size}`);
  console.log(`Total files on disk in uploads/: ${allDiskFiles.length}`);
  console.log(`Files queued: ${filesToUpload.length} (${INCLUDE_UNREFERENCED ? 'including' : 'excluding'} unreferenced)`);
  console.log(`Checkpoint status: ${validReused} valid reusable, ${filesToUpload.length - validReused} remaining to upload, ${cpCheck.invalidKeys.length} invalid ignored`);

  if (!EXECUTE) {
    console.log('\n[DRY-RUN COMPLETE] Zero external requests made, zero local files modified.');
    console.log('Pass --execute with TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, and CLOUDINARY_URL set when ready.');
    return;
  }

  const tursoUrl = (process.env.TURSO_DATABASE_URL || '').trim();
  const tursoToken = (process.env.TURSO_AUTH_TOKEN || '').trim();
  if (!tursoUrl || (!tursoUrl.startsWith('file:') && !tursoToken)) {
    throw new Error('Missing TURSO_DATABASE_URL / TURSO_AUTH_TOKEN.');
  }
  if (!isCloudinaryEnabled) {
    throw new Error('Missing CLOUDINARY_URL.');
  }

  // 1. Resumable Cloudinary upload with persistent atomic checkpoint
  const { urlMap } = await uploadWithCheckpoint({
    files: filesToUpload,
    targetUploadsDir: uploadsDir,
    checkpointFile,
    folder: CLOUDINARY_FOLDER
  });

  // 2. Parent-first atomic batched DB migration (no PRAGMA foreign_keys = OFF needed!)
  const { createClient } = require('@libsql/client');
  const client = createClient({ url: tursoUrl, authToken: tursoToken || undefined });
  try {
    const schemaSql = fs.readFileSync(path.join(__dirname, '..', 'schema.sql'), 'utf8');
    await migrateTablesWithClient({ client, schemaSql, tableData, schemaMeta, urlMap, batchSize: DEFAULT_BATCH_SIZE });
  } finally {
    client.close();
  }

  console.log('\nMigration complete! Verify /api/health, albums, and covers before connecting GitHub Pages.');
}

if (require.main === module) {
  run().catch(err => {
    console.error('Migration error:', err.message);
    process.exit(1);
  });
}

module.exports = {
  TABLE_ORDER,
  loadAndValidateCheckpoint,
  saveCheckpointAtomic,
  uploadWithCheckpoint,
  migrateTablesWithClient,
  readSourceDatabase
};
