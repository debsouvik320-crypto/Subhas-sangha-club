const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Load environment configuration (.env) safely without crashing if absent
function loadEnvSafe() {
  const envPath = path.join(__dirname, '.env');
  if (fs.existsSync(envPath)) {
    if (typeof process.loadEnvFile === 'function') {
      try {
        process.loadEnvFile(envPath);
      } catch (e) {}
    }
    try {
      const content = fs.readFileSync(envPath, 'utf8');
      content.split(/\r?\n/).forEach(line => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) return;
        const eqIdx = trimmed.indexOf('=');
        if (eqIdx !== -1) {
          const key = trimmed.slice(0, eqIdx).trim();
          let val = trimmed.slice(eqIdx + 1).trim();
          if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
            val = val.slice(1, -1);
          }
          if (!(key in process.env)) {
            process.env[key] = val;
          }
        }
      });
    } catch (e) {
      console.warn('Note reading .env file:', e.message);
    }
  }
}
loadEnvSafe();

// Secure salted password hashing and timing-safe verification
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!password || !storedHash) return false;
  if (storedHash.startsWith('scrypt:')) {
    const parts = storedHash.split(':');
    if (parts.length !== 3) return false;
    const salt = parts[1];
    const originalHash = parts[2];
    const key = crypto.scryptSync(password, salt, 64);
    const keyBuf = Buffer.from(key.toString('hex'), 'hex');
    const origBuf = Buffer.from(originalHash, 'hex');
    if (keyBuf.length !== origBuf.length) return false;
    return crypto.timingSafeEqual(keyBuf, origBuf);
  }
  return password === storedHash;
}

// Configurable storage directories (defaults preserve existing ./data and ./uploads unchanged)
const dataDir = process.env.DATA_DIR && process.env.DATA_DIR.trim()
  ? path.resolve(process.env.DATA_DIR.trim())
  : path.join(__dirname, 'data');
const uploadsDir = process.env.UPLOADS_DIR && process.env.UPLOADS_DIR.trim()
  ? path.resolve(process.env.UPLOADS_DIR.trim())
  : path.join(__dirname, 'uploads');

if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// Dual-mode database switch:
//   - LOCAL MODE (default, when TURSO_DATABASE_URL is unset): built-in node:sqlite
//   - CLOUD MODE (Render Free / Turso, when TURSO_DATABASE_URL is set): @libsql/client
const tursoUrl = (process.env.TURSO_DATABASE_URL || '').trim();
const tursoAuthToken = (process.env.TURSO_AUTH_TOKEN || '').trim();
const isTursoEnabled = !!tursoUrl;
const storageMode = isTursoEnabled ? 'turso' : 'sqlite';

function normalizeRow(row) {
  if (!row) return undefined;
  return { ...row };
}

function normalizeRows(rows) {
  return Array.isArray(rows) ? rows.map(r => ({ ...r })) : [];
}

function sanitizeArgs(args) {
  // Flatten single-array param call if passed, and convert undefined -> null for libSQL compatibility
  const list = args.length === 1 && Array.isArray(args[0]) ? args[0] : args;
  return list.map(v => (v === undefined ? null : (typeof v === 'boolean' ? (v ? 1 : 0) : v)));
}

let db = null;
let libsqlClient = null;
let dbAsync = null;
let initPromise = null;

if (isTursoEnabled) {
  if (!/^(libsql|https?|file):\/\//i.test(tursoUrl) && !tursoUrl.startsWith('file:')) {
    const cfgErr = new Error('Invalid TURSO_DATABASE_URL protocol. Expected libsql://, https://, http://, or file:.');
    console.error('[DB]', cfgErr.message);
    dbAsync = {
      mode: 'turso',
      get: async () => { throw cfgErr; },
      all: async () => { throw cfgErr; },
      run: async () => { throw cfgErr; },
      exec: async () => { throw cfgErr; },
      prepare: () => ({
        get: async () => { throw cfgErr; },
        all: async () => { throw cfgErr; },
        run: async () => { throw cfgErr; }
      }),
      transaction: async () => { throw cfgErr; }
    };
    initPromise = Promise.reject(cfgErr);
    initPromise.catch(() => {});
  } else {
    try {
      const { createClient } = require('@libsql/client');
      libsqlClient = createClient({
        url: tursoUrl,
        authToken: tursoAuthToken || undefined
      });
    } catch (initErr) {
      const safeMsg = String(initErr && initErr.message ? initErr.message : initErr)
        .replace(/libsql:\/\/[^\s"'`]+/gi, 'libsql://[REDACTED]')
        .replace(/https?:\/\/[^@\s"'`]+@[^\s"'`]+/gi, 'https://[REDACTED]');
      const cfgErr = new Error(`Failed to initialize Turso client: ${safeMsg}`);
      console.error('[DB]', cfgErr.message);
      libsqlClient = null;
      dbAsync = {
        mode: 'turso',
        get: async () => { throw cfgErr; },
        all: async () => { throw cfgErr; },
        run: async () => { throw cfgErr; },
        exec: async () => { throw cfgErr; },
        prepare: () => ({
          get: async () => { throw cfgErr; },
          all: async () => { throw cfgErr; },
          run: async () => { throw cfgErr; }
        }),
        transaction: async () => { throw cfgErr; }
      };
      initPromise = Promise.reject(cfgErr);
      initPromise.catch(() => {});
    }
  }

  function wrapExecutor(execObj) {
    return {
      mode: 'turso',
      get: async (sql, ...args) => {
        const res = await execObj.execute({ sql, args: sanitizeArgs(args) });
        return res.rows && res.rows.length > 0 ? normalizeRow(res.rows[0]) : undefined;
      },
      all: async (sql, ...args) => {
        const res = await execObj.execute({ sql, args: sanitizeArgs(args) });
        return normalizeRows(res.rows);
      },
      run: async (sql, ...args) => {
        const res = await execObj.execute({ sql, args: sanitizeArgs(args) });
        return {
          changes: Number(res.rowsAffected || 0),
          lastInsertRowid: res.lastInsertRowid !== undefined && res.lastInsertRowid !== null ? Number(res.lastInsertRowid) : 0
        };
      },
      exec: async (sql) => {
        if (typeof execObj.executeMultiple === 'function') {
          await execObj.executeMultiple(sql);
        } else {
          // Inside a transaction, execute individual non-empty statements sequentially
          const stmts = String(sql).split(';').map(s => s.trim()).filter(Boolean);
          for (const s of stmts) {
            await execObj.execute(s);
          }
        }
      }
    };
  }

  if (libsqlClient) {
    const base = wrapExecutor(libsqlClient);
    dbAsync = {
      ...base,
      prepare: (sql) => ({
        get: (...args) => base.get(sql, ...args),
        all: (...args) => base.all(sql, ...args),
        run: (...args) => base.run(sql, ...args)
      }),
      transaction: async (fn) => {
        const tx = await libsqlClient.transaction('write');
        try {
          const res = await fn(wrapExecutor(tx));
          await tx.commit();
          return res;
        } catch (err) {
          try { await tx.rollback(); } catch (_) {}
          throw err;
        } finally {
          try { tx.close(); } catch (_) {}
        }
      }
    };
  }
} else {
  const { DatabaseSync } = require('node:sqlite');
  const dbPath = path.join(dataDir, 'subhas_sangha.db');
  db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  const execSync = {
    mode: 'sqlite',
    get: async (sql, ...args) => normalizeRow(db.prepare(sql).get(...sanitizeArgs(args))),
    all: async (sql, ...args) => normalizeRows(db.prepare(sql).all(...sanitizeArgs(args))),
    run: async (sql, ...args) => {
      const r = db.prepare(sql).run(...sanitizeArgs(args));
      return { changes: Number(r.changes || 0), lastInsertRowid: Number(r.lastInsertRowid || 0) };
    },
    exec: async (sql) => { db.exec(sql); }
  };

  dbAsync = {
    ...execSync,
    prepare: (sql) => ({
      get: (...args) => execSync.get(sql, ...args),
      all: (...args) => execSync.all(sql, ...args),
      run: (...args) => execSync.run(sql, ...args)
    }),
    transaction: async (fn) => {
      db.exec('BEGIN IMMEDIATE TRANSACTION');
      try {
        const res = await fn(execSync);
        db.exec('COMMIT');
        return res;
      } catch (err) {
        try { db.exec('ROLLBACK'); } catch (_) {}
        throw err;
      }
    }
  };
}

// Default verified club metadata keys (never overwrites existing saved values!)
const DEFAULT_SETTINGS = [
  ['hero_title', 'A Tradition of Devotion, A Community of Unity.'],
  ['hero_eyebrow', 'Faith · Unity · Service'],
  ['hero_description', 'Welcome to Subhas Sangha, Kumarghat, Tripura. We celebrate the spirit of Durga Puja while bringing people together through culture, social welfare and community service.'],
  ['about_heading', 'More Than a Club. A Family.'],
  ['about_text', 'Rooted in Kumarghat, Subhas Sangha brings together devotion, tradition and service since 1979.'],
  ['club_phone', ''],
  ['club_alt_phone', ''],
  ['club_whatsapp', ''],
  ['club_email', ''],
  ['club_address', 'Subhas Sangha, Kumarghat, Unakoti District, Tripura, India'],
  ['club_town', ''],
  ['club_district', ''],
  ['club_state', ''],
  ['club_pin_code', ''],
  ['google_maps_url', ''],
  ['upi_id', ''],
  ['upi_payee_name', 'Subhas Sangha Club Kumarghat'],
  ['qr_code_image', 'club-logo.png'],
  ['facebook_url', ''],
  ['youtube_url', ''],
  ['whatsapp_channel', ''],
  ['footer_notice', 'ESTD. 1979 · Registration No.: 9807 · Official details verified by Managing Committee.'],
  ['announcement_banner', '']
];

// Atomic, concurrency-safe sequential Unique Membership ID generator: SSC-YYYY-0001
function allocateUniqueMemberId(yearInput) {
  if (!db) throw new Error('Synchronous allocateUniqueMemberId() requires local SQLite mode; use allocateUniqueMemberIdAsync().');
  const yr = parseInt(yearInput, 10) || new Date().getFullYear();
  const existingMatches = db.prepare('SELECT member_id FROM members WHERE member_id LIKE ?').all(`SSC-${yr}-%`);
  let maxExisting = 0;
  for (const r of existingMatches) {
    const m = /^SSC-\d{4}-(\d+)$/.exec(r.member_id || '');
    if (m) {
      const n = parseInt(m[1], 10);
      if (n > maxExisting) maxExisting = n;
    }
  }
  db.prepare(`
    INSERT INTO member_id_sequences (year, last_seq, updated_at)
    VALUES (?, ?, datetime('now', 'localtime'))
    ON CONFLICT(year) DO UPDATE SET
      last_seq = CASE WHEN last_seq < excluded.last_seq THEN excluded.last_seq ELSE last_seq END,
      updated_at = datetime('now', 'localtime')
  `).run(yr, maxExisting);

  for (let i = 0; i < 50; i++) {
    const seqRow = db.prepare(`
      UPDATE member_id_sequences
      SET last_seq = last_seq + 1, updated_at = datetime('now', 'localtime')
      WHERE year = ?
      RETURNING last_seq
    `).get(yr);
    const candidate = `SSC-${yr}-${String(seqRow.last_seq).padStart(4, '0')}`;
    const taken = db.prepare('SELECT id FROM members WHERE member_id = ?').get(candidate);
    if (!taken) return candidate;
  }
  throw new Error('Unable to allocate a unique Membership ID.');
}

async function allocateUniqueMemberIdAsync(yearInput, executor = dbAsync) {
  const yr = parseInt(yearInput, 10) || new Date().getFullYear();
  const existingMatches = await executor.all('SELECT member_id FROM members WHERE member_id LIKE ?', `SSC-${yr}-%`);
  let maxExisting = 0;
  for (const r of existingMatches) {
    const m = /^SSC-\d{4}-(\d+)$/.exec(r.member_id || '');
    if (m) {
      const n = parseInt(m[1], 10);
      if (n > maxExisting) maxExisting = n;
    }
  }
  await executor.run(`
    INSERT INTO member_id_sequences (year, last_seq, updated_at)
    VALUES (?, ?, datetime('now', 'localtime'))
    ON CONFLICT(year) DO UPDATE SET
      last_seq = CASE WHEN last_seq < excluded.last_seq THEN excluded.last_seq ELSE last_seq END,
      updated_at = datetime('now', 'localtime')
  `, yr, maxExisting);

  for (let i = 0; i < 50; i++) {
    const seqRow = await executor.get(`
      UPDATE member_id_sequences
      SET last_seq = last_seq + 1, updated_at = datetime('now', 'localtime')
      WHERE year = ?
      RETURNING last_seq
    `, yr);
    const candidate = `SSC-${yr}-${String(seqRow.last_seq).padStart(4, '0')}`;
    const taken = await executor.get('SELECT id FROM members WHERE member_id = ?', candidate);
    if (!taken) return candidate;
  }
  throw new Error('Unable to allocate a unique Membership ID.');
}

async function runSchemaAndMigrations(exec) {
  try { await exec.exec('PRAGMA foreign_keys = ON;'); } catch (_) {}

  const schemaPath = path.join(__dirname, 'schema.sql');
  if (fs.existsSync(schemaPath)) {
    const schemaSql = fs.readFileSync(schemaPath, 'utf8');
    await exec.exec(schemaSql);
  }

  // Safe migrations for existing databases
  try {
    const memberColumns = (await exec.all('PRAGMA table_info(members)')).map(c => c.name);
    if (!memberColumns.includes('whatsapp_consent')) {
      await exec.exec('ALTER TABLE members ADD COLUMN whatsapp_consent INTEGER DEFAULT 1;');
    }
    if (!memberColumns.includes('id_assigned_at')) {
      await exec.exec('ALTER TABLE members ADD COLUMN id_assigned_at TEXT;');
    }
    if (!memberColumns.includes('approved_at')) {
      await exec.exec('ALTER TABLE members ADD COLUMN approved_at TEXT;');
    }
    if (!memberColumns.includes('membership_validity')) {
      await exec.exec("ALTER TABLE members ADD COLUMN membership_validity TEXT DEFAULT '';");
    }
  } catch (e) {
    console.warn('Migration note (members table):', e.message);
  }

  // Safely backfill any existing APPROVED (Active) members lacking a permanent ID (never overwrites valid IDs!)
  try {
    const unnumbered = await exec.all(`
      SELECT id, member_id, year_of_joining FROM members
      WHERE status = 'Active' AND (member_id IS NULL OR TRIM(member_id) = '' OR member_id LIKE 'SS-REG-%' OR member_id LIKE 'TEMP-%')
      ORDER BY id ASC
    `);
    for (const m of unnumbered) {
      const yr = parseInt(m.year_of_joining, 10) || new Date().getFullYear();
      const newId = await allocateUniqueMemberIdAsync(yr, exec);
      await exec.run(`
        UPDATE members
        SET member_id = ?, id_assigned_at = COALESCE(id_assigned_at, datetime('now', 'localtime')),
            approved_at = COALESCE(approved_at, datetime('now', 'localtime')),
            updated_at = datetime('now', 'localtime')
        WHERE id = ?
      `, newId, m.id);
    }
  } catch (e) {
    console.warn('Migration note (backfill member IDs):', e.message);
  }

  try {
    const photoColumns = (await exec.all('PRAGMA table_info(gallery_photos)')).map(c => c.name);
    if (!photoColumns.includes('event_year')) {
      await exec.exec('ALTER TABLE gallery_photos ADD COLUMN event_year INTEGER;');
    }
    if (!photoColumns.includes('file_hash')) {
      await exec.exec("ALTER TABLE gallery_photos ADD COLUMN file_hash TEXT DEFAULT '';");
    }
    await exec.exec('CREATE INDEX IF NOT EXISTS idx_gallery_album_id ON gallery_photos(album_id);');
    await exec.exec('CREATE INDEX IF NOT EXISTS idx_gallery_album_hash ON gallery_photos(album_id, file_hash);');
  } catch (e) {
    console.warn('Migration note (gallery_photos table):', e.message);
  }

  // Ensure Identity Verification Document Types are separated in their own table
  try {
    const docRow = await exec.get('SELECT COUNT(*) AS c FROM identity_document_types');
    if (docRow && Number(docRow.c) === 0) {
      const insSql = `
        INSERT INTO identity_document_types (doc_key, label, placeholder, input_hint, validation_pattern, max_length, is_required, is_active, display_order)
        VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?)
      `;
      await exec.run(insSql, 'MASKED_AADHAAR', 'Aadhaar Card (Masked)', 'Last 4 digits only', 'Enter only the last four digits of masked Aadhaar.', '^[0-9]{4}$', 4, 1);
      await exec.run(insSql, 'PAN', 'PAN Card', 'Example: ABCDE1234F', 'PAN format: 5 letters, 4 digits, 1 letter.', '^[A-Z]{5}[0-9]{4}[A-Z]$', 10, 2);
    }
  } catch (e) {
    console.warn('Migration note (identity_document_types table):', e.message);
  }

  try {
    const admCols = (await exec.all('PRAGMA table_info(admission_applications)')).map(c => c.name);
    if (admCols.length > 0) {
      if (!admCols.includes('plan_id')) await exec.exec('ALTER TABLE admission_applications ADD COLUMN plan_id INTEGER;');
      if (!admCols.includes('is_student')) await exec.exec('ALTER TABLE admission_applications ADD COLUMN is_student INTEGER NOT NULL DEFAULT 0;');
      if (!admCols.includes('student_institution')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN student_institution TEXT DEFAULT '';");
      if (!admCols.includes('student_proof_type')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN student_proof_type TEXT DEFAULT '';");
      if (!admCols.includes('student_proof_number')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN student_proof_number TEXT DEFAULT '';");
      if (!admCols.includes('student_proof_url')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN student_proof_url TEXT DEFAULT '';");
      if (!admCols.includes('student_verification_status')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN student_verification_status TEXT DEFAULT 'Not Required';");
      if (!admCols.includes('payment_proof_url')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN payment_proof_url TEXT DEFAULT '';");
      if (!admCols.includes('payment_type')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN payment_type TEXT NOT NULL DEFAULT 'initial_admission';");
      if (!admCols.includes('member_id')) await exec.exec("ALTER TABLE admission_applications ADD COLUMN member_id TEXT DEFAULT '';");
      if (!admCols.includes('admission_fee_amount')) await exec.exec('ALTER TABLE admission_applications ADD COLUMN admission_fee_amount REAL NOT NULL DEFAULT 0;');
      if (!admCols.includes('membership_fee_amount')) await exec.exec('ALTER TABLE admission_applications ADD COLUMN membership_fee_amount REAL NOT NULL DEFAULT 0;');
      if (!admCols.includes('admission_fee_paid')) await exec.exec('ALTER TABLE admission_applications ADD COLUMN admission_fee_paid INTEGER NOT NULL DEFAULT 0;');
      if (!admCols.includes('renewal_year')) await exec.exec('ALTER TABLE admission_applications ADD COLUMN renewal_year INTEGER;');
    }
    const memFeeCols = (await exec.all('PRAGMA table_info(members)')).map(c => c.name);
    if (memFeeCols.length > 0) {
      if (!memFeeCols.includes('admission_fee_paid')) await exec.exec('ALTER TABLE members ADD COLUMN admission_fee_paid INTEGER NOT NULL DEFAULT 0;');
      if (!memFeeCols.includes('admission_fee_amount')) await exec.exec('ALTER TABLE members ADD COLUMN admission_fee_amount REAL NOT NULL DEFAULT 0;');
      if (!memFeeCols.includes('admission_paid_at')) await exec.exec('ALTER TABLE members ADD COLUMN admission_paid_at TEXT;');
      if (!memFeeCols.includes('membership_plan_id')) await exec.exec('ALTER TABLE members ADD COLUMN membership_plan_id INTEGER;');
      if (!memFeeCols.includes('last_renewal_at')) await exec.exec('ALTER TABLE members ADD COLUMN last_renewal_at TEXT;');
      if (!memFeeCols.includes('last_renewal_year')) await exec.exec('ALTER TABLE members ADD COLUMN last_renewal_year INTEGER;');
      if (!memFeeCols.includes('id_type')) await exec.exec("ALTER TABLE members ADD COLUMN id_type TEXT DEFAULT '';");
      if (!memFeeCols.includes('id_number')) await exec.exec("ALTER TABLE members ADD COLUMN id_number TEXT DEFAULT '';");
      if (!memFeeCols.includes('id_document_url')) await exec.exec("ALTER TABLE members ADD COLUMN id_document_url TEXT DEFAULT '';");
    }
    const donTbl = await exec.get("SELECT sql FROM sqlite_master WHERE type='table' AND name='donations'");
    if (donTbl && donTbl.sql && (!donTbl.sql.includes("'Rejected'") || !donTbl.sql.includes('payment_proof_url'))) {
      await exec.exec('PRAGMA foreign_keys = OFF;');
      const oldCols = (await exec.all('PRAGMA table_info(donations)')).map(c => c.name);
      const hasProof = oldCols.includes('payment_proof_url');
      await exec.exec(`
        CREATE TABLE donations_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          receipt_no TEXT UNIQUE NOT NULL,
          donor_name TEXT NOT NULL,
          donor_phone TEXT,
          donor_email TEXT,
          amount REAL DEFAULT 0,
          purpose TEXT DEFAULT 'General Club Welfare & Puja',
          payment_method TEXT DEFAULT 'UPI',
          payment_proof_url TEXT DEFAULT '',
          transaction_id TEXT,
          status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending', 'Pending Verification', 'Verified', 'Rejected', 'Failed', 'Refunded')),
          verified_by TEXT,
          verified_at TEXT,
          notes TEXT,
          created_at TEXT DEFAULT (datetime('now', 'localtime'))
        );
        INSERT INTO donations_new (id, receipt_no, donor_name, donor_phone, donor_email, amount, purpose, payment_method, payment_proof_url, transaction_id, status, verified_by, verified_at, notes, created_at)
        SELECT id, receipt_no, donor_name, donor_phone, donor_email, amount, purpose, payment_method, ${hasProof ? 'payment_proof_url' : "''"}, transaction_id, status, verified_by, verified_at, notes, created_at FROM donations;
        DROP TABLE donations;
        ALTER TABLE donations_new RENAME TO donations;
      `);
      await exec.exec('PRAGMA foreign_keys = ON;');
    }
    const planCols = (await exec.all('PRAGMA table_info(membership_plans)')).map(c => c.name);
    if (planCols.length > 0) {
      if (!planCols.includes('admission_fee')) await exec.exec('ALTER TABLE membership_plans ADD COLUMN admission_fee REAL NOT NULL DEFAULT 0;');
      if (!planCols.includes('is_student_plan')) await exec.exec('ALTER TABLE membership_plans ADD COLUMN is_student_plan INTEGER NOT NULL DEFAULT 0;');
      if (!planCols.includes('student_proof_label')) await exec.exec("ALTER TABLE membership_plans ADD COLUMN student_proof_label TEXT DEFAULT '';");
      if (!planCols.includes('student_eligibility_note')) await exec.exec("ALTER TABLE membership_plans ADD COLUMN student_eligibility_note TEXT DEFAULT '';");
      const existingStudent = await exec.get("SELECT id FROM membership_plans WHERE is_student_plan = 1 OR LOWER(name) = 'student membership'");
      if (!existingStudent) {
        const ins = await exec.run(`
          INSERT INTO membership_plans (name, billing_cycle, price, description, benefits, is_active, is_default, is_student_plan, student_proof_label, student_eligibility_note, display_order)
          VALUES ('Student Membership', 'Yearly', 0, 'Discounted membership plan for eligible students. Admin can set or edit the fee anytime.', '', 1, 0, 1, 'Student ID Card or Bonafide Certificate', 'Valid proof of current enrollment from a recognized school, college, or university is required before approval.', (SELECT COALESCE(MAX(display_order), 0) + 1 FROM membership_plans))
        `);
        await exec.run(`
          INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
          VALUES (?, 'Student Membership', NULL, 0, 'Initial Student Membership plan (set official discounted fee in Admin Panel)', 0, 'system', 'System')
        `, Number(ins.lastInsertRowid));
      }
    }
  } catch (e) {
    console.warn('Migration note (admission_applications / membership_plans):', e.message);
  }

  try {
    const invColumns = (await exec.all('PRAGMA table_info(admin_invitations)')).map(c => c.name);
    if (invColumns.length > 0) {
      if (!invColumns.includes('revoked')) await exec.exec('ALTER TABLE admin_invitations ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0;');
      if (!invColumns.includes('revoked_by')) await exec.exec('ALTER TABLE admin_invitations ADD COLUMN revoked_by TEXT;');
      if (!invColumns.includes('revoked_at')) await exec.exec('ALTER TABLE admin_invitations ADD COLUMN revoked_at TEXT;');
    }
  } catch (e) {
    console.warn('Migration note (admin_invitations table):', e.message);
  }

  try {
    const testRole = await exec.get("SELECT sql FROM sqlite_master WHERE type='table' AND name='admin_users'");
    if (testRole && testRole.sql && (!testRole.sql.includes("'Pending'") || !testRole.sql.includes('email_verified') || !testRole.sql.includes("'Editor'"))) {
      await exec.exec('PRAGMA foreign_keys = OFF;');
      await exec.exec(`
        CREATE TABLE admin_users_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          email TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          full_name TEXT NOT NULL,
          role TEXT NOT NULL CHECK (role IN ('Super Admin', 'Admin', 'Finance Admin', 'Content Manager', 'Committee Admin', 'Auditor', 'Editor', 'Pending')),
          status TEXT NOT NULL DEFAULT 'Approved' CHECK (status IN ('Pending Approval', 'Approved', 'Rejected', 'Suspended')),
          email_verified INTEGER NOT NULL DEFAULT 1,
          firebase_uid TEXT,
          approved_by TEXT,
          approved_at TEXT,
          invite_code_id INTEGER,
          created_at TEXT DEFAULT (datetime('now', 'localtime'))
        );
        INSERT INTO admin_users_new (id, email, password_hash, full_name, role, status, email_verified, firebase_uid, approved_by, approved_at, invite_code_id, created_at)
        SELECT id, email, password_hash, full_name, role, status, email_verified, firebase_uid, approved_by, approved_at, invite_code_id, created_at FROM admin_users;
        DROP TABLE admin_users;
        ALTER TABLE admin_users_new RENAME TO admin_users;
      `);
      await exec.exec('PRAGMA foreign_keys = ON;');
    }
  } catch (e) {
    try { await exec.exec('PRAGMA foreign_keys = ON;'); } catch (_) {}
    console.warn('Migration note (admin_users table):', e.message);
  }

  // Optional env-configured Super Admin bootstrap (never uses hardcoded passwords or demo accounts!)
  const configuredAdminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const configuredAdminPassword = (process.env.ADMIN_PASSWORD || '').trim();
  if (configuredAdminEmail && configuredAdminPassword) {
    const existingByEmail = await exec.get('SELECT id FROM admin_users WHERE LOWER(email) = ?', configuredAdminEmail);
    const hashedPassword = hashPassword(configuredAdminPassword);
    if (existingByEmail) {
      await exec.run("UPDATE admin_users SET password_hash = ?, role = 'Super Admin', status = 'Approved', email_verified = 1 WHERE id = ?", hashedPassword, existingByEmail.id);
    } else {
      await exec.run("INSERT INTO admin_users (email, password_hash, full_name, role, status, email_verified) VALUES (?, ?, 'Executive Administrator', 'Super Admin', 'Approved', 1)", configuredAdminEmail, hashedPassword);
    }
  } else {
    const allAdmins = await exec.all('SELECT id, password_hash FROM admin_users');
    for (const adm of allAdmins) {
      if (adm.password_hash && !adm.password_hash.startsWith('scrypt:') && adm.password_hash !== 'firebase_authenticated') {
        await exec.run('UPDATE admin_users SET password_hash = ? WHERE id = ?', hashPassword(adm.password_hash), adm.id);
      }
    }
  }

  // Ensure an empty whatsapp_settings row exists
  const waRow = await exec.get('SELECT COUNT(*) as count FROM whatsapp_settings');
  if (!waRow || Number(waRow.count) === 0) {
    await exec.run(`
      INSERT INTO whatsapp_settings (provider, business_phone_id, phone_number, api_key_masked, api_token, template_name, is_configured, auto_retry_failed)
      VALUES ('Meta WhatsApp Business Cloud API', '', '', '', '', '', 0, 1)
    `);
  }

  // Ensure baseline keys exist (never overwrites existing saved values)
  for (const [k, v] of DEFAULT_SETTINGS) {
    const found = await exec.get('SELECT key FROM website_settings WHERE key = ?', k);
    if (!found) {
      await exec.run('INSERT INTO website_settings (key, value) VALUES (?, ?)', k, v);
    }
  }
}

function initDatabase() {
  if (!initPromise) {
    initPromise = runSchemaAndMigrations(dbAsync);
  }
  return initPromise;
}

// Run synchronous schema + defaults immediately when in local SQLite mode so existing sync scripts continue to work unchanged
if (!isTursoEnabled && db) {
  const schemaPath = path.join(__dirname, 'schema.sql');
  if (fs.existsSync(schemaPath)) {
    db.exec(fs.readFileSync(schemaPath, 'utf8'));
  }
  // Also run safe async migrations on startup immediately in background or awaited via initDatabase()
}

module.exports = {
  db,
  dbAsync,
  isTursoEnabled,
  storageMode,
  dataDir,
  uploadsDir,
  hashPassword,
  verifyPassword,
  allocateUniqueMemberId,
  allocateUniqueMemberIdAsync,
  initDatabase,
  loadEnvSafe
};
