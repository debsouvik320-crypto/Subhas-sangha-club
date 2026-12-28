const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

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

// Ensure data and uploads directories exist
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

const dbPath = path.join(dataDir, 'subhas_sangha.db');
const db = new DatabaseSync(dbPath);

// Enable WAL mode for concurrency and performance
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

// Initialize schema
const schemaPath = path.join(__dirname, 'schema.sql');
if (fs.existsSync(schemaPath)) {
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  db.exec(schemaSql);
}

// Safe migrations for existing databases
try {
  const memberColumns = db.prepare('PRAGMA table_info(members)').all().map(c => c.name);
  if (!memberColumns.includes('whatsapp_consent')) {
    db.exec('ALTER TABLE members ADD COLUMN whatsapp_consent INTEGER DEFAULT 1;');
  }
  if (!memberColumns.includes('id_assigned_at')) {
    db.exec('ALTER TABLE members ADD COLUMN id_assigned_at TEXT;');
  }
  if (!memberColumns.includes('approved_at')) {
    db.exec('ALTER TABLE members ADD COLUMN approved_at TEXT;');
  }
  if (!memberColumns.includes('membership_validity')) {
    db.exec("ALTER TABLE members ADD COLUMN membership_validity TEXT DEFAULT '';");
  }
} catch (e) {
  console.warn('Migration note (members table):', e.message);
}

// Atomic, concurrency-safe sequential Unique Membership ID generator: SSC-YYYY-0001
function allocateUniqueMemberId(yearInput) {
  const yr = parseInt(yearInput, 10) || new Date().getFullYear();
  // Sync sequence with any pre-existing SSC-YYYY-NNNN IDs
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

// Safely backfill any existing APPROVED (Active) members lacking a permanent ID (never overwrites valid IDs!)
try {
  const unnumbered = db.prepare(`
    SELECT id, member_id, year_of_joining FROM members
    WHERE status = 'Active' AND (member_id IS NULL OR TRIM(member_id) = '' OR member_id LIKE 'SS-REG-%' OR member_id LIKE 'TEMP-%')
    ORDER BY id ASC
  `).all();
  for (const m of unnumbered) {
    const yr = parseInt(m.year_of_joining, 10) || new Date().getFullYear();
    const newId = allocateUniqueMemberId(yr);
    db.prepare(`
      UPDATE members
      SET member_id = ?, id_assigned_at = COALESCE(id_assigned_at, datetime('now', 'localtime')),
          approved_at = COALESCE(approved_at, datetime('now', 'localtime')),
          updated_at = datetime('now', 'localtime')
      WHERE id = ?
    `).run(newId, m.id);
  }
} catch (e) {
  console.warn('Migration note (backfill member IDs):', e.message);
}

try {
  const photoColumns = db.prepare('PRAGMA table_info(gallery_photos)').all().map(c => c.name);
  if (!photoColumns.includes('event_year')) {
    db.exec('ALTER TABLE gallery_photos ADD COLUMN event_year INTEGER;');
  }
  if (!photoColumns.includes('file_hash')) {
    db.exec("ALTER TABLE gallery_photos ADD COLUMN file_hash TEXT DEFAULT '';");
  }
  db.exec('CREATE INDEX IF NOT EXISTS idx_gallery_album_id ON gallery_photos(album_id);');
  db.exec('CREATE INDEX IF NOT EXISTS idx_gallery_album_hash ON gallery_photos(album_id, file_hash);');
} catch (e) {
  console.warn('Migration note (gallery_photos table):', e.message);
}

// Ensure Identity Verification Document Types are separated in their own table
try {
  const docCount = db.prepare('SELECT COUNT(*) AS c FROM identity_document_types').get().c;
  if (docCount === 0) {
    const insertDoc = db.prepare(`
      INSERT INTO identity_document_types (doc_key, label, placeholder, input_hint, validation_pattern, max_length, is_required, is_active, display_order)
      VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?)
    `);
    insertDoc.run('MASKED_AADHAAR', 'Aadhaar Card (Masked)', 'Last 4 digits only', 'Enter only the last four digits of masked Aadhaar.', '^[0-9]{4}$', 4, 1);
    insertDoc.run('PAN', 'PAN Card', 'Example: ABCDE1234F', 'PAN format: 5 letters, 4 digits, 1 letter.', '^[A-Z]{5}[0-9]{4}[A-Z]$', 10, 2);
  }
} catch (e) {
  console.warn('Migration note (identity_document_types table):', e.message);
}

try {
  const admCols = db.prepare('PRAGMA table_info(admission_applications)').all().map(c => c.name);
  if (admCols.length > 0) {
    if (!admCols.includes('plan_id')) db.exec('ALTER TABLE admission_applications ADD COLUMN plan_id INTEGER;');
    if (!admCols.includes('is_student')) db.exec('ALTER TABLE admission_applications ADD COLUMN is_student INTEGER NOT NULL DEFAULT 0;');
    if (!admCols.includes('student_institution')) db.exec("ALTER TABLE admission_applications ADD COLUMN student_institution TEXT DEFAULT '';");
    if (!admCols.includes('student_proof_type')) db.exec("ALTER TABLE admission_applications ADD COLUMN student_proof_type TEXT DEFAULT '';");
    if (!admCols.includes('student_proof_number')) db.exec("ALTER TABLE admission_applications ADD COLUMN student_proof_number TEXT DEFAULT '';");
    if (!admCols.includes('student_proof_url')) db.exec("ALTER TABLE admission_applications ADD COLUMN student_proof_url TEXT DEFAULT '';");
    if (!admCols.includes('student_verification_status')) db.exec("ALTER TABLE admission_applications ADD COLUMN student_verification_status TEXT DEFAULT 'Not Required';");
    if (!admCols.includes('payment_proof_url')) db.exec("ALTER TABLE admission_applications ADD COLUMN payment_proof_url TEXT DEFAULT '';");
  }
  // Safe migration for donations table: add payment_proof_url and support 'Pending' & 'Rejected' statuses
  const donTbl = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='donations'").get();
  if (donTbl && donTbl.sql && (!donTbl.sql.includes("'Rejected'") || !donTbl.sql.includes('payment_proof_url'))) {
    db.exec('PRAGMA foreign_keys = OFF;');
    const oldCols = db.prepare('PRAGMA table_info(donations)').all().map(c => c.name);
    const hasProof = oldCols.includes('payment_proof_url');
    db.exec(`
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
    db.exec('PRAGMA foreign_keys = ON;');
  }
  const planCols = db.prepare('PRAGMA table_info(membership_plans)').all().map(c => c.name);
  if (planCols.length > 0) {
    if (!planCols.includes('is_student_plan')) db.exec('ALTER TABLE membership_plans ADD COLUMN is_student_plan INTEGER NOT NULL DEFAULT 0;');
    if (!planCols.includes('student_proof_label')) db.exec("ALTER TABLE membership_plans ADD COLUMN student_proof_label TEXT DEFAULT '';");
    if (!planCols.includes('student_eligibility_note')) db.exec("ALTER TABLE membership_plans ADD COLUMN student_eligibility_note TEXT DEFAULT '';");
    // Ensure a manageable Student Membership plan exists without modifying existing plans
    const existingStudent = db.prepare("SELECT id FROM membership_plans WHERE is_student_plan = 1 OR LOWER(name) = 'student membership'").get();
    if (!existingStudent) {
      const ins = db.prepare(`
        INSERT INTO membership_plans (name, billing_cycle, price, description, benefits, is_active, is_default, is_student_plan, student_proof_label, student_eligibility_note, display_order)
        VALUES ('Student Membership', 'Yearly', 0, 'Discounted membership plan for eligible students. Admin can set or edit the fee anytime.', '', 1, 0, 1, 'Student ID Card or Bonafide Certificate', 'Valid proof of current enrollment from a recognized school, college, or university is required before approval.', (SELECT COALESCE(MAX(display_order), 0) + 1 FROM membership_plans))
      `).run();
      db.prepare(`
        INSERT INTO membership_price_history (plan_id, plan_name, old_price, new_price, change_note, admin_id, admin_email, admin_role)
        VALUES (?, 'Student Membership', NULL, 0, 'Initial Student Membership plan (set official discounted fee in Admin Panel)', 0, 'system', 'System')
      `).run(Number(ins.lastInsertRowid));
    }
  }
} catch (e) {
  console.warn('Migration note (admission_applications / membership_plans):', e.message);
}

try {
  const invColumns = db.prepare('PRAGMA table_info(admin_invitations)').all().map(c => c.name);
  if (invColumns.length > 0) {
    if (!invColumns.includes('revoked')) {
      db.exec('ALTER TABLE admin_invitations ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0;');
    }
    if (!invColumns.includes('revoked_by')) {
      db.exec('ALTER TABLE admin_invitations ADD COLUMN revoked_by TEXT;');
    }
    if (!invColumns.includes('revoked_at')) {
      db.exec('ALTER TABLE admin_invitations ADD COLUMN revoked_at TEXT;');
    }
  }
} catch (e) {
  console.warn('Migration note (admin_invitations table):', e.message);
}

try {
  const testRole = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='admin_users'").get();
  if (testRole && testRole.sql && (!testRole.sql.includes("'Pending'") || !testRole.sql.includes('email_verified') || !testRole.sql.includes("'Editor'"))) {
    db.exec('PRAGMA foreign_keys = OFF;');
    db.exec(`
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
    db.exec('PRAGMA foreign_keys = ON;');
  }
} catch (e) {
  try { db.exec('PRAGMA foreign_keys = ON;'); } catch (_) {}
  console.warn('Migration note (admin_users table):', e.message);
}

// Optional env-configured Super Admin bootstrap (no hardcoded passwords or demo accounts!)
const configuredAdminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const configuredAdminPassword = (process.env.ADMIN_PASSWORD || '').trim();
if (configuredAdminEmail && configuredAdminPassword) {
  const existingByEmail = db.prepare('SELECT id FROM admin_users WHERE LOWER(email) = ?').get(configuredAdminEmail);
  const hashedPassword = hashPassword(configuredAdminPassword);
  if (existingByEmail) {
    db.prepare("UPDATE admin_users SET password_hash = ?, role = 'Super Admin', status = 'Approved', email_verified = 1 WHERE id = ?")
      .run(hashedPassword, existingByEmail.id);
  } else {
    db.prepare("INSERT INTO admin_users (email, password_hash, full_name, role, status, email_verified) VALUES (?, ?, 'Executive Administrator', 'Super Admin', 'Approved', 1)")
      .run(configuredAdminEmail, hashedPassword);
  }
} else {
  // Safely upgrade any unmigrated legacy plaintext password to salted scrypt
  const allAdmins = db.prepare('SELECT id, password_hash FROM admin_users').all();
  for (const adm of allAdmins) {
    if (adm.password_hash && !adm.password_hash.startsWith('scrypt:') && adm.password_hash !== 'firebase_authenticated') {
      db.prepare('UPDATE admin_users SET password_hash = ? WHERE id = ?').run(hashPassword(adm.password_hash), adm.id);
    }
  }
}

// Ensure an empty whatsapp_settings row exists (no fake phone numbers or masked dummy tokens)
const waCount = db.prepare('SELECT COUNT(*) as count FROM whatsapp_settings').get().count;
if (waCount === 0) {
  db.prepare(`
    INSERT INTO whatsapp_settings (provider, business_phone_id, phone_number, api_key_masked, api_token, template_name, is_configured, auto_retry_failed)
    VALUES ('Meta WhatsApp Business Cloud API', '', '', '', '', '', 0, 1)
  `).run();
}

// Ensure baseline verified club metadata keys exist (no fabricated contact numbers, UPI IDs, or demo content)
const defaultSettings = [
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

const checkSetting = db.prepare('SELECT key FROM website_settings WHERE key = ?');
const insertSetting = db.prepare('INSERT INTO website_settings (key, value) VALUES (?, ?)');
for (const [k, v] of defaultSettings) {
  if (!checkSetting.get(k)) {
    insertSetting.run(k, v);
  }
}

module.exports = {
  db,
  dataDir,
  uploadsDir,
  hashPassword,
  verifyPassword,
  allocateUniqueMemberId
};
