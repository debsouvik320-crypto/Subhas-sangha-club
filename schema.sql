-- Subhas Sangha Club Kumarghat
-- Official Database Schema (SQLite)
-- ESTD. 1979 · Registration No.: 9807

PRAGMA foreign_keys = ON;

-- 1. Admin Users & Role-Based Access Control (RBAC)
CREATE TABLE IF NOT EXISTS admin_users (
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

-- 2. Master Club Members Table
-- Statuses: Active, Pending Verification, Deceased, Resigned, Expelled, Historical / Inactive
CREATE TABLE IF NOT EXISTS members (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  member_id TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  father_name TEXT,
  dob TEXT,
  phone TEXT NOT NULL,
  email TEXT,
  present_address TEXT NOT NULL,
  permanent_address TEXT,
  original_membership_no TEXT,
  year_of_joining INTEGER NOT NULL,
  category TEXT NOT NULL DEFAULT 'General',
  blood_group TEXT,
  occupation TEXT,
  photo_url TEXT,
  status TEXT NOT NULL CHECK (status IN ('Active', 'Pending Verification', 'Deceased', 'Resigned', 'Expelled', 'Historical / Inactive')),
  is_existing_member_reg INTEGER DEFAULT 0,
  date_of_death TEXT,
  resignation_date TEXT,
  resignation_reason TEXT,
  expulsion_date TEXT,
  expulsion_reason TEXT,
  notes TEXT,
  whatsapp_consent INTEGER DEFAULT 1,
  id_assigned_at TEXT,
  approved_at TEXT,
  membership_validity TEXT DEFAULT '',
  admission_fee_paid INTEGER NOT NULL DEFAULT 0,
  admission_fee_amount REAL NOT NULL DEFAULT 0,
  admission_paid_at TEXT,
  membership_plan_id INTEGER,
  last_renewal_at TEXT,
  last_renewal_year INTEGER,
  id_type TEXT DEFAULT '',
  id_number TEXT DEFAULT '',
  id_document_url TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 3. Audit Logs (Mandatory audit trail for status changes and sensitive operations)
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  member_id TEXT NOT NULL,
  member_name TEXT NOT NULL,
  admin_email TEXT NOT NULL,
  admin_role TEXT NOT NULL,
  action TEXT NOT NULL,
  previous_status TEXT,
  new_status TEXT,
  reason_or_notes TEXT,
  timestamp TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 4. Managing Committee (Biennial Office Bearers)
CREATE TABLE IF NOT EXISTS committee_members (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  designation TEXT NOT NULL,
  name TEXT NOT NULL,
  tenure TEXT DEFAULT '2025–2027',
  photo TEXT,
  contact TEXT DEFAULT 'Club Office, Kumarghat',
  visible INTEGER DEFAULT 1,
  display_order INTEGER DEFAULT 0
);

-- 5. New Admission Applications (General public applications)
CREATE TABLE IF NOT EXISTS admission_applications (
  id TEXT PRIMARY KEY,
  full_name TEXT NOT NULL,
  father_name TEXT,
  dob TEXT,
  gender TEXT,
  blood_group TEXT,
  occupation TEXT,
  phone TEXT NOT NULL,
  email TEXT,
  present_address TEXT NOT NULL,
  permanent_address TEXT,
  id_type TEXT,
  id_number TEXT,
  introducer_name TEXT,
  introducer_phone TEXT,
  introducer_id TEXT,
  type TEXT NOT NULL,
  plan_id INTEGER,
  is_student INTEGER NOT NULL DEFAULT 0,
  student_institution TEXT DEFAULT '',
  student_proof_type TEXT DEFAULT '',
  student_proof_number TEXT DEFAULT '',
  student_proof_url TEXT DEFAULT '',
  student_verification_status TEXT DEFAULT 'Not Required',
  payment_type TEXT NOT NULL DEFAULT 'initial_admission',
  member_id TEXT DEFAULT '',
  admission_fee_amount REAL NOT NULL DEFAULT 0,
  membership_fee_amount REAL NOT NULL DEFAULT 0,
  admission_fee_paid INTEGER NOT NULL DEFAULT 0,
  renewal_year INTEGER,
  fee REAL DEFAULT 0,
  payment_method TEXT,
  payment_status TEXT,
  payment_proof_url TEXT DEFAULT '',
  transaction_id TEXT,
  status TEXT DEFAULT 'Pending Review',
  created_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 6. Community & Social Welfare Activities
CREATE TABLE IF NOT EXISTS activities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  slug TEXT UNIQUE,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  date TEXT,
  location TEXT,
  cover_photo TEXT,
  gallery_photos TEXT DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'Published' CHECK(status IN ('Published', 'Draft', 'Archived')),
  display_order INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 7. Mega Blood Donation Camps
CREATE TABLE IF NOT EXISTS blood_camps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  camp_date TEXT NOT NULL,
  location TEXT NOT NULL,
  organizer_info TEXT DEFAULT 'Subhas Sangha Club in association with Unakoti District Hospital',
  description TEXT,
  cover_photo TEXT,
  photos TEXT DEFAULT '[]',
  donors_count INTEGER DEFAULT 0,
  blood_units_collected INTEGER DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'Published' CHECK(status IN ('Upcoming', 'Published', 'Completed', 'Archived')),
  summary_notes TEXT,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 8. Blood Donors Registry (Confidential coordination, separated from general club members)
CREATE TABLE IF NOT EXISTS blood_donors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  camp_id INTEGER,
  donor_name TEXT NOT NULL,
  blood_group TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT,
  dob TEXT,
  last_donation_date TEXT,
  medical_notes TEXT,
  consent_given INTEGER DEFAULT 1,
  status TEXT DEFAULT 'Registered' CHECK(status IN ('Registered', 'Donated', 'Deferred', 'Cancelled')),
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  FOREIGN KEY (camp_id) REFERENCES blood_camps(id) ON DELETE SET NULL
);

-- 9. Online & Offline Club Donations
CREATE TABLE IF NOT EXISTS donations (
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

-- 10. Notice Board
CREATE TABLE IF NOT EXISTS notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  notice_no TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  category TEXT DEFAULT 'General',
  description TEXT NOT NULL,
  publication_date TEXT NOT NULL,
  event_date TEXT,
  attachment_url TEXT,
  is_pinned INTEGER DEFAULT 0,
  show_on_homepage INTEGER DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'Published' CHECK(status IN ('Draft', 'Published', 'Archived', 'Unpublished')),
  whatsapp_sent INTEGER DEFAULT 0,
  whatsapp_sent_at TEXT,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 11. WhatsApp Configuration Settings
CREATE TABLE IF NOT EXISTS whatsapp_settings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider TEXT DEFAULT 'WhatsApp Business Cloud API',
  business_phone_id TEXT DEFAULT '',
  phone_number TEXT DEFAULT '+919862100011',
  api_key_masked TEXT DEFAULT '',
  api_token TEXT DEFAULT '',
  template_name TEXT DEFAULT 'club_notice_broadcast',
  webhook_verify_token TEXT DEFAULT '',
  is_configured INTEGER DEFAULT 0,
  auto_retry_failed INTEGER DEFAULT 1,
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 12. WhatsApp Broadcast Logs
CREATE TABLE IF NOT EXISTS whatsapp_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  notice_id INTEGER,
  campaign_name TEXT NOT NULL,
  recipient_count INTEGER DEFAULT 0,
  sent_count INTEGER DEFAULT 0,
  delivered_count INTEGER DEFAULT 0,
  failed_count INTEGER DEFAULT 0,
  status TEXT DEFAULT 'Completed',
  details TEXT DEFAULT '[]',
  timestamp TEXT DEFAULT (datetime('now', 'localtime')),
  FOREIGN KEY (notice_id) REFERENCES notices(id) ON DELETE SET NULL
);

-- 13. Photo Gallery Albums
CREATE TABLE IF NOT EXISTS gallery_albums (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  category TEXT NOT NULL CHECK(category IN ('Durga Puja', 'Tree Plantation', 'Awareness Programs', 'Mega Blood Donation Camp', 'Cricket Tournament', 'Volunteering & Social Work', 'Other Club Events')),
  description TEXT,
  event_date TEXT,
  cover_photo TEXT,
  status TEXT NOT NULL DEFAULT 'Published' CHECK(status IN ('Published', 'Draft', 'Archived')),
  display_order INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 14. Photo Gallery Items
CREATE TABLE IF NOT EXISTS gallery_photos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  album_id INTEGER,
  category TEXT NOT NULL,
  title TEXT,
  caption TEXT,
  photo_url TEXT NOT NULL,
  event_date TEXT,
  event_year INTEGER,
  file_hash TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Published' CHECK(status IN ('Published', 'Hidden')),
  display_order INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  FOREIGN KEY (album_id) REFERENCES gallery_albums(id) ON DELETE SET NULL
);

-- 15. Website Content & Brand Settings Key-Value Store
CREATE TABLE IF NOT EXISTS website_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 16. Contact Form Messages
CREATE TABLE IF NOT EXISTS contact_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT,
  phone TEXT,
  subject TEXT DEFAULT 'General Enquiry',
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'New' CHECK(status IN ('New', 'Read', 'Replied', 'Archived')),
  admin_notes TEXT DEFAULT '',
  ip_address TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 17. Events & Programs Management
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'Community',
  event_date TEXT NOT NULL,
  event_time TEXT DEFAULT '',
  location TEXT DEFAULT 'Kumarghat, Tripura',
  description TEXT NOT NULL,
  poster_url TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Upcoming' CHECK(status IN ('Upcoming', 'Ongoing', 'Completed', 'Cancelled', 'Draft')),
  is_featured INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 18. Video Gallery
CREATE TABLE IF NOT EXISTS videos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'Other Club Events',
  description TEXT DEFAULT '',
  video_url TEXT NOT NULL,
  thumbnail_url TEXT DEFAULT '',
  event_year INTEGER,
  event_date TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Published' CHECK(status IN ('Published', 'Hidden')),
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 19. Annual Durga Puja Information (editable every year)
CREATE TABLE IF NOT EXISTS durga_puja_info (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  year INTEGER UNIQUE NOT NULL,
  theme_title TEXT NOT NULL,
  history_text TEXT DEFAULT '',
  description TEXT DEFAULT '',
  committee_notes TEXT DEFAULT '',
  schedule_text TEXT DEFAULT '',
  cultural_programs TEXT DEFAULT '',
  announcements TEXT DEFAULT '',
  banner_image TEXT DEFAULT 'assets/gallery/durga_puja.jpg',
  is_active INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 20. Password Reset Tokens (stored as SHA-256 hash only, single-use)
CREATE TABLE IF NOT EXISTS password_resets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_user_id INTEGER NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  expires_at TEXT NOT NULL,
  used INTEGER DEFAULT 0,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  FOREIGN KEY (admin_user_id) REFERENCES admin_users(id) ON DELETE CASCADE
);

-- 21. Single-Use Admin Invitation Codes (stored as SHA-256 hash only)
CREATE TABLE IF NOT EXISTS admin_invitations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code_hash TEXT UNIQUE NOT NULL,
  code_prefix TEXT NOT NULL,
  intended_email TEXT,
  suggested_role TEXT DEFAULT 'Admin',
  created_by TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  used_by_email TEXT,
  used_at TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  revoked_by TEXT,
  revoked_at TEXT,
  created_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- Indexes for lightning-fast search and integrity checks
CREATE INDEX IF NOT EXISTS idx_members_status ON members(status);
CREATE INDEX IF NOT EXISTS idx_members_phone ON members(phone);
CREATE INDEX IF NOT EXISTS idx_members_member_id ON members(member_id);
CREATE INDEX IF NOT EXISTS idx_members_orig_no ON members(original_membership_no);
CREATE INDEX IF NOT EXISTS idx_audit_member_id ON audit_logs(member_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_donations_status ON donations(status);
CREATE INDEX IF NOT EXISTS idx_donations_receipt ON donations(receipt_no);
CREATE INDEX IF NOT EXISTS idx_notices_status ON notices(status);
CREATE INDEX IF NOT EXISTS idx_notices_pinned ON notices(is_pinned);
CREATE INDEX IF NOT EXISTS idx_activities_category ON activities(category);
CREATE INDEX IF NOT EXISTS idx_gallery_category ON gallery_photos(category);
CREATE INDEX IF NOT EXISTS idx_contact_status ON contact_messages(status);
CREATE INDEX IF NOT EXISTS idx_events_status ON events(status);
CREATE INDEX IF NOT EXISTS idx_events_date ON events(event_date);
CREATE INDEX IF NOT EXISTS idx_videos_category ON videos(category);
CREATE INDEX IF NOT EXISTS idx_durga_puja_year ON durga_puja_info(year);
-- 22. Financial Ledger (Income & Expenses)
CREATE TABLE IF NOT EXISTS finance_transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tx_type TEXT NOT NULL CHECK(tx_type IN ('Income', 'Expense')),
  category TEXT NOT NULL DEFAULT 'General',
  title TEXT NOT NULL,
  amount REAL NOT NULL CHECK(amount >= 0),
  tx_date TEXT NOT NULL,
  payment_method TEXT DEFAULT 'Cash',
  reference_no TEXT DEFAULT '',
  notes TEXT DEFAULT '',
  recorded_by TEXT NOT NULL,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 23. Committee Meeting Records
CREATE TABLE IF NOT EXISTS committee_meetings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  meeting_date TEXT NOT NULL,
  meeting_time TEXT DEFAULT '',
  location TEXT DEFAULT '',
  attendees TEXT DEFAULT '',
  agenda TEXT DEFAULT '',
  minutes TEXT DEFAULT '',
  decisions TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Scheduled' CHECK(status IN ('Scheduled', 'Completed', 'Cancelled')),
  recorded_by TEXT NOT NULL,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 24. Dynamic Membership Plans & Pricing
CREATE TABLE IF NOT EXISTS membership_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  billing_cycle TEXT NOT NULL DEFAULT 'Yearly' CHECK(billing_cycle IN ('Monthly', 'Yearly', 'Lifetime', 'One-Time', 'Free')),
  price REAL NOT NULL DEFAULT 0 CHECK(price >= 0),
  admission_fee REAL NOT NULL DEFAULT 0 CHECK(admission_fee >= 0),
  description TEXT DEFAULT '',
  benefits TEXT DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,
  is_default INTEGER NOT NULL DEFAULT 0,
  is_student_plan INTEGER NOT NULL DEFAULT 0,
  student_proof_label TEXT DEFAULT '',
  student_eligibility_note TEXT DEFAULT '',
  display_order INTEGER NOT NULL DEFAULT 0,
  updated_by_id INTEGER,
  updated_by_email TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

-- 25. Membership Price History Log (audit trail of every fee change)
CREATE TABLE IF NOT EXISTS membership_price_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  plan_id INTEGER NOT NULL,
  plan_name TEXT NOT NULL,
  old_price REAL,
  new_price REAL NOT NULL,
  change_note TEXT DEFAULT '',
  admin_id INTEGER NOT NULL,
  admin_email TEXT NOT NULL,
  admin_role TEXT NOT NULL,
  changed_at TEXT DEFAULT (datetime('now', 'localtime')),
  FOREIGN KEY (plan_id) REFERENCES membership_plans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_password_resets_hash ON password_resets(token_hash);
CREATE INDEX IF NOT EXISTS idx_admin_invitations_hash ON admin_invitations(code_hash);
CREATE INDEX IF NOT EXISTS idx_finance_tx_type ON finance_transactions(tx_type);
CREATE INDEX IF NOT EXISTS idx_finance_tx_date ON finance_transactions(tx_date);
CREATE INDEX IF NOT EXISTS idx_committee_meetings_date ON committee_meetings(meeting_date);
CREATE INDEX IF NOT EXISTS idx_membership_plans_active ON membership_plans(is_active);
-- 26. Identity Verification Document Types (strictly separated from fee/plan records)
CREATE TABLE IF NOT EXISTS identity_document_types (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  doc_key TEXT UNIQUE NOT NULL,
  label TEXT NOT NULL,
  placeholder TEXT DEFAULT 'Enter document number',
  input_hint TEXT DEFAULT 'Enter your valid identity document number.',
  validation_pattern TEXT DEFAULT '',
  max_length INTEGER DEFAULT 30,
  is_required INTEGER NOT NULL DEFAULT 1,
  is_active INTEGER NOT NULL DEFAULT 1,
  display_order INTEGER NOT NULL DEFAULT 0,
  updated_by_id INTEGER,
  updated_by_email TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

CREATE INDEX IF NOT EXISTS idx_membership_price_history_plan ON membership_price_history(plan_id);
-- 27. Atomic Sequential Membership ID Counter (SSC-YYYY-0001)
CREATE TABLE IF NOT EXISTS member_id_sequences (
  year INTEGER PRIMARY KEY,
  last_seq INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT DEFAULT (datetime('now', 'localtime'))
);

CREATE INDEX IF NOT EXISTS idx_identity_docs_active ON identity_document_types(is_active);

-- 28. Persistent Admin Sessions (keeps logins alive across Render Free sleeps/restarts)
CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  admin_user_id INTEGER NOT NULL,
  session_json TEXT NOT NULL,
  remember_me INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  created_at TEXT DEFAULT (datetime('now', 'localtime')),
  FOREIGN KEY (admin_user_id) REFERENCES admin_users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions(admin_user_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);
