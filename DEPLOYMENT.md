# Subhas Sangha Club — Production Deployment Guide

Official launch guide for the **Subhas Sangha Club, Kumarghat** full-stack web application (`Node.js` + `Express 5` + dual-mode `SQLite`/`Turso` + dual-mode `local uploads`/`Cloudinary`).

---

## Option A (Recommended — \$0/month, No Credit Card, Zero Data Loss)

| Layer | Service | Role |
|---|---|---|
| **Frontend** | **GitHub Pages** | Serves static HTML/CSS/JS (`https://debsouvik320-crypto.github.io/Subhas-sangha-club/`) |
| **Backend API** | **Render Free** | Runs Express API via [render.yaml](render.yaml) (stateless — no data stored on disk!) |
| **Database** | **Turso Free (Starter)** | Persistent SQLite/libSQL (`5 GB` storage, 500M reads/mo, 10M writes/mo) |
| **Media / Photos** | **Cloudinary Free** | Persistent HTTPS photo/media storage (`25` shared credits/mo) |

> **Local development stays unchanged:** When `TURSO_DATABASE_URL` and `CLOUDINARY_URL` are unset, `npm start` automatically runs on local SQLite (`data/subhas_sangha.db`) and local `uploads/`.

### Step 1: Create Free Turso & Cloudinary Accounts (No Credit Card)
1. **Turso** (https://turso.tech):
   - Create a database named `subhas-sangha-club` (choose the nearest region to India, e.g. Singapore/Mumbai).
   - Copy **Database URL** (`libsql://...`) → `TURSO_DATABASE_URL`.
   - Click **Create Token** (Read & Write) → `TURSO_AUTH_TOKEN`.
2. **Cloudinary** (https://cloudinary.com/users/register_free):
   - Verify your email and open **Dashboard**.
   - Copy **API Environment variable** (`cloudinary://<API_KEY>:<API_SECRET>@<CLOUD_NAME>`) → `CLOUDINARY_URL`.
   - Never paste any of these values into chat or commit them to Git.

### Step 2: Verify Credentials & Run Dry-Run Locally
In a temporary PowerShell window (secrets stay in memory only):
```powershell
$env:TURSO_DATABASE_URL="YOUR_TURSO_DATABASE_URL"
$env:TURSO_AUTH_TOKEN="YOUR_TURSO_AUTH_TOKEN"
$env:CLOUDINARY_URL="YOUR_CLOUDINARY_URL"

# 1. Confirm Git tracks no secrets, DB, or uploads
git status -s

# 2. Safe read-only connection pings (zero writes/uploads)
node -e "const {createClient}=require('@libsql/client'); const c=createClient({url:process.env.TURSO_DATABASE_URL,authToken:process.env.TURSO_AUTH_TOKEN}); c.execute('SELECT 1 AS ok').then(r=>{console.log('Turso OK:', r.rows); c.close();}).catch(e=>console.error('Turso ERR:', e.message));"
node -e "const cl=require('cloudinary').v2; cl.config({secure:true}); cl.api.ping().then(r=>console.log('Cloudinary OK:', r.status)).catch(e=>console.error('Cloudinary ERR:', e.message));"

# 3. Safe DRY-RUN (zero uploads, zero DB writes)
npm run migrate:dry-run
```

### Step 3: Run One-Time Safe Migration (Resumable & Idempotent)
Using the verified WAL-safe backup snapshot inside `data/backups/`:
```powershell
node scripts/migrate_to_turso_cloudinary.js --execute
```
- Saves an atomic checkpoint after every uploaded photo at `data/backups/cloudinary_url_checkpoint.json`.
- If interrupted, re-running the exact same command skips already-uploaded valid files and resumes cleanly.
- Never overwrites existing Cloudinary assets (`overwrite: false`).
- Preserves all **27 tables**, primary keys, **3 albums (`#2: 70`, `#3: 8`, `#4: 5`)**, **89 photo records**, SHA-256 hashes, **4 admin accounts**, **2 invitations**, and **31 website settings**.
- Leaves your original `data/subhas_sangha.db` and all **94** files in `uploads/` completely untouched.
- *(Optional)* Pass `--include-unreferenced` only if you also want the 5 unreferenced local files archived to Cloudinary.

### Step 4: Deploy Backend to Render Free
1. Sign up at https://render.com (no credit card required for Free Web Services).
2. Create a **New Web Service** (or **Blueprint** using [render.yaml](render.yaml)) connected to `https://github.com/debsouvik320-crypto/Subhas-sangha-club`.
3. Confirm settings:
   - **Runtime**: Node (`>=22.5.0`, set in `package.json` `engines`)
   - **Build Command**: `npm install` *(do NOT run `npm run build` because `scratch/` is gitignored)*
   - **Start Command**: `npm start`
   - **Health Check Path**: `/api/health`
4. Set **Environment Variables** in Render Dashboard:
   - `NODE_ENV` = `production`
   - `ALLOWED_ORIGINS` = `https://debsouvik320-crypto.github.io`
   - `CLOUDINARY_FOLDER` = `subhas-sangha`
   - `TURSO_DATABASE_URL` = *(your Turso URL)*
   - `TURSO_AUTH_TOKEN` = *(your Turso token)*
   - `CLOUDINARY_URL` = *(your Cloudinary URL)*
   - **Leave unset:** `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `SUPER_ADMIN_SETUP_TOKEN`, `ADMIN_INVITE_CODE`.
5. Once live, open `https://<your-render-url>/api/health` and confirm `{ "status": "ok", "database_mode": "turso", "media_mode": "cloudinary" }`.

### Step 5: Connect GitHub Pages Frontend to Render Backend
Add this line inside `<head>` (above `<script src="api.js">`) on all **13 pages loading `api.js`**:
```html
<meta name="club-api-base" content="https://<your-render-url>">
```
Pages: `index.html`, `gallery.html`, `admin.html`, `admin-register.html`, `admin-setup.html`, `admission.html`, `blood-donation.html`, `donate.html`, `durga-puja.html`, `events.html`, `existing-registration.html`, `member-dashboard.html`, `notices.html`.

Push those updated HTML/JS/config files (never `.env`, `data/`, or `uploads/`) to GitHub.

### Step 6: Firebase Authorized Domains & Live Testing
1. **Firebase Console → Authentication → Settings → Authorized domains**: confirm `debsouvik320-crypto.github.io` (and custom domain, if any) is listed.
2. Verify live:
   - Home Page shows the 3 Published album cards with covers & photo counts + `Contact & Visit Us`.
   - `gallery.html` opens each album (`70`, `8`, `5` photos) with single title/description and Prev/Next lightbox.
   - Admin Login works on **Android mobile Chrome** and **desktop Chrome**, persists across refresh, enforces RBAC, and logs out cleanly.
   - Uploading a new photo saves to Cloudinary and survives a Render restart.

---

## Known Free-Tier Limitations
- **Render Free sleep**: Spins down after **15 min** inactivity; first request after sleep takes **~30–60s** to wake up. Persistent `admin_sessions` (stored in Turso) keep admins signed in across sleeps/restarts.
- **Turso Free inactivity**: Databases with zero queries for **10 days** are **archived (not deleted)** and can be unarchived via CLI/API.
- **Cloudinary Free quota**: Hard cap of **25 shared credits/mo** (no surprise charges; delivery pauses until next cycle if exceeded).

---

## Rollback Instructions
1. Your original local database (`data/subhas_sangha.db`), WAL-safe backup (`data/backups/subhas_sangha_pre_turso_*.db`), SHA-256 uploads manifest (`data/backups/uploads_manifest_pre_turso_*.json`), and all **94** files in `uploads/` are never deleted or overwritten.
2. Previous `server.js` snapshot is preserved locally at `scratch/server_pre_dualmode.js.bak`.
3. To return to local mode anytime, unset `TURSO_DATABASE_URL` and `CLOUDINARY_URL` and run `npm start`.
4. To revert frontend changes on GitHub Pages, revert the commit adding `<meta name="club-api-base">`.
5. Admin backup downloads work in both modes: **Admin Panel → Database & Backup** downloads `.db` locally or a full JSON snapshot on Turso.

---

## Final Production Checklist
- [ ] Local WAL-safe backup verified in `data/backups/`
- [ ] Turso Free database created + ping check passed
- [ ] Cloudinary Free account created + ping check passed
- [ ] `node scripts/migrate_to_turso_cloudinary.js --execute` completed & row counts verified
- [ ] Render Free service deployed with `/api/health` returning `ok`, `turso`, `cloudinary`
- [ ] `<meta name="club-api-base">` added to all 13 HTML pages and pushed to GitHub Pages
- [ ] Firebase Authorized Domains includes `debsouvik320-crypto.github.io`
- [ ] Live Gallery albums, covers, lightbox, and Club Info verified
- [ ] Live Admin Login, refresh persistence, RBAC, and logout verified on Android & desktop Chrome

---

## Alternative: Self-Hosted Linux VPS (Optional, Paid)
If you ever upgrade to a VPS (~$4–6/mo), run `npm install && npm start` under **PM2** behind **Caddy** or **Nginx** for automatic HTTPS, mounting persistent `data/` and `uploads/` directly (or setting `DATA_DIR` / `UPLOADS_DIR`).
