# Subhas Sangha Club — Production Deployment Guide

Official launch guide for the **Subhas Sangha Club, Kumarghat** full-stack web application (`Node.js` + `Express 5` + `SQLite`).

## 1. Prerequisites
- **Node.js 22+** (tested on **Node.js 24.20.0** — uses built-in `node:sqlite`)
- **npm 10+**
- A Linux/Windows VPS, Render/Railway/Fly.io container, or managed Node host with persistent disk storage for `data/` and `uploads/`.

## 2. Environment Variables (`.env`)
Copy `.env.example` to `.env` and fill in real values. **Never commit `.env` to Git.**

```env
PORT=8080
NODE_ENV=production
ADMIN_EMAIL=your_verified_admin_email@example.com
ADMIN_PASSWORD=SetAStrongUniquePassword123!
```

> **Note:** Setting `NODE_ENV=production` disables console logging of password reset tokens and enforces production behavior.

## 3. Install, Verify & Start
```bash
npm install
npm run build
npm start
```
- **Build check (`npm run build`):** verifies JS syntax across backend/client modules, inline scripts across all HTML pages, and DOM element ID integrity.
- **Health endpoint:** `GET /api/health` returns `{ "status": "ok" }` when Express and SQLite are healthy.

## 4. Process Manager & HTTPS (Production Server)
Run Node with **PM2** (or `systemd`) behind **Nginx** or **Caddy** for automatic HTTPS (TLS) and custom domain routing:

```bash
npm install -g pm2
pm2 start server.js --name subhas-sangha
pm2 save
pm2 startup
```

### Example Caddyfile (Automatic Let's Encrypt HTTPS)
```caddy
subhassangha.org, www.subhassangha.org {
    reverse_proxy localhost:8080
}
```

### Example Nginx Config
```nginx
server {
    server_name subhassangha.org www.subhassangha.org;
    client_max_body_size 25M;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## 5. Backups & Persistence
- Persist both `data/subhas_sangha.db` (plus `-wal`/`-shm` files) and `uploads/`.
- Admins can download a consistent SQLite snapshot anytime from **Admin Panel → 18. Database & Backup**.
- Schedule automated daily backups of `data/` and `uploads/` on your host.

## 6. Security Checklist (Already Built-In)
- Direct HTTP access to `.env*`, `server.js`, `db.js`, `schema.sql`, `data/`, `scratch/`, `package*.json`, and `*.rules` is blocked (`403 Forbidden`).
- Security response headers enabled (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `X-XSS-Protection`, `Permissions-Policy`, `x-powered-by` disabled).
- Sliding-window rate limiting active on auth and public form endpoints.
- Strict upload extension/MIME allowlist (images, PDF, MP4/WebM/MOV only).
- Salted `scrypt` password hashing, single-use SHA-256-hashed password reset tokens, 24h session expiry, and audit logs.
- Public `/api/members` masks phone numbers and addresses; private records are admin-only.

## 7. SEO & Google Search Console
- Update the domain in `sitemap.xml` and `<link rel="canonical">` tags if you use a domain other than `https://subhassangha.org`.
- Submit `https://<your-domain>/sitemap.xml` in Google Search Console.
- `robots.txt` allows public pages and disallows `/admin.html`, `/admin`, and `/api/`.

## 8. External Credentials Required (Optional / As Needed)
1. **Firebase Auth Console:** Ensure authorized domains include your production domain (e.g., `subhassangha.org`) so Firebase sign-in and password-reset emails work.
2. **Meta WhatsApp Business Cloud API:** Enter Phone Number ID, Permanent Access Token, and approved template name in **Admin Panel → 12. WhatsApp Broadcast** if you want automated broadcasts (manual `wa.me` share links work without credentials).
3. **Official Bank/UPI Details:** Update verified UPI ID, payee name, and QR code image in **Admin Panel → 15. Logo & Branding**.
4. **SMTP Email Provider (Optional):** Local password reset logs one-time tokens to the server console in non-production mode; wire an SMTP provider or use Firebase password reset emails for end-to-end emailed resets in production.
