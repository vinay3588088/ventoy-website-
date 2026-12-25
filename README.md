# LEX Notes — Full-Stack BA.LL.B. Notes & PDF Storefront

**Your Law Journey. Simplified.**

A complete, animated, security-hardened full-stack website for selling the **BA.LL.B. Semester 1 Complete Notes Pack** (Economics, Sociology, Political Science, General English) for **₹99** with **YOUPI PG** UPI payment gateway verification, manual UTR fallback, protected PDF delivery, a Student Library portal, and an Admin Console.

---

## Features Built

- **Animated Editorial Storefront (`/`)** — Deep midnight-navy & antique-gold aesthetic, Playfair Display + DM Sans typography, bespoke editorial photography, opening monogram preloader, ambient gold-dust particle canvas, interactive 3D fanned volume stack, scroll progress filament, magnetic buttons, 3D specular-tilt subject cards, kinetic marquee, count-up metrics, smooth CSS-grid FAQ accordions, interactive **Peek Inside PDFs** modal, and working waitlist signup for Semesters 02–04.
- **Server-Verified Checkout & YOUPI PG Webhook (`/api/youpi-webhook`)**:
  - Price (`₹99.00` / `9900` paise) is always server-authoritative.
  - Raw request bytes are read **before** JSON parsing (`express.raw`).
  - `X-Gateway-Signature` verified via HMAC-SHA256 + `crypto.timingSafeEqual`.
  - Persistent deduplication of `X-Gateway-Delivery-Id`.
  - Strictly enforces `method === "UPI"`, `event === "RECONCILED"`, and `settlementState === "RECONCILED"`.
  - `OBSERVED_SUCCESS`, `NOT_RECONCILED`, and browser callbacks **never** unlock PDFs.
  - Prevents cross-order UTR reuse and handles duplicate deliveries idempotently.
- **Manual UPI / UTR Fallback** — Copyable UPI ID, UTR submission, and optional payment screenshot upload stored outside `public/`.
- **Protected PDF Vault (`private_pdfs/`)** — PDFs are never publicly accessible. Downloads stream through `/api/downloads/:orderId/:subjectId` only after `PAID_RECONCILED` status + valid student session/token.
- **Student Library Portal (`/library.html`)** — Auto-polling order status and anytime PDF re-downloads by email + Order ID.
- **Admin Console (`/admin.html`)** — KPI analytics, order filtering, one-click approve/reject, proof screenshot viewer, in-browser PDF uploader/replacer (with `%PDF-` magic-byte check), live webhook audit log, waitlist viewer, and CSV export.

---

## Quick Start Locally

1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy environment file:
   ```bash
   cp .env.example .env
   ```
   *(Update `SESSION_SECRET`, `ADMIN_PASSWORD`, and leave `DEMO_MODE=true` for local testing.)*
3. Generate the 4 starter PDFs inside `private_pdfs/`:
   ```bash
   npm run generate-pdfs
   ```
4. Run the webhook security tests:
   ```bash
   npm run test:webhook
   ```
5. Start the server:
   ```bash
   npm start
   ```
6. Open:
   - Storefront: `http://localhost:3000`
   - Student Library: `http://localhost:3000/library.html`
   - Admin Console: `http://localhost:3000/admin.html`

---

## Replacing With Your Real Notes PDFs

Either:
1. Upload directly from **`/admin.html` → Manage PDFs**, **OR**
2. Replace these files inside `private_pdfs/`:
   - `economics-sem1.pdf`
   - `sociology-sem1.pdf`
   - `political-science-sem1.pdf`
   - `general-english-sem1.pdf`

---

## Connecting Live YOUPI PG

In your hosting environment variables (never inside HTML):
- `YOUPI_SCRIPT_URL`: Your real checkout script URL (e.g., `https://pay.yourdomain.com/youpi.js`)
- `YOUPI_PUBLIC_KEY`: Your merchant **public** key
- `YOUPI_WEBHOOK_SECRET`: Your server-only HMAC-SHA256 webhook signing secret
- `DEMO_MODE`: **`false`** (critical in production!)

Configure your YOUPI dashboard webhook URL to:
```
https://YOUR-DOMAIN.com/api/youpi-webhook
```

---

## Hosting Guide Summary

Because this app has a real Node.js backend, HMAC webhook endpoint, and private PDF vault, host it on a Node.js platform (not GitHub Pages alone):
1. **Render (Easiest)** — Connect GitHub repo → detects `render.yaml` automatically → set env vars → attach a persistent disk mounted at `/app/data`, `/app/private_pdfs`, `/app/uploads` (or upgrade storage to Postgres + S3/R2 as you scale).
2. **Railway** — One-click GitHub deploy, supports persistent volumes & automatic HTTPS custom domains.
3. **VPS (Hostinger / DigitalOcean / Hetzner)** — Run with Docker (`docker build -t lex-notes . && docker run -d -p 3000:3000 --env-file .env lex-notes`) behind Nginx/Caddy with free Let's Encrypt HTTPS.
