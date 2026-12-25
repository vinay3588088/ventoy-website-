'use strict';

require('dotenv').config();

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');

const config = require('./lib/config');
const store = require('./lib/store');
const {
  safeEqual,
  computeHmacHex,
  signToken,
  verifyToken,
  parseCookies,
  isValidPdfBuffer,
  generateOrderId,
  generateOpaqueToken,
  sanitizeCsvCell
} = require('./lib/security');
const { createYoupiWebhookHandler } = require('./lib/youpi-webhook');

// Ensure runtime directories exist
[config.DATA_DIR, config.PDF_DIR, config.UPLOAD_DIR].forEach((dir) => {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
});

const app = express();

// Trust proxy when hosted behind Render / Railway / Cloudflare / Nginx
if (config.IS_PROD) {
  app.set('trust proxy', 1);
}

// Compute allowed script/connect origins for YOUPI PG if configured
let youpiOrigin = '';
if (config.YOUPI_SCRIPT_URL) {
  try {
    youpiOrigin = new URL(config.YOUPI_SCRIPT_URL).origin;
  } catch {}
}

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'same-origin' },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          "'unsafe-inline'",
          ...(youpiOrigin ? [youpiOrigin] : [])
        ],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:', 'blob:', ...(youpiOrigin ? [youpiOrigin] : [])],
        connectSrc: ["'self'", ...(youpiOrigin ? [youpiOrigin] : [])],
        frameSrc: ["'self'", ...(youpiOrigin ? [youpiOrigin] : [])],
        objectSrc: ["'none'"]
      }
    }
  })
);

// Rate limiters
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false
});
const orderLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many requests. Please wait a few minutes.' }
});
const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many login attempts. Please try again later.' }
});

app.use('/api/', generalLimiter);

// =========================================================================
// CRITICAL: Mount YOUPI webhook BEFORE express.json() so raw bytes are intact
// =========================================================================
app.post(
  '/api/youpi-webhook',
  express.raw({ type: 'application/json', limit: '256kb' }),
  createYoupiWebhookHandler({
    store,
    getWebhookSecret: () => config.YOUPI_WEBHOOK_SECRET,
    expectedCurrency: config.CURRENCY
  })
);

// Standard JSON parsing for all other routes
app.use(express.json({ limit: '512kb' }));
app.use(express.urlencoded({ extended: false }));

// Attach parsed cookies
app.use((req, _res, next) => {
  req.cookies = parseCookies(req.headers.cookie);
  next();
});

// Cookie helpers
function setAuthCookie(res, name, value, maxAgeSeconds) {
  res.cookie(name, value, {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.IS_PROD,
    maxAge: maxAgeSeconds * 1000,
    path: '/'
  });
}

function getAdminSession(req) {
  const token = req.cookies.lex_admin;
  if (!token) return null;
  const decoded = verifyToken(token, config.SESSION_SECRET);
  return decoded && decoded.role === 'admin' ? decoded : null;
}

function requireAdmin(req, res, next) {
  if (!getAdminSession(req)) {
    return res.status(401).json({ ok: false, error: 'Admin authentication required.' });
  }
  next();
}

function getStudentOrderGrant(req, orderId) {
  const queryToken = String(req.query.token || '').trim();
  const headerToken = String(req.get('X-Order-Token') || '').trim();
  const order = store.getOrder(orderId);
  if (!order) return false;

  // Match per-order opaque downloadToken (if paid) or signed student cookie
  if (queryToken && order.downloadToken && safeEqual(queryToken, order.downloadToken)) {
    return true;
  }
  if (headerToken && order.orderAccessToken && safeEqual(headerToken, order.orderAccessToken)) {
    return true;
  }
  const cookieToken = req.cookies.lex_student;
  if (cookieToken) {
    const decoded = verifyToken(cookieToken, config.SESSION_SECRET);
    if (decoded && decoded.role === 'student') {
      if (decoded.orderId === orderId) return true;
      if (
        decoded.email &&
        order.customer?.email &&
        decoded.email.toLowerCase() === order.customer.email.toLowerCase()
      ) {
        return true;
      }
    }
  }
  return false;
}

function sanitizeOrderForStudent(order) {
  const paid = order.status === 'PAID_RECONCILED';
  return {
    orderId: order.orderId,
    productTitle: config.PRODUCT_TITLE,
    customer: {
      name: order.customer?.name || '',
      email: order.customer?.email || '',
      phone: order.customer?.phone || ''
    },
    amountInr: order.amountPaise / 100,
    amountPaise: order.amountPaise,
    currency: order.currency,
    status: order.status,
    paymentSource: order.paymentSource || null,
    utr: order.utr || null,
    hasScreenshot: Boolean(order.screenshotFile),
    reconciliationNote: order.reconciliationNote || null,
    createdAt: order.createdAt,
    updatedAt: order.updatedAt,
    paidAt: order.paidAt || null,
    downloadsCount: Array.isArray(order.downloads) ? order.downloads.length : 0,
    subjects: paid
      ? config.SUBJECTS.map((s) => ({
          id: s.id,
          code: s.code,
          title: s.title,
          pages: s.pages,
          units: s.units,
          downloadUrl: `/api/downloads/${encodeURIComponent(order.orderId)}/${encodeURIComponent(s.id)}?token=${encodeURIComponent(order.downloadToken || '')}`
        }))
      : []
  };
}

// File upload configs (screenshots & PDFs)
const screenshotUpload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, config.UPLOAD_DIR),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname || '').toLowerCase();
      const safeExt = ['.png', '.jpg', '.jpeg', '.webp'].includes(ext) ? ext : '.png';
      cb(null, `utr_${Date.now()}_${crypto.randomBytes(6).toString('hex')}${safeExt}`);
    }
  }),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['image/png', 'image/jpeg', 'image/webp'];
    cb(null, allowed.includes(file.mimetype));
  }
});

const pdfUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 35 * 1024 * 1024 }
});

// =========================================================================
// PUBLIC API
// =========================================================================
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, status: 'healthy', brand: config.BRAND_NAME });
});

app.get('/api/config', (_req, res) => {
  const gatewayConfigured = Boolean(
    config.YOUPI_SCRIPT_URL &&
    config.YOUPI_PUBLIC_KEY &&
    !config.YOUPI_PUBLIC_KEY.includes('YOUR_MERCHANT')
  );
  res.json({
    ok: true,
    brandName: config.BRAND_NAME,
    tagline: config.TAGLINE,
    product: {
      id: config.PRODUCT_ID,
      title: config.PRODUCT_TITLE,
      priceInr: config.PRODUCT_PRICE_INR,
      pricePaise: config.PRODUCT_PRICE_PAISE,
      originalPriceInr: config.PRODUCT_ORIGINAL_PRICE_INR,
      currency: config.CURRENCY
    },
    subjects: config.SUBJECTS.map((s) => ({
      id: s.id,
      code: s.code,
      title: s.title,
      subtitle: s.subtitle,
      description: s.description,
      symbol: s.symbol,
      pages: s.pages,
      units: s.units,
      image: s.image,
      previewHighlights: s.previewHighlights
    })),
    upcomingSemesters: config.UPCOMING_SEMESTERS,
    support: {
      email: config.SUPPORT_EMAIL,
      whatsapp: config.SUPPORT_WHATSAPP
    },
    payment: {
      provider: 'YOUPI_PG',
      scriptUrl: gatewayConfigured ? config.YOUPI_SCRIPT_URL : '',
      publicKey: gatewayConfigured ? config.YOUPI_PUBLIC_KEY : '',
      gatewayConfigured,
      manualUpiId: config.MANUAL_UPI_ID,
      manualUpiName: config.MANUAL_UPI_NAME,
      demoMode: config.DEMO_MODE
    }
  });
});

// Waitlist signup for Semester 02 / 03 / 04
app.post('/api/waitlist', orderLimiter, (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const semester = String(req.body?.semester || 'Semester 02').trim().slice(0, 40);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  }
  const result = store.addSubscriber(email, semester);
  res.json({
    ok: true,
    duplicate: result.duplicate,
    message: result.duplicate
      ? `You're already on the ${semester} waitlist!`
      : `You're on the ${semester} priority list. We'll notify ${email} first.`
  });
});

// Create server-side order (price is ALWAYS server-authoritative!)
app.post('/api/orders', orderLimiter, (req, res) => {
  const name = String(req.body?.name || '').trim().slice(0, 100);
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 140);
  const phone = String(req.body?.phone || '').trim().slice(0, 20);

  if (name.length < 2) {
    return res.status(400).json({ ok: false, error: 'Please enter your full name.' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  }
  if (!/^[0-9+ ()-]{10,20}$/.test(phone)) {
    return res.status(400).json({ ok: false, error: 'Please enter a valid mobile number.' });
  }

  let orderId = generateOrderId();
  while (store.getOrder(orderId)) {
    orderId = generateOrderId();
  }

  const orderAccessToken = generateOpaqueToken(24);
  const now = new Date().toISOString();
  const order = store.createOrder({
    orderId,
    productId: config.PRODUCT_ID,
    customer: { name, email, phone },
    amountPaise: config.PRODUCT_PRICE_PAISE,
    currency: config.CURRENCY,
    status: 'PENDING_PAYMENT',
    paymentSource: null,
    utr: null,
    screenshotFile: null,
    gatewayDeliveryId: null,
    gatewayPaymentId: null,
    orderAccessToken,
    downloadToken: null,
    reconciliationNote: 'Awaiting verified UPI payment.',
    createdAt: now,
    updatedAt: now,
    paidAt: null,
    downloads: []
  });

  // Set signed student session cookie so they can immediately view status & download later
  const cookieVal = signToken(
    { role: 'student', orderId: order.orderId, email: order.customer.email },
    config.SESSION_SECRET,
    60 * 60 * 24 * 30
  );
  setAuthCookie(res, 'lex_student', cookieVal, 60 * 60 * 24 * 30);

  res.status(201).json({
    ok: true,
    order: sanitizeOrderForStudent(order),
    orderAccessToken,
    checkout: {
      order_id: order.orderId,
      amount: Number((order.amountPaise / 100).toFixed(2)),
      amount_paise: order.amountPaise,
      currency: order.currency,
      name: config.BRAND_NAME,
      description: config.PRODUCT_TITLE,
      prefill: { name, email, contact: phone }
    }
  });
});

// Lookup order by Order ID + Email (Student Library Login)
app.post('/api/orders/lookup', orderLimiter, (req, res) => {
  const orderId = String(req.body?.orderId || '').trim().toUpperCase();
  const email = String(req.body?.email || '').trim().toLowerCase();

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ ok: false, error: 'Please enter the email used at checkout.' });
  }

  let matchedOrders = [];
  if (orderId) {
    const order = store.getOrder(orderId);
    if (order && String(order.customer?.email || '').toLowerCase() === email) {
      matchedOrders = [order];
    }
  } else {
    matchedOrders = store.findOrdersByEmail(email);
  }

  if (matchedOrders.length === 0) {
    return res.status(404).json({ ok: false, error: 'No matching order found for those details.' });
  }

  const cookieVal = signToken(
    { role: 'student', orderId: matchedOrders[0].orderId, email },
    config.SESSION_SECRET,
    60 * 60 * 24 * 30
  );
  setAuthCookie(res, 'lex_student', cookieVal, 60 * 60 * 24 * 30);

  res.json({
    ok: true,
    orders: matchedOrders.map(sanitizeOrderForStudent)
  });
});

// Get current student's orders from session cookie
app.get('/api/my-orders', (req, res) => {
  const token = req.cookies.lex_student;
  const decoded = token ? verifyToken(token, config.SESSION_SECRET) : null;
  if (!decoded || decoded.role !== 'student') {
    return res.status(401).json({ ok: false, error: 'Not signed in.' });
  }
  const orders = store.findOrdersByEmail(decoded.email);
  res.json({
    ok: true,
    email: decoded.email,
    orders: orders.map(sanitizeOrderForStudent)
  });
});

app.post('/api/my-orders/logout', (_req, res) => {
  res.clearCookie('lex_student', { path: '/' });
  res.json({ ok: true });
});

// Poll single order status (authorized student or admin)
app.get('/api/orders/:orderId', (req, res) => {
  const orderId = String(req.params.orderId || '').trim().toUpperCase();
  const order = store.getOrder(orderId);
  if (!order) {
    return res.status(404).json({ ok: false, error: 'Order not found.' });
  }
  if (!getStudentOrderGrant(req, orderId) && !getAdminSession(req)) {
    return res.status(403).json({ ok: false, error: 'Access denied.' });
  }
  res.json({ ok: true, order: sanitizeOrderForStudent(order) });
});

// Submit manual UPI UTR + optional payment screenshot (never auto-unlocks!)
app.post('/api/orders/:orderId/submit-utr', orderLimiter, screenshotUpload.single('screenshot'), (req, res) => {
  const orderId = String(req.params.orderId || '').trim().toUpperCase();
  const order = store.getOrder(orderId);
  if (!order) {
    return res.status(404).json({ ok: false, error: 'Order not found.' });
  }
  if (!getStudentOrderGrant(req, orderId)) {
    return res.status(403).json({ ok: false, error: 'Please verify your order session first.' });
  }
  if (order.status === 'PAID_RECONCILED') {
    return res.json({ ok: true, order: sanitizeOrderForStudent(order), message: 'Order is already verified!' });
  }

  const utr = String(req.body?.utr || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{6,32}$/.test(utr)) {
    if (req.file) {
      try { fs.unlinkSync(req.file.path); } catch {}
    }
    return res.status(400).json({ ok: false, error: 'Please enter a valid 6–32 character UPI Transaction / UTR ID.' });
  }

  const existingUtrOrder = store.findOrderByUtr(utr, orderId);
  if (existingUtrOrder) {
    if (req.file) {
      try { fs.unlinkSync(req.file.path); } catch {}
    }
    return res.status(409).json({ ok: false, error: 'This UTR reference has already been submitted for another order.' });
  }

  const updated = store.updateOrder(orderId, (prev) => ({
    ...prev,
    utr,
    screenshotFile: req.file ? req.file.filename : prev.screenshotFile,
    status: 'UTR_SUBMITTED',
    reconciliationNote: 'UTR submitted by student. Awaiting admin verification or signed YOUPI reconciliation webhook.'
  }));

  res.json({
    ok: true,
    order: sanitizeOrderForStudent(updated),
    message: 'Payment reference received. Your PDFs will unlock immediately after verification.'
  });
});

// =========================================================================
// DEMO MODE ONLY: Real HMAC-SHA256 Signed Webhook Simulator
// Strictly disabled in production (returns 404).
// Lets you test the FULL security flow end-to-end without real merchant keys.
// =========================================================================
app.post('/api/demo/simulate-webhook', (req, res) => {
  if (!config.DEMO_MODE) {
    return res.status(404).json({ ok: false, error: 'Not available in production.' });
  }
  const orderId = String(req.body?.orderId || '').trim().toUpperCase();
  const mode = String(req.body?.mode || 'RECONCILED').toUpperCase();
  const order = store.getOrder(orderId);
  if (!order) {
    return res.status(404).json({ ok: false, error: 'Order not found.' });
  }
  if (!getStudentOrderGrant(req, orderId)) {
    return res.status(403).json({ ok: false, error: 'Order session required.' });
  }

  const secret = config.YOUPI_WEBHOOK_SECRET || 'demo-local-only-secret';
  if (!config.YOUPI_WEBHOOK_SECRET) {
    config.YOUPI_WEBHOOK_SECRET = secret;
  }

  const deliveryId = `demo_dlv_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  const isReconciled = mode === 'RECONCILED';
  const payload = {
    event: isReconciled ? 'RECONCILED' : 'OBSERVED_SUCCESS',
    method: 'UPI',
    settlementState: isReconciled ? 'RECONCILED' : 'NOT_RECONCILED',
    order_id: order.orderId,
    currency: order.currency,
    amount: Number((order.amountPaise / 100).toFixed(2)),
    amount_paise: order.amountPaise,
    utr: order.utr || `DEMO${String(Date.now()).slice(-8)}`,
    payment_id: `demo_pay_${crypto.randomBytes(4).toString('hex')}`
  };

  const rawBody = Buffer.from(JSON.stringify(payload), 'utf8');
  const signature = mode === 'INVALID_SIGNATURE'
    ? '0'.repeat(64)
    : computeHmacHex(rawBody, secret);

  // Dispatch straight through the real production webhook handler!
  const fakeReq = {
    body: rawBody,
    get: (name) => {
      const k = String(name).toLowerCase();
      if (k === 'x-gateway-signature') return signature;
      if (k === 'x-gateway-delivery-id') return deliveryId;
      return '';
    }
  };
  let webhookStatus = 200;
  let webhookResult = null;
  const fakeRes = {
    status(code) { webhookStatus = code; return this; },
    json(body) { webhookResult = body; return this; }
  };

  createYoupiWebhookHandler({
    store,
    getWebhookSecret: () => config.YOUPI_WEBHOOK_SECRET,
    expectedCurrency: config.CURRENCY
  })(fakeReq, fakeRes);

  const refreshed = store.getOrder(orderId);
  res.json({
    ok: true,
    simulatedMode: mode,
    webhookStatus,
    webhookResult,
    order: sanitizeOrderForStudent(refreshed)
  });
});

// =========================================================================
// PROTECTED PDF DOWNLOAD ROUTE
// Files live in private_pdfs/ (outside public/) and require PAID_RECONCILED.
// =========================================================================
app.get('/api/downloads/:orderId/:subjectId', (req, res) => {
  const orderId = String(req.params.orderId || '').trim().toUpperCase();
  const subjectId = String(req.params.subjectId || '').trim().toLowerCase();
  const order = store.getOrder(orderId);

  if (!order) {
    return res.status(404).json({ ok: false, error: 'Order not found.' });
  }
  if (!getStudentOrderGrant(req, orderId) && !getAdminSession(req)) {
    return res.status(403).json({ ok: false, error: 'Unauthorized download request.' });
  }
  if (order.status !== 'PAID_RECONCILED') {
    return res.status(402).json({ ok: false, error: 'Payment not yet reconciled. Access locked.' });
  }

  const subject = config.SUBJECTS.find((s) => s.id === subjectId);
  if (!subject) {
    return res.status(404).json({ ok: false, error: 'Subject PDF not found.' });
  }

  const pdfPath = path.join(config.PDF_DIR, subject.fileName);
  if (!fs.existsSync(pdfPath)) {
    return res.status(503).json({ ok: false, error: 'PDF file is not uploaded yet. Please contact support.' });
  }

  // Log download event
  store.updateOrder(orderId, (prev) => ({
    ...prev,
    downloads: [
      ...(Array.isArray(prev.downloads) ? prev.downloads : []),
      { subjectId: subject.id, at: new Date().toISOString() }
    ]
  }));

  res.setHeader('Cache-Control', 'no-store, private');
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="LEX-Notes-Sem1-${subject.title.replace(/\s+/g, '-')}.pdf"`
  );
  fs.createReadStream(pdfPath).pipe(res);
});

// =========================================================================
// ADMIN API
// =========================================================================
app.post('/api/admin/login', adminLoginLimiter, (req, res) => {
  const password = String(req.body?.password || '');
  if (!safeEqual(password, config.ADMIN_PASSWORD)) {
    return res.status(401).json({ ok: false, error: 'Invalid admin password.' });
  }
  const token = signToken({ role: 'admin' }, config.SESSION_SECRET, 60 * 60 * 12);
  setAuthCookie(res, 'lex_admin', token, 60 * 60 * 12);
  res.json({ ok: true });
});

app.post('/api/admin/logout', (_req, res) => {
  res.clearCookie('lex_admin', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/admin/session', (req, res) => {
  res.json({ ok: true, authenticated: Boolean(getAdminSession(req)) });
});

app.get('/api/admin/overview', requireAdmin, (_req, res) => {
  const orders = store.listOrders().map((o) => ({
    orderId: o.orderId,
    customer: o.customer,
    amountInr: o.amountPaise / 100,
    amountPaise: o.amountPaise,
    currency: o.currency,
    status: o.status,
    paymentSource: o.paymentSource,
    utr: o.utr,
    hasScreenshot: Boolean(o.screenshotFile),
    screenshotUrl: o.screenshotFile ? `/api/admin/screenshots/${encodeURIComponent(o.orderId)}` : null,
    gatewayDeliveryId: o.gatewayDeliveryId,
    reconciliationNote: o.reconciliationNote,
    downloadsCount: Array.isArray(o.downloads) ? o.downloads.length : 0,
    createdAt: o.createdAt,
    paidAt: o.paidAt
  }));

  const pdfStatus = config.SUBJECTS.map((s) => {
    const filePath = path.join(config.PDF_DIR, s.fileName);
    const exists = fs.existsSync(filePath);
    const stat = exists ? fs.statSync(filePath) : null;
    return {
      id: s.id,
      title: s.title,
      fileName: s.fileName,
      exists,
      sizeBytes: stat ? stat.size : 0,
      updatedAt: stat ? stat.mtime.toISOString() : null
    };
  });

  res.json({
    ok: true,
    stats: store.getStats(),
    orders,
    pdfStatus,
    webhookEvents: store.listWebhookEvents().slice(0, 80),
    subscribers: store.listSubscribers()
  });
});

app.get('/api/admin/screenshots/:orderId', requireAdmin, (req, res) => {
  const order = store.getOrder(String(req.params.orderId || '').trim().toUpperCase());
  if (!order || !order.screenshotFile) {
    return res.status(404).send('Screenshot not found');
  }
  const safeName = path.basename(order.screenshotFile);
  const fullPath = path.join(config.UPLOAD_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    return res.status(404).send('File missing');
  }
  res.setHeader('Cache-Control', 'no-store, private');
  res.sendFile(fullPath);
});

app.post('/api/admin/orders/:orderId/approve', requireAdmin, (req, res) => {
  const orderId = String(req.params.orderId || '').trim().toUpperCase();
  const order = store.getOrder(orderId);
  if (!order) return res.status(404).json({ ok: false, error: 'Order not found.' });

  const note = String(req.body?.note || 'Manually verified and approved by admin.').trim().slice(0, 240);
  const updated = store.updateOrder(orderId, (prev) => ({
    ...prev,
    status: 'PAID_RECONCILED',
    paymentSource: prev.paymentSource || 'ADMIN_MANUAL',
    paidAt: prev.paidAt || new Date().toISOString(),
    downloadToken: prev.downloadToken || generateOpaqueToken(24),
    reconciliationNote: note
  }));

  res.json({ ok: true, order: sanitizeOrderForStudent(updated) });
});

app.post('/api/admin/orders/:orderId/reject', requireAdmin, (req, res) => {
  const orderId = String(req.params.orderId || '').trim().toUpperCase();
  const order = store.getOrder(orderId);
  if (!order) return res.status(404).json({ ok: false, error: 'Order not found.' });

  const note = String(req.body?.note || 'Payment could not be verified. Contact support with your UPI receipt.').trim().slice(0, 240);
  const updated = store.updateOrder(orderId, (prev) => ({
    ...prev,
    status: 'REJECTED',
    reconciliationNote: note
  }));

  res.json({ ok: true, order: sanitizeOrderForStudent(updated) });
});

app.post('/api/admin/pdfs/:subjectId', requireAdmin, pdfUpload.single('pdf'), (req, res) => {
  const subjectId = String(req.params.subjectId || '').trim().toLowerCase();
  const subject = config.SUBJECTS.find((s) => s.id === subjectId);
  if (!subject) return res.status(404).json({ ok: false, error: 'Unknown subject.' });
  if (!req.file || !req.file.buffer) {
    return res.status(400).json({ ok: false, error: 'Please select a PDF file to upload.' });
  }
  if (!isValidPdfBuffer(req.file.buffer)) {
    return res.status(400).json({ ok: false, error: 'Invalid file. Must be a real PDF document.' });
  }

  const target = path.join(config.PDF_DIR, subject.fileName);
  const tmp = `${target}.tmp`;
  fs.writeFileSync(tmp, req.file.buffer);
  fs.renameSync(tmp, target);

  res.json({
    ok: true,
    subjectId: subject.id,
    fileName: subject.fileName,
    sizeBytes: req.file.buffer.length,
    message: `${subject.title} PDF updated successfully.`
  });
});

app.get('/api/admin/export-csv', requireAdmin, (_req, res) => {
  const headers = ['Order ID', 'Name', 'Email', 'Phone', 'Amount INR', 'Status', 'Source', 'UTR', 'Downloads', 'Created At', 'Paid At'];
  const rows = store.listOrders().map((o) => [
    o.orderId,
    o.customer?.name || '',
    o.customer?.email || '',
    o.customer?.phone || '',
    (o.amountPaise / 100).toFixed(2),
    o.status,
    o.paymentSource || '',
    o.utr || '',
    Array.isArray(o.downloads) ? o.downloads.length : 0,
    o.createdAt,
    o.paidAt || ''
  ]);
  const csv = [headers, ...rows].map((row) => row.map(sanitizeCsvCell).join(',')).join('\r\n');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="lex-notes-orders.csv"');
  res.send(csv);
});

// Serve static frontend files
app.use(express.static(config.PUBLIC_DIR, { extensions: ['html'] }));

// Fallback to storefront for client routes
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ ok: false, error: 'API route not found.' });
  }
  res.sendFile(path.join(config.PUBLIC_DIR, 'index.html'));
});

// Global error handler
app.use((err, _req, res, _next) => {
  console.error('[Server Error]', err);
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ ok: false, error: 'Uploaded file exceeds the allowed size limit.' });
  }
  res.status(500).json({ ok: false, error: 'An unexpected server error occurred.' });
});

app.listen(config.PORT, () => {
  console.log(`\n  §  ${config.BRAND_NAME} is running at ${config.APP_URL}`);
  console.log(`  →  Student Library : ${config.APP_URL}/library.html`);
  console.log(`  →  Admin Dashboard : ${config.APP_URL}/admin.html`);
  console.log(`  →  Webhook Endpoint: ${config.APP_URL}/api/youpi-webhook`);
  console.log(`  →  Demo Mode       : ${config.DEMO_MODE ? 'ENABLED (local test simulator active)' : 'DISABLED (production safe)'}\n`);
});
