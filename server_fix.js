const express = require('express');
const cookieParser = require('cookie-parser');
const Database = require('better-sqlite3');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');

const app = express();
const dbPath = process.env.APP_DB || path.join(__dirname, 'expenses.db');
const db = new Database(dbPath);

// CWE-798 Fix: Load JWT signing secret from environment variables and fail closed if missing
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('FATAL: JWT_SECRET environment variable must be set (minimum 32 characters).');
  process.exit(1);
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(cookieParser());

function md5(str) {
  return crypto.createHash('md5').update(str).digest('hex');
}

function currentUser(req) {
  const token = req.cookies.token;
  if (!token) return null;
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch {
    return null;
  }
}

// Dashboard: Requires authenticated session and uses parameterized queries
app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const q = req.query.q || '';
  let claims;
  if (q) {
    // CWE-89 Fix: Parameterized LIKE query
    const pattern = `%${q}%`;
    claims = u.role === 'admin'
      ? db.prepare('SELECT * FROM claims WHERE merchant LIKE ? OR note LIKE ?').all(pattern, pattern)
      : db.prepare('SELECT * FROM claims WHERE user_id = ? AND (merchant LIKE ? OR note LIKE ?)').all(u.uid, pattern, pattern);
  } else {
    claims = u.role === 'admin'
      ? db.prepare('SELECT * FROM claims').all()
      : db.prepare('SELECT * FROM claims WHERE user_id = ?').all(u.uid);
  }

  res.render('index', { user: u, claims, q });
});

// Login page
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

// CWE-89 & CWE-1004/614 Fix: Parameterized login query and hardened session cookie flags
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const row = db.prepare(
    'SELECT id, name, role FROM users WHERE username = ? AND password = ?'
  ).get(username, md5(password || ''));

  if (!row) {
    return res.status(401).render('login', { error: 'Invalid credentials' });
  }

  const token = jwt.sign(
    { uid: row.id, name: row.name, role: row.role },
    JWT_SECRET,
    { expiresIn: '1h' }
  );

  res.cookie('token', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 3600000
  });

  res.redirect('/');
});

// Logout
app.get('/logout', (req, res) => {
  res.clearCookie('token');
  res.redirect('/login');
});

// CWE-639 Fix: Enforce authentication and object-level ownership before displaying claim
app.get('/claim/:id', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const row = db.prepare('SELECT * FROM claims WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).send('Not found');

  if (row.user_id !== u.uid && u.role !== 'admin') {
    return res.status(403).send('Forbidden: Access denied');
  }

  res.render('claim', { c: row });
});

// CWE-840 Fix: Reject non-positive or invalid claim amounts
app.post('/claims', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const { merchant, amount, note, receipt } = req.body;
  const parsedAmount = parseFloat(amount);
  if (!merchant || typeof merchant !== 'string' || !Number.isFinite(parsedAmount) || parsedAmount <= 0) {
    return res.status(400).send('Invalid claim: positive amount and merchant required');
  }

  const safeReceipt = receipt ? path.basename(receipt) : null;

  db.prepare(
    'INSERT INTO claims (user_id, merchant, amount, note, receipt, status) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(u.uid, merchant.trim(), parsedAmount, note || '', safeReceipt, 'pending');

  res.redirect('/');
});

// CWE-22 Fix: Require authentication, strip directory traversal via basename, and enforce root directory
app.get('/receipt', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const filename = path.basename(req.query.f || '');
  if (!filename) return res.status(400).send('Filename required');

  res.sendFile(filename, { root: path.join(__dirname, 'receipts') }, (err) => {
    if (err) res.status(404).send('Receipt not found');
  });
});

// CWE-78 Fix: Eliminate child_process.exec(), validate month format, restrict to admin, and build CSV in-process
app.get('/export', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  if (u.role !== 'admin') {
    return res.status(403).send('Forbidden: Administrator access required');
  }

  const month = req.query.month || '2026-09';
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) {
    return res.status(400).send('Invalid month format. Expected YYYY-MM.');
  }

  const rows = db.prepare('SELECT id, user_id, merchant, amount, note, status FROM claims').all();
  const csvHeader = 'id,user_id,merchant,amount,note,status\n';
  const csvBody = rows.map((r) => {
    const merchant = String(r.merchant || '').replace(/"/g, '""');
    const note = String(r.note || '').replace(/"/g, '""');
    return `${r.id},${r.user_id},"${merchant}",${r.amount},"${note}",${r.status}`;
  }).join('\n');

  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', `attachment; filename="expenses-${month}.csv"`);
  res.send(csvHeader + csvBody);
});

// CWE-915 & CWE-89 Fix: Explicit field allowlist (name only) and parameterized UPDATE query
app.post('/profile', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const name = typeof req.body.name === 'string' ? req.body.name.trim() : '';
  if (!name || name.length > 100) {
    return res.status(400).send('Invalid display name');
  }

  db.prepare('UPDATE users SET name = ? WHERE id = ?').run(name, u.uid);
  res.redirect('/');
});

// CWE-862 Fix: Enforce authentication and admin role check
app.get('/admin/users', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  if (u.role !== 'admin') {
    return res.status(403).send('Forbidden: Administrator access required');
  }

  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

// CWE-601 Fix: Validate that redirect target is a strictly relative local path
app.get('/go', (req, res) => {
  const nextUrl = req.query.next || '/';
  if (typeof nextUrl === 'string' && nextUrl.startsWith('/') && !nextUrl.startsWith('//')) {
    return res.redirect(nextUrl);
  }
  return res.redirect('/');
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Meridian Expenses running on http://127.0.0.1:${PORT}`);
  });
}

module.exports = app;
