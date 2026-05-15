const express = require('express');
const session = require('express-session');
const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = 5001;

app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

const db = new sqlite3.Database('finmanager.db');

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    lastname TEXT,
    email TEXT UNIQUE NOT NULL,
    phone TEXT,
    password TEXT NOT NULL,
    avatar TEXT
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS companies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_by INTEGER,
    profile_type TEXT DEFAULT 'individual'
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS company_members (
    company_id INTEGER,
    user_id INTEGER,
    role TEXT DEFAULT 'member',
    PRIMARY KEY (company_id, user_id)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id INTEGER,
    date TEXT,
    description TEXT,
    amount REAL,
    type TEXT,
    category TEXT,
    provider TEXT,
    budget_tag TEXT
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS credit_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id INTEGER,
    name TEXT,
    issuer TEXT,
    last_digits TEXT,
    limit_amount REAL,
    balance REAL,
    due_day INTEGER,
    interest_rate REAL,
    payments TEXT
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS custom_categories (
    company_id INTEGER,
    type TEXT,
    name TEXT,
    PRIMARY KEY (company_id, type, name)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS balances (
    company_id INTEGER PRIMARY KEY,
    cash REAL DEFAULT 0,
    bank REAL DEFAULT 0,
    savings REAL DEFAULT 0,
    investments REAL DEFAULT 0
  )`);
});

function hashPassword(pw) {
  return crypto.createHash('sha256').update(pw).digest('hex');
}

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'No autorizado' });
  next();
}

function getCompanyId(req) {
  return req.session.activeCompany || null;
}

// Registro
app.post('/api/register', (req, res) => {
  const { name, lastname, email, phone, password, company_name, profile_type } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Faltan campos' });
  const pwHash = hashPassword(password);
  db.run('INSERT INTO users (name, lastname, email, phone, password) VALUES (?,?,?,?,?)',
    [name, lastname, email, phone, pwHash], function(err) {
      if (err) return res.status(400).json({ error: 'Email ya registrado' });
      const userId = this.lastID;
      const company = company_name || `${name} - Personal`;
      db.run('INSERT INTO companies (name, created_by, profile_type) VALUES (?,?,?)',
        [company, userId, profile_type || 'individual'], function(err) {
          if (err) return res.status(500).json({ error: 'Error al crear empresa' });
          const companyId = this.lastID;
          db.run('INSERT INTO company_members (company_id, user_id, role) VALUES (?,?,?)', [companyId, userId, 'admin']);
          db.run('INSERT INTO balances (company_id) VALUES (?)', [companyId]);
          // Categorías por defecto
          ['Salario','Freelance','Inversiones','Regalos'].forEach(c => db.run('INSERT INTO custom_categories (company_id, type, name) VALUES (?,?,?)', [companyId, 'income', c]));
          ['Comida','Transporte','Vivienda','Entretenimiento','Salud'].forEach(c => db.run('INSERT INTO custom_categories (company_id, type, name) VALUES (?,?,?)', [companyId, 'expense', c]));
          // Transacciones de ejemplo
          const samples = [
            ['2025-03-01','Nómina',2450,'income','Salario','Empresa S.A.',''],
            ['2025-02-28','Supermercado',185.30,'expense','Comida','Carrefour',''],
            ['2025-02-27','Netflix',12.99,'expense','Suscripciones','Netflix',''],
            ['2025-02-25','Freelance',600,'income','Freelance','Cliente X',''],
            ['2025-02-20','Gasolina',45,'expense','Transporte','Repsol','']
          ];
          samples.forEach(s => db.run('INSERT INTO transactions (company_id, date, description, amount, type, category, provider, budget_tag) VALUES (?,?,?,?,?,?,?,?)', [companyId, ...s]));
          res.json({ success: true, user_id: userId, company_id: companyId });
        });
    });
});

// Login
app.post('/api/login', (req, res) => {
  const { contact, password } = req.body;
  if (!contact || !password) return res.status(400).json({ error: 'Faltan campos' });
  db.get('SELECT id, name, lastname, email, phone, password FROM users WHERE email = ? OR phone = ?', [contact, contact], (err, user) => {
    if (err || !user || user.password !== hashPassword(password)) {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }
    req.session.userId = user.id;
    req.session.userName = user.name;
    req.session.activeCompany = null;
    res.json({ success: true, user: { id: user.id, name: user.name, lastname: user.lastname, email: user.email, phone: user.phone } });
  });
});

app.post('/api/logout', requireAuth, (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

app.get('/api/me', requireAuth, (req, res) => {
  db.get('SELECT id, name, lastname, email, phone, avatar FROM users WHERE id = ?', [req.session.userId], (err, row) => {
    if (err || !row) return res.status(404).json({ error: 'No encontrado' });
    res.json(row);
  });
});

app.get('/api/companies', requireAuth, (req, res) => {
  db.all('SELECT c.id, c.name, c.profile_type FROM companies c JOIN company_members m ON c.id = m.company_id WHERE m.user_id = ?', [req.session.userId], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/api/switch-company', requireAuth, (req, res) => {
  const { company_id } = req.body;
  if (!company_id) return res.status(400).json({ error: 'Falta company_id' });
  db.get('SELECT 1 FROM company_members WHERE company_id = ? AND user_id = ?', [company_id, req.session.userId], (err, row) => {
    if (!row) return res.status(403).json({ error: 'No tienes acceso' });
    req.session.activeCompany = company_id;
    res.json({ success: true });
  });
});

// Transacciones CRUD
app.get('/api/transactions', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  db.all('SELECT * FROM transactions WHERE company_id = ?', [cid], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/api/transactions', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  const { date, description, amount, type, category, provider, budget_tag } = req.body;
  db.run('INSERT INTO transactions (company_id, date, description, amount, type, category, provider, budget_tag) VALUES (?,?,?,?,?,?,?,?)',
    [cid, date, description, amount, type, category, provider || '', budget_tag || ''], function(err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ id: this.lastID, success: true });
    });
});

app.put('/api/transactions/:id', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  const { date, description, amount, type, category, provider, budget_tag } = req.body;
  db.run('UPDATE transactions SET date=?, description=?, amount=?, type=?, category=?, provider=?, budget_tag=? WHERE id=? AND company_id=?',
    [date, description, amount, type, category, provider || '', budget_tag || '', req.params.id, cid], function(err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ success: true });
    });
});

app.delete('/api/transactions/:id', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  db.run('DELETE FROM transactions WHERE id=? AND company_id=?', [req.params.id, cid], function(err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ success: true });
  });
});

// Tarjetas CRUD
app.get('/api/cards', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  db.all('SELECT * FROM credit_cards WHERE company_id = ?', [cid], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows.map(r => ({ ...r, payments: JSON.parse(r.payments || '[]') })));
  });
});

app.post('/api/cards', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  const data = req.body;
  data.payments = JSON.stringify(data.payments || []);
  db.run('INSERT INTO credit_cards (company_id, name, issuer, last_digits, limit_amount, balance, due_day, interest_rate, payments) VALUES (?,?,?,?,?,?,?,?,?)',
    [cid, data.name, data.issuer, data.last_digits, data.limit_amount, data.balance, data.due_day, data.interest_rate, data.payments], function(err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ id: this.lastID, success: true });
    });
});

app.put('/api/cards/:id', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  const data = req.body;
  data.payments = JSON.stringify(data.payments || []);
  db.run('UPDATE credit_cards SET name=?, issuer=?, last_digits=?, limit_amount=?, balance=?, due_day=?, interest_rate=?, payments=? WHERE id=? AND company_id=?',
    [data.name, data.issuer, data.last_digits, data.limit_amount, data.balance, data.due_day, data.interest_rate, data.payments, req.params.id, cid], function(err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ success: true });
    });
});

app.delete('/api/cards/:id', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  db.run('DELETE FROM credit_cards WHERE id=? AND company_id=?', [req.params.id, cid], function(err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ success: true });
  });
});

// Categorías
app.get('/api/categories', requireAuth, (req, res) => {
  const cid = getCompanyId(req);
  if (!cid) return res.status(400).json({ error: 'Selecciona una empresa' });
  db.all('SELECT type, name FROM custom_categories WHERE company_id = ?', [cid], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ income: rows.filter(r => r.type === 'income').map(r => r.name), expense: rows.filter(r => r.type === 'expense').map(r => r.name) });
  });
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => console.log(`FinManager PRO corriendo en http://localhost:${PORT}`));