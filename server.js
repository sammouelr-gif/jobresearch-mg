/* =========================================================
   Job.research Madagascar — serveur Express + SQLite
   Comptes candidats / entreprises, offres, candidatures
   ========================================================= */
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { DatabaseSync } = require('node:sqlite');

const app = express();
const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === 'production';
const SESSION_DAYS = 7;

/* ---------- Base de données ---------- */
const db = new DatabaseSync(path.join(__dirname, 'data.sqlite'));

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  role       TEXT NOT NULL,
  name       TEXT NOT NULL,
  email      TEXT NOT NULL UNIQUE,
  pass       TEXT NOT NULL,
  company    TEXT DEFAULT '',
  city       TEXT DEFAULT '',
  headline   TEXT DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS offers (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  employer_id INTEGER,
  title       TEXT NOT NULL,
  company     TEXT NOT NULL,
  city        TEXT NOT NULL,
  type        TEXT NOT NULL,
  sector      TEXT DEFAULT '',
  salary      TEXT DEFAULT '',
  description TEXT DEFAULT '',
  created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS applications (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  offer_id     INTEGER NOT NULL,
  candidate_id INTEGER NOT NULL,
  cover        TEXT DEFAULT '',
  created_at   INTEGER NOT NULL,
  UNIQUE (offer_id, candidate_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  token      TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
`);

/* ---------- Offres de démarrage ---------- */
const SEED = [
  ['Développeur Full-Stack (React / Node)', 'Axian Group', 'Antananarivo', 'CDI', 'Informatique', '2,5 – 3,5 M Ar'],
  ['Comptable Senior H/F', 'Cabinet M&F', 'Antananarivo', 'CDI', 'Finance', '1,8 – 2,4 M Ar'],
  ['Chargé·e de clientèle BPO', 'Foundever MG', 'Antananarivo', 'CDD', 'Support', '1,2 M Ar'],
  ['Stagiaire Marketing Digital', 'Rova Media', 'Antananarivo', 'Stage', 'Marketing', 'Indemnité'],
  ['Ingénieur Génie Civil – chantier hôtelier', 'SCB', 'Toamasina', 'CDI', 'BTP', '2,8 M Ar'],
  ['Community Manager (Freelance)', 'Studio Halo', 'Remote', 'Freelance', 'Marketing', 'Par mission'],
  ['Responsable RH H/F', 'Groupe Sipromad', 'Antananarivo', 'CDI', 'RH', '2,2 – 3 M Ar'],
  ['Technicien Réseau & Systèmes', 'Telma', 'Antananarivo', 'CDD', 'Informatique', '1,6 M Ar'],
  ['Commercial Terrain – Antsirabe', 'Jovena', 'Antsirabe', 'CDI', 'Vente', '1,5 M Ar + prime'],
  ['Data Analyst (télétravail)', 'Nacre Solutions', 'Remote', 'CDI', 'Informatique', '3 – 4,5 M Ar'],
  ['Assistant·e comptable – stage', 'FaniRH', 'Antananarivo', 'Stage', 'Finance', 'Indemnité'],
  ['Cuisinier H/F – resort', 'Domaine La Lagune', 'Nosy Be', 'CDI', 'Tourisme', '1,4 M Ar']
];
if (db.prepare('SELECT COUNT(*) AS c FROM offers').get().c === 0) {
  const ins = db.prepare('INSERT INTO offers (employer_id,title,company,city,type,sector,salary,description,created_at) VALUES (NULL,?,?,?,?,?,?,?,?)');
  const now = Date.now();
  SEED.forEach((o, i) => ins.run(o[0], o[1], o[2], o[3], o[4], o[5], '', now - i * 3600e3));
}

/* ---------- Mots de passe (scrypt, sans dépendance) ---------- */
function hashPw(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
}
function checkPw(pw, stored) {
  const [salt, hex] = String(stored).split(':');
  if (!salt || !hex) return false;
  const calc = crypto.scryptSync(pw, salt, 64);
  const want = Buffer.from(hex, 'hex');
  return calc.length === want.length && crypto.timingSafeEqual(calc, want);
}

/* ---------- Sessions ---------- */
function makeSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const exp = Date.now() + SESSION_DAYS * 86400e3;
  db.prepare('INSERT INTO sessions (token,user_id,expires_at) VALUES (?,?,?)').run(token, userId, exp);
  return { token, exp };
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(s => {
    const i = s.indexOf('=');
    if (i > 0) out[s.slice(0, i).trim()] = decodeURIComponent(s.slice(i + 1).trim());
  });
  return out;
}
function currentUser(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  const row = db.prepare('SELECT user_id, expires_at FROM sessions WHERE token = ?').get(token);
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }
  const u = db.prepare('SELECT id, role, name, email, company, city, headline FROM users WHERE id = ?').get(row.user_id);
  return u || null;
}
function setSessionCookie(res, token) {
  res.cookie('sid', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: PROD,
    maxAge: SESSION_DAYS * 86400e3
  });
}
function requireAuth(req, res, next) {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Connexion requise' });
  req.user = u;
  next();
}
function requireRole(role) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) return res.status(403).json({ error: 'Accès réservé' });
    next();
  };
}

/* ---------- Middleware ---------- */
app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));

/* =========================================================
   AUTH
   ========================================================= */
app.post('/api/auth/signup', (req, res) => {
  const { role, name, email, password, company = '', city = '', headline = '' } = req.body || {};
  if (!['candidat', 'entreprise'].includes(role)) return res.status(400).json({ error: 'Type de compte invalide' });
  if (!name || String(name).trim().length < 2) return res.status(400).json({ error: 'Nom requis' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || ''))) return res.status(400).json({ error: 'E-mail invalide' });
  if (!password || String(password).length < 6) return res.status(400).json({ error: 'Mot de passe : 6 caractères minimum' });
  if (role === 'entreprise' && !company.trim()) return res.status(400).json({ error: "Nom de l'entreprise requis" });

  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(String(email).toLowerCase().trim());
  if (exists) return res.status(409).json({ error: 'Un compte existe déjà avec cet e-mail' });

  const info = db.prepare('INSERT INTO users (role,name,email,pass,company,city,headline,created_at) VALUES (?,?,?,?,?,?,?,?)')
    .run(role, String(name).trim(), String(email).toLowerCase().trim(), hashPw(password), String(company).trim(), String(city).trim(), String(headline).trim(), Date.now());

  const { token } = makeSession(Number(info.lastInsertRowid));
  setSessionCookie(res, token);
  res.json({ ok: true, role });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(String(email || '').toLowerCase().trim());
  if (!user || !checkPw(String(password || ''), user.pass)) {
    return res.status(401).json({ error: 'E-mail ou mot de passe incorrect' });
  }
  const { token } = makeSession(user.id);
  setSessionCookie(res, token);
  res.json({ ok: true, role: user.role });
});

app.post('/api/auth/logout', (req, res) => {
  const token = parseCookies(req).sid;
  if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  res.clearCookie('sid');
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté' });
  res.json(u);
});

app.put('/api/me', requireAuth, (req, res) => {
  const { name, city, headline, company } = req.body || {};
  const u = req.user;
  db.prepare('UPDATE users SET name=?, city=?, headline=?, company=? WHERE id=?').run(
    String(name ?? u.name).trim(),
    String(city ?? u.city).trim(),
    String(headline ?? u.headline).trim(),
    String(company ?? u.company).trim(),
    u.id
  );
  res.json({ ok: true });
});

/* Suppression du compte (et de tout ce qui y est lié) */
app.delete('/api/me', requireAuth, (req, res) => {
  const id = req.user.id;
  if (req.user.role === 'entreprise') {
    db.prepare('DELETE FROM applications WHERE offer_id IN (SELECT id FROM offers WHERE employer_id = ?)').run(id);
    db.prepare('DELETE FROM offers WHERE employer_id = ?').run(id);
  } else {
    db.prepare('DELETE FROM applications WHERE candidate_id = ?').run(id);
  }
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  res.clearCookie('sid');
  res.json({ ok: true });
});

/* =========================================================
   OFFRES
   ========================================================= */
app.get('/api/offres', (req, res) => {
  const { q = '', v = '', type = '' } = req.query;
  let sql = 'SELECT * FROM offers WHERE 1=1';
  const p = [];
  if (q) { sql += ' AND (title LIKE ? OR company LIKE ? OR sector LIKE ?)'; p.push(`%${q}%`, `%${q}%`, `%${q}%`); }
  if (v) { sql += ' AND city LIKE ?'; p.push(`%${v}%`); }
  if (type && type !== 'all') { sql += ' AND type = ?'; p.push(type); }
  sql += ' ORDER BY created_at DESC';
  res.json(db.prepare(sql).all(...p));
});

app.get('/api/offres/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Offre introuvable' });
  res.json(row);
});

app.post('/api/offres', requireAuth, requireRole('entreprise'), (req, res) => {
  const { title, city, type, sector = '', salary = '', description = '' } = req.body || {};
  if (!title || !city || !type) return res.status(400).json({ error: 'Titre, ville et type de contrat requis' });
  const info = db.prepare('INSERT INTO offers (employer_id,title,company,city,type,sector,salary,description,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
    .run(req.user.id, String(title).trim(), req.user.company || req.user.name, String(city).trim(), String(type).trim(), String(sector).trim(), String(salary).trim(), String(description).trim(), Date.now());
  res.json({ ok: true, id: Number(info.lastInsertRowid) });
});

app.put('/api/offres/:id', requireAuth, requireRole('entreprise'), (req, res) => {
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).json({ error: 'Offre introuvable' });
  if (offer.employer_id !== req.user.id) return res.status(403).json({ error: "Ce n'est pas votre offre" });
  const { title, city, type, sector = offer.sector, salary = offer.salary, description = offer.description } = req.body || {};
  db.prepare('UPDATE offers SET title=?, city=?, type=?, sector=?, salary=?, description=? WHERE id=?')
    .run(String(title || offer.title).trim(), String(city || offer.city).trim(), String(type || offer.type).trim(),
      String(sector).trim(), String(salary).trim(), String(description).trim(), offer.id);
  res.json({ ok: true });
});

app.delete('/api/offres/:id', requireAuth, requireRole('entreprise'), (req, res) => {
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).json({ error: 'Offre introuvable' });
  if (offer.employer_id !== req.user.id) return res.status(403).json({ error: "Ce n'est pas votre offre" });
  db.prepare('DELETE FROM applications WHERE offer_id = ?').run(offer.id);
  db.prepare('DELETE FROM offers WHERE id = ?').run(offer.id);
  res.json({ ok: true });
});

/* =========================================================
   CANDIDATURES
   ========================================================= */
app.post('/api/offres/:id/apply', requireAuth, requireRole('candidat'), (req, res) => {
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).json({ error: 'Offre introuvable' });
  try {
    db.prepare('INSERT INTO applications (offer_id,candidate_id,cover,created_at) VALUES (?,?,?,?)')
      .run(offer.id, req.user.id, String((req.body || {}).cover || '').trim(), Date.now());
  } catch (e) {
    return res.status(409).json({ error: 'Vous avez déjà postulé à cette offre' });
  }
  res.json({ ok: true });
});

app.get('/api/mes-candidatures', requireAuth, requireRole('candidat'), (req, res) => {
  const rows = db.prepare(`
    SELECT a.id, a.created_at, a.cover, o.title, o.company, o.city, o.type
    FROM applications a JOIN offers o ON o.id = a.offer_id
    WHERE a.candidate_id = ? ORDER BY a.created_at DESC`).all(req.user.id);
  res.json(rows);
});

app.delete('/api/candidatures/:id', requireAuth, requireRole('candidat'), (req, res) => {
  db.prepare('DELETE FROM applications WHERE id = ? AND candidate_id = ?').run(req.params.id, req.user.id);
  res.json({ ok: true });
});

app.get('/api/offres/:id/candidatures', requireAuth, requireRole('entreprise'), (req, res) => {
  const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
  if (!offer) return res.status(404).json({ error: 'Offre introuvable' });
  if (offer.employer_id !== req.user.id) return res.status(403).json({ error: "Ce n'est pas votre offre" });
  const rows = db.prepare(`
    SELECT a.id, a.created_at, a.cover, u.name, u.email, u.headline, u.city
    FROM applications a JOIN users u ON u.id = a.candidate_id
    WHERE a.offer_id = ? ORDER BY a.created_at DESC`).all(offer.id);
  res.json(rows);
});

app.get('/api/mes-offres', requireAuth, requireRole('entreprise'), (req, res) => {
  const rows = db.prepare(`
    SELECT o.*, (SELECT COUNT(*) FROM applications a WHERE a.offer_id = o.id) AS applicants
    FROM offers o WHERE o.employer_id = ? ORDER BY o.created_at DESC`).all(req.user.id);
  res.json(rows);
});

/* ---------- 404 API ---------- */
app.use('/api', (req, res) => res.status(404).json({ error: 'Route inconnue' }));

app.listen(PORT, () => {
  console.log(`✓ Job.research Madagascar — http://localhost:${PORT}`);
});
