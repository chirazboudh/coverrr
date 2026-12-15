
const express = require('express');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;

// ---------- Base de données ----------
const dbPath = process.env.DB_PATH || 'shares.db';

fs.mkdirSync(path.dirname(path.resolve(dbPath)), {
  recursive: true
});

const db = new Database(dbPath);

db.exec(`
  CREATE TABLE IF NOT EXISTS shares (
    id TEXT PRIMARY KEY,
    owner_hash TEXT NOT NULL,
    mac TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_owner_mac
  ON shares (owner_hash, mac);
`);

// Migration : date réelle d'ajout du téléphone
try {
  db.exec(`ALTER TABLE shares ADD COLUMN joined_at INTEGER`);
} catch (e) {
  if (!String(e.message).includes('duplicate column')) {
    throw e;
  }
}

// ---------- Application ----------
const app = express();

app.use(express.json({ limit: '20kb' }));

const hash = (s) =>
  crypto.createHash('sha256').update(s).digest('hex');

const normMac = (m) =>
  String(m || '').replace(/:/g, '').toUpperCase();

function requireOwner(req, res, next) {
  const key = req.header('x-owner-key');

  if (!key || key.length < 32) {
    return res.sendStatus(401);
  }

  req.ownerHash = hash(key);
  next();
}

// ---------- PROPRIETAIRE ----------

// Créer ou récupérer un QR Code en attente
app.post('/shares', requireOwner, (req, res) => {
  const { mac, data } = req.body || {};

  if (!mac) return res.sendStatus(400);

  const normalizedMac = normMac(mac);

  // Réutiliser un QR Code qui n'a pas encore été scanné
  const pending = db.prepare(`
    SELECT id FROM shares
    WHERE owner_hash = ?
      AND mac = ?
      AND label = ''
    ORDER BY created_at DESC
    LIMIT 1
  `).get(req.ownerHash, normalizedMac);

  if (pending) {
    db.prepare(`
      UPDATE shares SET data = ? WHERE id = ?
    `).run(JSON.stringify(data || {}), pending.id);

    return res.json({ id: pending.id });
  }

  const id = crypto.randomBytes(24).toString('hex');

  db.prepare(`
    INSERT INTO shares
    (id, owner_hash, mac, label, data, created_at)
    VALUES (?, ?, ?, '', ?, ?)
  `).run(
    id,
    req.ownerHash,
    normalizedMac,
    JSON.stringify(data || {}),
    Date.now()
  );

  res.json({ id });
});

// Liste des téléphones enregistrés
app.get('/shares', requireOwner, (req, res) => {
  const rows = db.prepare(`
    SELECT id, label, created_at, joined_at
    FROM shares
    WHERE owner_hash = ?
      AND mac = ?
      AND label != ''
    ORDER BY joined_at DESC
  `).all(req.ownerHash, normMac(req.query.mac));

  res.json(rows);
});

// Mise à jour des données de couverture
app.put('/shares', requireOwner, (req, res) => {
  const { mac, data } = req.body || {};

  if (!mac) return res.sendStatus(400);

  db.prepare(`
    UPDATE shares
    SET data = ?
    WHERE owner_hash = ? AND mac = ?
  `).run(
    JSON.stringify(data || {}),
    req.ownerHash,
    normMac(mac)
  );

  res.sendStatus(204);
});

// Supprimer tous les accès
app.delete('/shares', requireOwner, (req, res) => {
  const mac = normMac(req.query.mac);

  if (!mac) return res.sendStatus(400);

  db.prepare(`
    DELETE FROM shares
    WHERE owner_hash = ? AND mac = ?
  `).run(req.ownerHash, mac);

  res.sendStatus(204);
});

// Supprimer un accès
app.delete('/shares/:id', requireOwner, (req, res) => {
  const result = db.prepare(`
    DELETE FROM shares
    WHERE id = ? AND owner_hash = ?
  `).run(req.params.id, req.ownerHash);

  res.sendStatus(result.changes ? 204 : 404);
});

// ---------- INVITE ----------

// Récupérer les données après scan
app.get('/shares/:id', (req, res) => {
  const row = db.prepare(`
    SELECT data FROM shares WHERE id = ?
  `).get(req.params.id);

  if (!row) return res.sendStatus(404);

  res.json(JSON.parse(row.data));
});

// Enregistrer le nom du téléphone après le scan
app.post('/shares/:id/register', (req, res) => {
  const label = String(req.body?.label || '').trim();

  if (!label || label.length > 40) {
    return res.status(400).json({
      error: 'Nom invalide'
    });
  }

  const result = db.prepare(`
    UPDATE shares
    SET label = ?, joined_at = ?
    WHERE id = ? AND label = ''
  `).run(
    label,
    Date.now(),
    req.params.id
  );

  if (result.changes === 0) {
    const existing = db.prepare(`
      SELECT id, label FROM shares WHERE id = ?
    `).get(req.params.id);

    if (!existing) return res.sendStatus(404);

    return res.status(409).json({
      error: 'Cet accès a déjà été enregistré'
    });
  }

  res.json({
    success: true,
    label,
    joined_at: Date.now()
  });
});

// ---------- TEST ----------
app.get('/', (_req, res) => {
  res.send('Pool server OK');
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Serveur sur le port ${PORT}`);
});
