// server.js
const express = require('express');
const crypto = require('crypto');
const Database = require('better-sqlite3');

const PORT = process.env.PORT || 3000;

// ---------- Base de données ----------
const fs = require('fs');
const path = require('path');

const dbPath = process.env.DB_PATH || 'shares.db';
fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
const db = new Database(dbPath);
db.exec(`
  CREATE TABLE IF NOT EXISTS shares (
    id          TEXT PRIMARY KEY,
    owner_hash  TEXT NOT NULL,
    mac         TEXT NOT NULL,
    label       TEXT NOT NULL,
    data        TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_owner_mac ON shares (owner_hash, mac);
`);

// ---------- App ----------
const app = express();
app.use(express.json({ limit: '20kb' }));

const hash = (s) => crypto.createHash('sha256').update(s).digest('hex');

// Clé propriétaire (en-tête x-owner-key), 32 caractères minimum
function requireOwner(req, res, next) {
  const key = req.header('x-owner-key');
  if (!key || key.length < 32) return res.sendStatus(401);
  req.ownerHash = hash(key);
  next();
}

// Normalise la MAC : sans ":" et en majuscules
const normMac = (m) => String(m || '').replace(/:/g, '').toUpperCase();

// ---------- Routes propriétaire ----------

// Créer un accès (avec les données de la couverture)
app.post('/shares', requireOwner, (req, res) => {
  const { mac, label, data } = req.body || {};
  if (!mac || !label) return res.sendStatus(400);

  const id = crypto.randomBytes(24).toString('hex'); // impossible à deviner
  db.prepare(
    `INSERT INTO shares (id, owner_hash, mac, label, data, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    req.ownerHash,
    normMac(mac),
    String(label).slice(0, 40),
    JSON.stringify(data || {}),
    Date.now()
  );
  res.json({ id });
});

// Lister les accès d'une couverture
app.get('/shares', requireOwner, (req, res) => {
  const rows = db
    .prepare(
      `SELECT id, label, created_at FROM shares
       WHERE owner_hash = ? AND mac = ?
       ORDER BY created_at DESC`
    )
    .all(req.ownerHash, normMac(req.query.mac));
  res.json(rows);
});

// Mettre à jour les données de tous les partages d'une couverture
app.put('/shares', requireOwner, (req, res) => {
  const { mac, data } = req.body || {};
  if (!mac) return res.sendStatus(400);
  db.prepare(`UPDATE shares SET data = ? WHERE owner_hash = ? AND mac = ?`)
    .run(JSON.stringify(data || {}), req.ownerHash, normMac(mac));
  res.sendStatus(204);
});

// Supprimer TOUS les accès d'une couverture (quand le propriétaire la supprime)
// Appel : DELETE /shares?mac=AA:BB:CC:DD:EE:FF
app.delete('/shares', requireOwner, (req, res) => {
  const mac = normMac(req.query.mac);
  if (!mac) return res.sendStatus(400);
  db.prepare(`DELETE FROM shares WHERE owner_hash = ? AND mac = ?`)
    .run(req.ownerHash, mac);
  res.sendStatus(204);
});

// Supprimer un seul accès
app.delete('/shares/:id', requireOwner, (req, res) => {
  const r = db
    .prepare(`DELETE FROM shares WHERE id = ? AND owner_hash = ?`)
    .run(req.params.id, req.ownerHash);
  res.sendStatus(r.changes ? 204 : 404);
});

// ---------- Route invité ----------

// 200 + données si l'accès existe, 404 s'il a été supprimé
app.get('/shares/:id', (req, res) => {
  const row = db
    .prepare(`SELECT data FROM shares WHERE id = ?`)
    .get(req.params.id);
  if (!row) return res.sendStatus(404);
  res.json(JSON.parse(row.data));
});
app.post('/shares/:id/register', (req, res) => {
  const { id } = req.params;
  const { label } = req.body;

  if (!label || !label.trim()) {
    return res.status(400).json({ error: 'Nom du téléphone obligatoire' });
  }

  const share = db.prepare(
    'SELECT * FROM shares WHERE id = ?'
  ).get(id);

  if (!share) {
    return res.status(404).json({ error: 'Partage introuvable' });
  }

  if (share.label && share.label.trim() !== '') {
    return res.status(400).json({ error: 'Partage déjà utilisé' });
  }

  db.prepare(
    'UPDATE shares SET label = ?, joined_at = ? WHERE id = ?'
  ).run(label.trim(), Date.now(), id);

  res.json({ success: true });
});
// Test rapide : http://localhost:3000/
app.get('/', (_req, res) => res.send('Pool server OK'));

app.listen(PORT, '0.0.0.0', () => console.log(`Serveur sur le port ${PORT}`));
