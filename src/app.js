'use strict';

const express = require('express');
const { hashPassword, verifyPassword } = require('./crypto/hashing');
const { encrypt, decrypt } = require('./crypto/encryption');
const { generateResetToken } = require('./crypto/tokens');
const { issueToken, authenticate, authenticateVerify } = require('./crypto/auth');
const db = require('./db');

function createApp() {
  db.seed();
  const app = express();
  app.use(express.json());

  function bearer(req) {
    const h = req.headers['authorization'] || '';
    const m = h.match(/^Bearer\s+(.+)$/i);
    return m ? m[1] : null;
  }

  app.post('/api/register', (req, res) => {
    const { username, password } = req.body || {};
    if (!username || !password) return res.status(400).json({ error: 'username та password обовʼязкові' });
    if (db.users.has(username)) return res.status(409).json({ error: 'користувач уже існує' });
    db.users.set(username, {
      username,
      passwordHash: hashPassword(password),
      role: 'user',
      email: `${username}@example.test`,
    });
    res.status(201).json({ username, role: 'user' });
  });

  app.post('/api/login', (req, res) => {
    const { username, password } = req.body || {};
    const user = db.users.get(username);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: 'невірні облікові дані' });
    }
    const token = issueToken({ sub: user.username, role: user.role });
    res.json({ token });
  });

  app.get('/api/me', (req, res) => {
    const token = bearer(req);
    const claims = token && authenticate(token);
    if (!claims || !claims.sub) return res.status(401).json({ error: 'не автентифіковано' });
    const user = db.users.get(claims.sub);
    if (!user) return res.status(404).json({ error: 'користувача не знайдено' });
    res.json({ username: user.username, role: claims.role || user.role, email: user.email });
  });

  app.get('/api/admin', (req, res) => {
    const token = bearer(req);
    const claims = token && authenticateVerify(token);
    if (!claims) return res.status(401).json({ error: 'не автентифіковано' });
    if (claims.role !== 'admin') return res.status(403).json({ error: 'потрібні права адміністратора' });
    res.json({
      secret: 'ADMIN PANEL - перелік користувачів',
      users: Array.from(db.users.values()).map((u) => ({ username: u.username, role: u.role, email: u.email })),
    });
  });

  app.post('/api/notes', (req, res) => {
    const token = bearer(req);
    const claims = token && authenticate(token);
    if (!claims || !claims.sub) return res.status(401).json({ error: 'не автентифіковано' });
    const { content } = req.body || {};
    if (typeof content !== 'string') return res.status(400).json({ error: 'content обовʼязковий' });
    const id = db.nextNoteId();
    const ciphertext = encrypt(content);
    db.notes.push({ id, owner: claims.sub, ciphertext });
    res.status(201).json({ id, ciphertext });
  });

  app.get('/api/notes/:id', (req, res) => {
    const token = bearer(req);
    const claims = token && authenticate(token);
    if (!claims || !claims.sub) return res.status(401).json({ error: 'не автентифіковано' });
    const note = db.notes.find((n) => n.id === Number(req.params.id));
    if (!note) return res.status(404).json({ error: 'нотатку не знайдено' });
    res.json({ id: note.id, owner: note.owner, ciphertext: note.ciphertext, content: decrypt(note.ciphertext) });
  });

  app.post('/api/password-reset/request', (req, res) => {
    const { username } = req.body || {};
    const user = db.users.get(username);

    if (user) {
      const token = generateResetToken();
      db.resetTokens.set(token, { username, expires: Date.now() + 3600_000 });

      return res.json({ status: 'sent', devToken: token });
    }
    res.json({ status: 'sent' });
  });

  app.post('/api/password-reset/confirm', (req, res) => {
    const { token, newPassword } = req.body || {};
    const entry = db.resetTokens.get(token);
    if (!entry || entry.expires < Date.now()) return res.status(400).json({ error: 'недійсний або прострочений токен' });
    const user = db.users.get(entry.username);
    if (!user) return res.status(404).json({ error: 'користувача не знайдено' });
    user.passwordHash = hashPassword(newPassword);
    db.resetTokens.delete(token);
    res.json({ status: 'reset', username: user.username });
  });

  app.get('/health', (_req, res) => res.json({ status: 'ok' }));

  return app;
}

module.exports = { createApp };
