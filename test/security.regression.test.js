'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const request = require('supertest');
const { createApp } = require('../src/app');
const db = require('../src/db');

let app;
beforeAll(() => { app = createApp(); });

describe('V1 - хешування паролів (CWE-916/759)', () => {
  test('геш не є MD5 і має сіль (однакові паролі → різні геші)', async () => {
    await request(app).post('/api/register').send({ username: 'u1', password: 'SamePass123' });
    await request(app).post('/api/register').send({ username: 'u2', password: 'SamePass123' });
    const h1 = db.users.get('u1').passwordHash;
    const h2 = db.users.get('u2').passwordHash;
    const md5 = crypto.createHash('md5').update('SamePass123').digest('hex');
    expect(h1).not.toBe(md5);
    expect(h1).not.toBe(h2);
  });

  test('штатний вхід після реєстрації працює', async () => {
    const res = await request(app).post('/api/login').send({ username: 'u1', password: 'SamePass123' });
    expect(res.status).toBe(200);
    expect(res.body.token).toBeTruthy();
  });
});

describe('V2 - жорстко закодований секрет JWT (CWE-798/321)', () => {
  test('токен, підписаний старим секретом із коду, відхиляється', async () => {
    const forged = jwt.sign({ sub: 'attacker', role: 'admin' }, 'dev-secret-123', { expiresIn: '1h' });
    const res = await request(app).get('/api/admin').set('Authorization', `Bearer ${forged}`);
    expect(res.status).not.toBe(200);
  });
});

describe('V3 - режим шифрування та цілісність (CWE-327/329)', () => {
  test('однакові блоки відкритого тексту → РІЗНІ блоки шифротексту', async () => {
    const login = await request(app).post('/api/login').send({ username: 'alice', password: 'Password123' });
    const token = login.body.token;
    const content = 'YELLOW_SUBMARINE'.repeat(3);
    const res = await request(app).post('/api/notes').set('Authorization', `Bearer ${token}`).send({ content });
    expect(res.status).toBe(201);
    const hex = res.body.ciphertext;

    const blocks = hex.match(/.{1,32}/g) || [];
    const uniq = new Set(blocks);
    expect(uniq.size).toBe(blocks.length);
  });

  test('розшифрування повертає вихідний текст (штатна поведінка)', async () => {
    const login = await request(app).post('/api/login').send({ username: 'alice', password: 'Password123' });
    const token = login.body.token;
    const content = 'таємна нотатка';
    const created = await request(app).post('/api/notes').set('Authorization', `Bearer ${token}`).send({ content });
    const got = await request(app).get(`/api/notes/${created.body.id}`).set('Authorization', `Bearer ${token}`);
    expect(got.body.content).toBe(content);
  });
});

describe('V4 - токен скидання пароля (CWE-330/338)', () => {
  test('токен має криптографічну стійкість (>=256 біт, непередбачуваний)', async () => {
    const res = await request(app).post('/api/password-reset/request').send({ username: 'alice' });
    const token = res.body.devToken;
    expect(token).toMatch(/^[0-9a-f]{64}$/);
  });

  test('перебір за часовим вікном Date.now не відновлює токен', async () => {
    const tBefore = Date.now();
    const req = await request(app).post('/api/password-reset/request').send({ username: 'bob' });
    const tAfter = Date.now();
    const real = req.body.devToken;
    let found = false;
    for (let ms = tBefore; ms <= tAfter && !found; ms++) {
      for (let r = 0; r < 1000; r++) {
        if ((ms * 1000 + r).toString(36) === real) { found = true; break; }
      }
    }
    expect(found).toBe(false);
  });
});

describe('V5 - перевірка підпису JWT (CWE-347)', () => {
  test('токен із недійсним підписом відхиляється', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({ sub: 'admin', role: 'admin' })).toString('base64url');
    const forged = `${header}.${payload}.not-a-real-signature`;
    const res = await request(app).get('/api/me').set('Authorization', `Bearer ${forged}`);
    expect(res.status).toBe(401);
  });

  test('дійсний токен із /api/login приймається (штатна поведінка)', async () => {
    const login = await request(app).post('/api/login').send({ username: 'alice', password: 'Password123' });
    const res = await request(app).get('/api/me').set('Authorization', `Bearer ${login.body.token}`);
    expect(res.status).toBe(200);
    expect(res.body.username).toBe('alice');
  });
});
