'use strict';

const { createApp } = require('../src/app');

function startServer() {
  return new Promise((resolve) => {
    const app = createApp();
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, base: `http://127.0.0.1:${port}` });
    });
  });
}

async function call(base, method, path, { token, body } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(base + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data;
  const text = await res.text();
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, headers };
}

function logReq(method, path, { token, body } = {}) {
  console.log(`>>> ${method} ${path}`);
  if (token) console.log(`    Authorization: Bearer ${shorten(token)}`);
  if (body !== undefined) console.log(`    body: ${JSON.stringify(body)}`);
}

function logRes(r) {
  const d = typeof r.data === 'string' ? r.data : JSON.stringify(r.data);
  console.log(`<<< HTTP ${r.status}  ${shorten(d, 300)}`);
  console.log('');
}

function shorten(s, n = 60) {
  s = String(s);
  return s.length > n ? s.slice(0, n) + '…' : s;
}

function hr(title) {
  console.log('='.repeat(72));
  console.log(title);
  console.log('='.repeat(72));
}

module.exports = { startServer, call, logReq, logRes, hr, shorten };
