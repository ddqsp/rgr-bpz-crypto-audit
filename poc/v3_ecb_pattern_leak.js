'use strict';

const { startServer, call, logReq, logRes, hr } = require('./_helper');

function blocks(hex) {
  const out = [];
  for (let i = 0; i < hex.length; i += 32) out.push(hex.slice(i, i + 32));
  return out;
}

(async () => {
  const { server, base } = await startServer();
  hr('PoC V3 - AES-128-ECB розкриває структуру відкритого тексту, CWE-327 / CWE-329');

  const login = await call(base, 'POST', '/api/login', { body: { username: 'alice', password: 'Password123' } });
  const token = login.data.token;

  const block = 'YELLOW_SUBMARINE';
  const content = block.repeat(3);
  logReq('POST', '/api/notes', { token, body: { content } });
  const res = await call(base, 'POST', '/api/notes', { token, body: { content } });
  logRes(res);

  const bl = blocks(res.data.ciphertext);
  console.log('Розбиття шифротексту на 16-байтові блоки:');
  bl.forEach((b, i) => console.log(`  блок ${i}: ${b}`));
  const repeated = bl[0] === bl[1] && bl[1] === bl[2];
  console.log('');
  console.log(`Однакові блоки відкритого тексту → однакові блоки шифротексту: ${repeated}`);
  console.log('ВИСНОВОК: ECB «просвічує» структуру даних; до того ж немає тегу');
  console.log('автентичності, тож шифротекст можна непомітно змінювати (CWE-329).');

  server.close();
})();
