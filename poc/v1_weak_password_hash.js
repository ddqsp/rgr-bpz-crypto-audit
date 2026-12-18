'use strict';

const crypto = require('crypto');
const { startServer, hr } = require('./_helper');
const db = require('../src/db');

(async () => {
  const { server } = await startServer();
  hr('PoC V1 - слабке хешування паролів (MD5 без солі), CWE-916 / CWE-759');

  const alice = db.users.get('alice');
  const bob = db.users.get('bob');
  console.log('Витяг із дампа БД (геші паролів):');
  console.log(`  alice: ${alice.passwordHash}`);
  console.log(`  bob  : ${bob.passwordHash}`);
  console.log(`  Однакові геші в різних користувачів → відсутня сіль: ${alice.passwordHash === bob.passwordHash}`);
  console.log('');

  const dict = ['123456', 'qwerty', 'letmein', 'Password123', 'admin', 'S3cureAdminPass!'];
  console.log('Офлайн-перебір MD5 за словником:');
  const t0 = process.hrtime.bigint();
  let cracked = 0;
  for (const [name, u] of db.users) {
    for (const guess of dict) {
      if (crypto.createHash('md5').update(guess).digest('hex') === u.passwordHash) {
        console.log(`  [ЗЛАМАНО] ${name} → "${guess}"`);
        cracked++;
        break;
      }
    }
  }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  console.log(`  Зламано облікових записів: ${cracked}/${db.users.size} за ${ms.toFixed(2)} мс`);
  console.log('');
  const noSalt = alice.passwordHash === bob.passwordHash;
  if (cracked > 0 && noSalt) {
    console.log('ВИСНОВОК: геші (MD5 без солі) відновлюються миттєво; однакові паролі дають');
    console.log('однакові геші, тож атака діє на всі облікові записи одночасно. ВРАЗЛИВО.');
  } else {
    console.log('ВИСНОВОК: атака MD5-перебором не спрацювала, геші унікальні (є сіль).');
    console.log('Схема хешування стійка (scrypt із сіллю). ВИПРАВЛЕНО.');
  }

  server.close();
})();
