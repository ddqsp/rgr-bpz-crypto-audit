'use strict';

const crypto = require('crypto');
const { AES_KEY } = require('./secrets');

function encrypt(plaintext) {
  const cipher = crypto.createCipheriv('aes-128-ecb', AES_KEY, null);
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  return enc.toString('hex');
}

function decrypt(hexCiphertext) {
  const decipher = crypto.createDecipheriv('aes-128-ecb', AES_KEY, null);
  const dec = Buffer.concat([
    decipher.update(Buffer.from(hexCiphertext, 'hex')),
    decipher.final(),
  ]);
  return dec.toString('utf8');
}

module.exports = { encrypt, decrypt };
