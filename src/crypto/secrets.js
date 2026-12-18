'use strict';

const crypto = require('crypto');

function loadJwtSecret() {
  const s = process.env.JWT_SECRET;
  if (s && s.length >= 16) return s;
  return crypto.randomBytes(32).toString('hex');
}

function loadAesKey() {
  const hex = process.env.AES_KEY_HEX;
  if (hex) {
    const k = Buffer.from(hex, 'hex');
    if (k.length === 32) return k;
  }
  return crypto.randomBytes(32);
}

module.exports = {
  JWT_SECRET: loadJwtSecret(),
  AES_KEY: loadAesKey(),
};
