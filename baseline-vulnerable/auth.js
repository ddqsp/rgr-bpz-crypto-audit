'use strict';

const jwt = require('jsonwebtoken');
const { JWT_SECRET } = require('./secrets');

function issueToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' });
}

function authenticate(token) {
  try {
    return jwt.decode(token);
  } catch (e) {
    return null;
  }
}

function authenticateVerify(token) {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch (e) {
    return null;
  }
}

module.exports = { issueToken, authenticate, authenticateVerify };
