'use strict';

const jwt = require('jsonwebtoken');
const { JWT_SECRET } = require('./secrets');

const ALGS = ['HS256'];

function issueToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { algorithm: 'HS256', expiresIn: '1h' });
}

function authenticate(token) {
  try {
    return jwt.verify(token, JWT_SECRET, { algorithms: ALGS });
  } catch (e) {
    return null;
  }
}

function authenticateVerify(token) {
  try {
    return jwt.verify(token, JWT_SECRET, { algorithms: ALGS });
  } catch (e) {
    return null;
  }
}

module.exports = { issueToken, authenticate, authenticateVerify };
