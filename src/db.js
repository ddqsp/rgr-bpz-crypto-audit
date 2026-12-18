'use strict';

const { hashPassword } = require('./crypto/hashing');

const users = new Map();
const notes = [];
const resetTokens = new Map();

function seed() {
  users.clear();
  notes.length = 0;
  resetTokens.clear();

  users.set('alice', {
    username: 'alice',
    passwordHash: hashPassword('Password123'),
    role: 'user',
    email: 'alice@example.test',
  });
  users.set('bob', {
    username: 'bob',
    passwordHash: hashPassword('Password123'),
    role: 'user',
    email: 'bob@example.test',
  });
  users.set('admin', {
    username: 'admin',
    passwordHash: hashPassword('S3cureAdminPass!'),
    role: 'admin',
    email: 'admin@example.test',
  });
}

let noteCounter = 0;
function nextNoteId() {
  noteCounter += 1;
  return noteCounter;
}

module.exports = { users, notes, resetTokens, seed, nextNoteId };
