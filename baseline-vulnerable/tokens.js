'use strict';

function generateResetToken() {
  return (Date.now() * 1000 + Math.floor(Math.random() * 1000)).toString(36);
}

module.exports = { generateResetToken };
