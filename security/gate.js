'use strict';

const fs = require('fs');
const path = require('path');

const DIR = process.env.REPORT_DIR || path.join('security', 'reports', 'ci');

function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(path.join(DIR, file), 'utf8'));
  } catch (e) {
    return fallback;
  }
}

const semgrep = readJson('semgrep.json', { results: [] });
const semgrepErrors = (semgrep.results || []).filter(
  (r) => (r.extra && r.extra.severity) === 'ERROR'
).length;

const audit = readJson('npm-audit.json', { metadata: { vulnerabilities: {} } });
const v = (audit.metadata && audit.metadata.vulnerabilities) || {};
const scaHigh = (v.high || 0) + (v.critical || 0);

const gitleaks = readJson('gitleaks.json', []);
const secrets = Array.isArray(gitleaks) ? gitleaks.length : 0;

const rows = [
  ['SAST (Semgrep, ERROR)', semgrepErrors],
  ['SCA (npm audit, high+critical)', scaHigh],
  ['Секрети (gitleaks)', secrets],
];

console.log('== Критерій проходження (security gate) ==');
for (const [name, n] of rows) {
  console.log(`  ${n === 0 ? 'PASS' : 'FAIL'}  ${name}: ${n}`);
}

const total = semgrepErrors + scaHigh + secrets;
if (total > 0) {
  console.error(`\nGATE: ЗБІРКУ ВІДХИЛЕНО - блокувальних знахідок: ${total}`);
  process.exit(1);
}
console.log('\nGATE: збірку допущено - блокувальних знахідок немає.');
process.exit(0);
