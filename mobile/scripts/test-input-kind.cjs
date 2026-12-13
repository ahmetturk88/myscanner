// #92: the app's box check follows the same cases as the server and the website (tests/input_kind_cases.json).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const ts = require('typescript');
const filename = path.resolve(__dirname, '../src/lib/input-kind.ts');
const code = ts.transpileModule(fs.readFileSync(filename, 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
const mod = new Module(filename, module);
mod._compile(code, filename);
const { classify, mismatch } = mod.exports;
const cases = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../tests/input_kind_cases.json'), 'utf8'));
for (const [value, kind] of cases.classify) assert.equal(classify(value), kind, `classify(${JSON.stringify(value)})`);
for (const [tool, value, home, invalid] of cases.mismatch) {
  const found = mismatch(tool, value);
  if (home) assert.equal(found && found.home, home, `${tool} ${value}`);
  else if (invalid) assert.ok(found && found.home === null, `${tool} ${value}`);
  else assert.equal(found, null, `${tool} ${value}`);
}
console.log('PASS: every app box knows its tool: IP, email, link, domain and message go where they belong');
