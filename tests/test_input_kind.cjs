// #92: the website's box check follows the same cases as the server (tests/input_kind_cases.json).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ctx = { URLSearchParams };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../static/input_kind.js'), 'utf8'), ctx);
const { classify, mismatch } = ctx.InputKind;
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, 'input_kind_cases.json'), 'utf8'));
for (const [value, kind] of cases.classify) assert.equal(classify(value), kind, `classify(${JSON.stringify(value)})`);
for (const [tool, value, home, invalid] of cases.mismatch) {
  const found = mismatch(tool, value);
  if (home) assert.equal(found && found.wrong_tool.tool, home, `${tool} ${value}`);
  else if (invalid) assert.ok(found && found.wrong_tool.tool === null && /valid IP/.test(found.error), `${tool} ${value}`);
  else assert.equal(found, null, `${tool} ${value}`);
}
console.log('PASS: every website box knows its tool: IP, email, link, domain and message go where they belong');
