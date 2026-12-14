// #99: in an Arabic AI answer, addresses, IPs and signed numbers stay left to right as one piece.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const sandbox = {};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../static/ai_assistant.js'), 'utf8'), sandbox);
const { isolate } = sandbox.AIAssistant;
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, 'bidi_cases.json'), 'utf8'));
for (const [input, expected] of cases) assert.equal(isolate(input), expected, JSON.stringify(input));
console.log(`PASS: ${cases.length} AI answer lines keep addresses and numbers left to right`);
