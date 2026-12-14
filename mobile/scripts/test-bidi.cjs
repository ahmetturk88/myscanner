// #99: the app keeps addresses, IPs and signed numbers left to right inside Arabic text, like the website
// (same cases: tests/bidi_cases.json).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const ts = require('typescript');
const real = Module._load;
Module._load = (request, ...rest) => (request === 'react-native' ? { I18nManager: { isRTL: true }, Platform: { OS: 'android' } } : real(request, ...rest));
const filename = path.resolve(__dirname, '../src/lib/direction.ts');
const code = ts.transpileModule(fs.readFileSync(filename, 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
const mod = new Module(filename, module);
mod._compile(code, filename);
Module._load = real;
const cases = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../tests/bidi_cases.json'), 'utf8'));
for (const [input, expected] of cases) assert.equal(mod.exports.isolate(input), expected, JSON.stringify(input));
console.log(`PASS: ${cases.length} Arabic lines keep addresses, IPs and signed numbers left to right`);
