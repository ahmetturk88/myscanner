// Something shared to MyScanner opens the tool it belongs to, filled in, never checked on arrival (#86).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const Module = require('node:module');
const ts = require('typescript');
const filename = require('node:path').resolve(__dirname, '../src/lib/share-route.ts');
const code = ts.transpileModule(fs.readFileSync(filename, 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
const mod = new Module(filename, module);
mod._compile(code, filename);
const { shareRoute } = mod.exports;

assert.deepEqual(shareRoute({ text: 'https://shop.example.com/a?b=1' }), { pathname: '/', params: { check: 'https://shop.example.com/a?b=1' } });
assert.deepEqual(shareRoute({ webUrl: 'www.example.com' }), { pathname: '/', params: { check: 'https://www.example.com' } });
assert.deepEqual(shareRoute({ text: 'https://a.example.com', webUrl: 'https://a.example.com' }).pathname, '/');
assert.deepEqual(shareRoute({ text: 'Info@Shop.example.com' }), { pathname: '/tool/[name]', params: { name: 'email', fill: 'info@shop.example.com' } });
assert.deepEqual(shareRoute({ text: 'mailto:help@example.org?subject=x' }).params.fill, 'help@example.org');
// A message with a link in it is a message, not a link.
assert.equal(shareRoute({ text: 'Your parcel is waiting: https://cargo.example.invalid/pay' }).pathname, '/message');
assert.equal(shareRoute({ text: 'write to me at a@example.com today' }).pathname, '/message');
assert.deepEqual(shareRoute({ files: [{ path: '/data/cache/shot.jpg', mimeType: 'image/jpeg', fileName: 'shot.jpg' }] }),
  { pathname: '/message', params: { image: 'file:///data/cache/shot.jpg', name: 'shot.jpg', mime: 'image/jpeg' } });
assert.deepEqual(shareRoute({ files: [{ path: 'content://media/1', mimeType: 'application/pdf', fileName: 'invoice.pdf', size: 2048 }] }),
  { pathname: '/file', params: { shared: 'content://media/1', name: 'invoice.pdf', mime: 'application/pdf', size: '2048' } });
assert.equal(shareRoute({ files: [{ path: '/x/mail.eml', mimeType: 'message/rfc822', fileName: 'mail.eml' }] }).pathname, '/file');
for (const empty of [{}, { text: '   ' }, { files: [] }, { files: [{ path: '' }] }]) assert.equal(shareRoute(empty), null);
console.log('PASS: shared links, addresses, messages, pictures and files open the right tool, filled in');
