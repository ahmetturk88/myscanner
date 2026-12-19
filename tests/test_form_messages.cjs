// Browser form warnings follow the page language (Arabic, Turkish); English pages keep the browser's own.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const code = fs.readFileSync(path.join(__dirname, '../static/form_messages.js'), 'utf8');

function page(lang) {
  const handlers = {};
  const document = { documentElement: { lang }, addEventListener: (name, fn) => { handlers[name] = fn; } };
  vm.runInNewContext(code, { document, WeakSet });
  return handlers;
}
function field(type, validity, extra = {}) {
  const f = { tagName: 'INPUT', type, custom: '', ...extra };
  f.validity = { ...validity, get customError() { return f.custom !== ''; } };
  f.setCustomValidity = (text) => { f.custom = text; };
  return f;
}

const ar = page('ar');
const empty = field('email', { valueMissing: true });
ar.invalid({ target: empty });
assert.equal(empty.custom, 'يرجى تعبئة هذا الحقل.');
// Typing clears it, so the field can be sent; a later wrong address gets its own message.
ar.input({ target: empty });
assert.equal(empty.custom, '');
empty.validity = { typeMismatch: true, get customError() { return empty.custom !== ''; } };
ar.invalid({ target: empty });
assert.match(empty.custom, /بريد صحيحًا/);
// Our own message is replaced on the next try, not kept forever.
empty.validity = { tooShort: true, get customError() { return empty.custom !== ''; } };
empty.minLength = 8;
ar.invalid({ target: empty });
assert.match(empty.custom, /8 أحرف/);
// A message set by a page script stays.
const pageOwn = field('text', { valueMissing: true });
pageOwn.custom = 'page message';
ar.invalid({ target: pageOwn });
assert.equal(pageOwn.custom, 'page message');

const tr = page('tr');
const box = field('checkbox', { valueMissing: true });
tr.invalid({ target: box });
assert.equal(box.custom, 'Devam etmek için bu kutuyu işaretleyin.');

assert.deepEqual(page('en'), {});
console.log('PASS: form warnings follow the page language (Arabic, Turkish), English left to the browser');
