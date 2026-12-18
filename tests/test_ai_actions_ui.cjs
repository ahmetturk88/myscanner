// #139: the assistant's tool buttons are plain links to fixed pages; a value only fills the box.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const sandbox = {MYSCANNER_HELP: {title: 'What happened?', guides: [{slug: 'paid', title: 'I paid a scammer'}]}};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../static/ai_assistant.js'), 'utf8'), sandbox);
const { actionHref, plain } = sandbox.AIAssistant;

assert.equal(actionHref({tool: 'url', fill: 'https://example.com/a?b=1&c=2'}), '/?q=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1%26c%3D2');
assert.equal(actionHref({tool: 'email', fill: 'help@example.com'}), '/email-check?q=help%40example.com');
assert.equal(actionHref({tool: 'message'}), '/message-check');
assert.equal(actionHref({tool: 'contact'}), '/contact');
assert.equal(actionHref({tool: 'password', fill: 'Fake-Test-000'}), '/password-check');  // a password box is never filled
for (const bad of [{tool: 'javascript:alert(1)'}, {tool: '__proto__'}, {tool: 'constructor'}, {tool: 'admin'}, null, {}]) {
  assert.equal(actionHref(bad), null, JSON.stringify(bad));
}
// #141: a guide button opens only a guide the page knows; anything else is dropped.
assert.equal(actionHref({tool: 'help', guide: 'paid'}), '/help/paid');
for (const bad of [{tool: 'help', guide: '../admin'}, {tool: 'help', guide: 'nope'}, {tool: 'help'}]) {
  assert.equal(actionHref(bad), null, JSON.stringify(bad));
}
assert.ok(actionHref({tool: 'url', fill: 'x'.repeat(900)}).length < 520);
assert.equal(plain('Check it.\nTOOLS: url, message'), 'Check it.');
assert.equal(plain('Check it.\n\nTOOL: contact'), 'Check it.');
console.log('PASS: assistant tool buttons open fixed pages and only fill the box');
