// The app restarts by itself once when the language needs the other reading direction, and never loops.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const ts = require('typescript');

function load(isRTL) {
  const state = { reloads: 0, forced: [], store: new Map() };
  const stubs = {
    'react-native': { I18nManager: { isRTL, allowRTL() {}, forceRTL: (v) => state.forced.push(v) }, Platform: { OS: 'android' } },
    expo: { reloadAppAsync: async () => { state.reloads += 1; } },
    'expo-secure-store': {
      getItemAsync: async (k) => state.store.get(k) ?? null,
      setItemAsync: async (k, v) => { state.store.set(k, v); },
      deleteItemAsync: async (k) => { state.store.delete(k); },
    },
  };
  const compile = (file) => {
    const filename = path.resolve(__dirname, '../src/lib', file);
    const code = ts.transpileModule(fs.readFileSync(filename, 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
    const mod = new Module(filename, module);
    mod._compile(code, filename);
    return mod.exports;
  };
  const real = Module._load;
  Module._load = (request, ...rest) => stubs[request] || real(request, ...rest);
  stubs['@/lib/direction'] = compile('direction.ts');
  const settle = compile('settle-direction.ts');
  Module._load = real;
  return { state, settle: settle.settleDirection };
}

(async () => {
  // Fresh install on an Arabic phone: the layout is still left to right, so one restart with right to left.
  let { state, settle } = load(false);
  assert.equal(await settle('ar'), true);
  assert.deepEqual([state.reloads, state.forced], [1, [true]]);
  // The phone refused the change: the next start does not restart again.
  assert.equal(await settle('ar'), false);
  assert.equal(state.reloads, 1);
  // Direction already right: nothing happens and the memory is cleared for a later change.
  ({ state, settle } = load(true));
  state.store.set('myscanner.direction-tried', 'ar');
  assert.equal(await settle('ar'), false);
  assert.equal(state.reloads, 0);
  assert.equal(state.store.size, 0);
  // Switching from Arabic to Turkish restarts once with left to right.
  assert.equal(await settle('tr'), true);
  assert.deepEqual([state.reloads, state.forced], [1, [false]]);
  console.log('PASS: the app restarts once to take the reading direction of the chosen language, never in a loop');
})().catch((e) => { console.error(e); process.exit(1); });
