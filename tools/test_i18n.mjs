/* Locale contract tests. Run: node tools/test_i18n.mjs
 * No WASM, network, browser or real bitcoin data is required. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('../site/i18n.js', import.meta.url), 'utf8');
const app = await readFile(new URL('../site/app.js', import.meta.url), 'utf8');
const scan = await readFile(new URL('../site/scan.js', import.meta.url), 'utf8');
const html = await readFile(new URL('../site/index.html', import.meta.url), 'utf8');

let counter = 0;
async function load(search, stored, blocked = false) {
  globalThis.window = { location: { href: 'https://example.test/' + search } };
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: { getItem() { if (blocked) throw Error('blocked'); return stored; } },
  });
  return import('data:text/javascript;base64,' +
    Buffer.from(source).toString('base64') + '#' + (++counter));
}

const it = await load('?lang=it', 'en');
assert.equal(it.language, 'it', 'explicit URL wins over storage');
assert.equal(it.t('site.warning'), 'Non usare mai con fondi reali');
assert.equal(it.t('scan.parts', { received: 2, expected: 3 }), '2 di 3 parti');
assert.equal((await load('', 'it')).language, 'it');
assert.equal((await load('', null, true)).language, 'en');
assert.equal((await load('?lang=invalid', 'en')).language, 'en');
assert.equal(it.translate('invalid', 'site.warning'), 'Never use with real funds');
assert.equal(it.translate('it', 'missing.key'), 'missing.key');

const { en, it: italian } = it.messages;
assert.deepEqual(Object.keys(en).sort(), Object.keys(italian).sort());
const placeholders = (s) => [...s.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort();
for (const key of Object.keys(en)) {
  assert.ok(italian[key].trim(), key);
  assert.deepEqual(placeholders(en[key]), placeholders(italian[key]), key);
}
for (const match of html.matchAll(/data-i18n(?:-title|-aria-label)?="([^"]+)"/g)) {
  assert.ok(Object.hasOwn(en, match[1]), match[1]);
}
for (const match of (app + '\n' + scan).matchAll(/\bt\('([^']+)'(?:,|\))/g)) {
  assert.ok(Object.hasOwn(en, match[1]), match[1]);
}
for (const shape of ['change', 'full_spend', 'self_transfer', 'multi_recipient']) {
  for (const prefix of ['shape', 'blurb']) assert.ok(Object.hasOwn(en, prefix + '.' + shape));
}
for (const script of ['P2WPKH','P2SH-P2WPKH','P2TR','P2PKH','P2WSH','P2SH-P2WSH','P2SH']) {
  assert.ok(Object.hasOwn(en, 'script.' + script));
}
for (const pr of ['1013', '1032', '1044', '1040', '1046', '1047', '995', '1041', '1060', '1073', '1042', '1043', '1087', '1088', 'dev']) {
  for (const field of ['label', 'blurb']) {
    const key = 'pr.' + pr + '.' + field;
    assert.ok(Object.hasOwn(en, key), key);
    assert.notEqual(italian[key], en[key], key);
  }
}
console.log('PASS: locale contract (' + Object.keys(en).length + ' keys).');

// Optional coverage of the actual build: node tools/test_i18n.mjs --built
// This uses only generated public demo metadata, not a device or real keys.
if (process.argv.includes('--built')) {
  const root = new URL('../site/dist/data/', import.meta.url);
  const index = JSON.parse(await readFile(new URL('index.json', root), 'utf8'));
  const values = index.scenario_i18n_values || {};
  const errors = [];
  let scenarios = 0;
  let fields = 0;
  const normalize = (value) => value.replace(/\s+/g, ' ').trim();
  function check(key, original) {
    fields++;
    if (!Object.hasOwn(en, key) || !Object.hasOwn(italian, key)) {
      errors.push(key + ': missing translation');
      return;
    }
    for (const p of placeholders(en[key])) {
      if (!Object.hasOwn(values, p)) errors.push(key + ': missing amount ' + p);
    }
    const english = en[key].replace(/\{(\w+)\}/g, (m, p) => values[p] ?? m);
    if (/\{\w+\}/.test(it.t(key, values))) errors.push(key + ': unresolved placeholder');
    if (normalize(english) !== normalize(original)) errors.push(key + ': English source differs from generated data');
  }
  for (const sc of index.scenarios.filter(s => s.test)) {
    scenarios++;
    const attack = sc.pr === '1013' && sc.attack === 'fake_change' && sc.sig_type === 'multisig'
      ? 'fake_change_multisig' : sc.attack;
    const key = 'case.' + sc.pr + '.' + attack + '.';
    check(key + 'label', sc.tags[1]);
    check(key + 'blurb', sc.blurb);
    if (sc.expected) check(key + 'expected', sc.expected);
    if (sc.summary_note) check(key + 'summary_note', sc.summary_note);
    const data = JSON.parse(await readFile(new URL('scenario/' + sc.id + '.json', root), 'utf8'));
    if (data.descriptor?.note) check(key + 'descriptor_note', data.descriptor.note);
  }
  for (const m of index.messages) check('message.' + m.name.replace(/_testnet$/, ''), m.label);
  assert.ok(scenarios > 0, 'Build must include mainnet advanced scenarios');
  assert.equal(errors.length, 0, errors.join('\n'));
  console.log('PASS: built locale coverage (' + scenarios + ' advanced scenarios, ' + fields + ' fields).');
}
