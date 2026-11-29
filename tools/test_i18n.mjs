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
