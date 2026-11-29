/* Headless-browser smoke test for the demo site.
 *
 * tools/verify.py proves the DATA is correct. This proves the PAGE actually
 * renders it, which is a genuinely different failure mode. Both bugs it caught
 * on first run were invisible to code review and to any data-level check:
 *
 *   1. `.fs`/`.sheet`/`.chooser` declare `display: flex`, and an author-origin
 *      `display` beats the UA stylesheet's `[hidden] { display: none }`
 *      regardless of specificity. The fullscreen overlay (fixed, inset 0,
 *      white, z-index 80) therefore rendered permanently over the page: a blank
 *      white screen after dismissing the disclaimer.
 *   2. `#step-seed` was marked `hidden` in the markup and nothing ever unhid
 *      it, so step 2 of a three-step guided flow silently never appeared.
 *
 * Checks: no console/page errors; the landing warning is intact; overlays are
 * actually hidden; each canvas gets a sane size at whole-pixel scale; the
 * canvas contains a plausible black/white module mix rather than blank白;
 * the animation advances; fullscreen and the picker open and close; and the
 * descriptor step appears for a multisig scenario.
 *
 * Setup (one-off):
 *   npm install playwright && npx playwright install chromium
 *
 * Run (with `python -m tools.serve 8777` already running):
 *   node tools/smoke_site.mjs http://localhost:8777/
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const BASE = process.argv[2] || 'http://localhost:8777/';
const SHOT_DIR = process.env.SMOKE_SHOT_DIR || null;

// A QR is roughly 40% dark. Well outside this band means blank, inverted, or junk.
const DARK_MIN = 0.15;
const DARK_MAX = 0.75;

const VIEWPORTS = [
  ['desktop', { width: 1280, height: 900 }, 1],
  ['phone', { width: 390, height: 844 }, 3],
];

const problems = [];
const fail = (where, msg) => problems.push(`[${where}] ${msg}`);

async function canvasStats(page, id) {
  return page.evaluate((canvasId) => {
    const c = document.getElementById(canvasId);
    if (!c) return null;
    const ctx = c.getContext('2d');
    const d = ctx.getImageData(0, 0, c.width, c.height).data;
    let dark = 0, total = 0;
    for (let i = 0; i < d.length; i += 4) { total++; if (d[i] < 128) dark++; }
    return { w: c.width, h: c.height, cssW: c.clientWidth, ratio: total ? dark / total : 0 };
  }, id);
}

async function checkCanvas(page, where, id, label) {
  const s = await canvasStats(page, id);
  if (!s) return fail(where, `${label}: canvas #${id} not in the DOM`);
  if (s.w < 50) return fail(where, `${label}: canvas never sized (${s.w}px)`);
  // The QR itself is always square. A handmade SeedQR canvas is deliberately
  // TALLER than wide: it carries the hand-written label band on the same
  // textured surface, so the card reads as one sheet of paper rather than a
  // canvas sitting inside a differently-textured card. Anything wider than tall,
  // or a band bigger than the symbol, is still a bug.
  const band = s.h - s.w;
  if (band < 0) fail(where, `${label}: canvas wider than tall (${s.w}x${s.h})`);
  else if (band > s.w * 0.3) {
    fail(where, `${label}: label band implausibly large (${band}px on a ${s.w}px symbol)`);
  }
  if (s.ratio < DARK_MIN || s.ratio > DARK_MAX) {
    fail(where, `${label}: does not look like a QR (dark ratio ${s.ratio.toFixed(3)})`);
  }
  return s;
}

/* ---------- the scan-it-back step, with a fake camera ---------------------- *
 *
 * The one part of the site with no other automated coverage: the camera path is
 * the only place where getUserMedia, k_quirc, the UR fountain decoder and the
 * signature verifier all run together, and it is exactly the part a reviewer
 * cannot check by reading.
 *
 * The camera is replaced by a canvas MediaStream, driven from inside the page
 * by the SAME WASM encoder the transaction QRs use. So the test plays a real
 * animated ur:crypto-psbt of a real signed PSBT at the real 5 fps, and every
 * link after getUserMedia (video element, downscale, grayscale conversion,
 * k_quirc, cUR's fountain decoder, the PSBT parser, secp256k1) is the shipping
 * code.
 *
 * A fake video DEVICE (--use-file-for-fake-video-capture with a Y4M) was the
 * other option. It buys one extra link of realism (Chromium's capture pipeline)
 * and costs a 20 MB generated file and a browser-flag dependency; the canvas
 * stream tests everything the site actually owns.
 *
 * Three cases, because a checker that cannot say no is decoration:
 *   signed            -> "signed and verified"
 *   unsigned          -> "not signed yet"
 *   a different tx    -> "that is a different transaction"
 */
const SCAN_CASES = [
  // Valid AND byte-identical to the build's own signature: the nonce check's
  // reassurance must show, not just the verdict.
  ['signed', /signed and verified.*exact match/i],
  ['unsigned', /not signed yet/i],
  ['different transaction', /different transaction/i],
  // Valid, but made with another nonce: the nonce check's alarm.
  ['different nonce', /signature mismatch/i],
];

/* Playing one PSBT into the fake camera as a live UR fountain. Installed on the
   page rather than passed frame by frame, so the animation runs at the device's
   real 5 fps and the scanner sees genuine timing. */
function playIntoFakeCamera(page, b64) {
  return page.evaluate(async (psbtB64) => {
    const ssqr = await import('./ssqr.js');
    await ssqr.ready();
    const bin = atob(psbtB64);
    const psbt = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) psbt[i] = bin.charCodeAt(i);

    clearInterval(window.__scanTimer);
    const enc = new ssqr.UrPsbtEncoder(psbt, 80);
    const canvas = window.__fakeCam;
    const g = canvas.getContext('2d');
    window.__scanTimer = setInterval(() => {
      const frame = ssqr.qrEncode(enc.next().toUpperCase());
      const quiet = 4;
      const scale = Math.floor(Math.min(canvas.width, canvas.height)
        / (frame.m + quiet * 2));
      const size = (frame.m + quiet * 2) * scale;
      const ox = ((canvas.width - size) >> 1) + quiet * scale;
      const oy = ((canvas.height - size) >> 1) + quiet * scale;
      g.fillStyle = '#fff';
      g.fillRect(0, 0, canvas.width, canvas.height);
      g.fillStyle = '#000';
      for (let r = 0; r < frame.m; r++) {
        for (let c = 0; c < frame.m; c++) {
          const i = r * frame.m + c;
          if ((frame.bits[i >> 3] >> (7 - (i & 7))) & 1) {
            g.fillRect(ox + c * scale, oy + r * scale, scale, scale);
          }
        }
      }
    }, 200);
  }, b64);
}

/* A 2-of-3 completed one cosigner at a time, which is how it actually happens:
 * each scan carries only the signature the device just made, so the page has to
 * accumulate them the way a coordinator combines PSBTs. Judged per scan, this
 * transaction can never reach "complete", which is the whole thing a multisig
 * demo exists to show.
 *
 * Also checks that re-reading the SAME cosigner is recognised rather than
 * counted twice; at a demo table that is the first thing anyone tries when the
 * numbers do not move. */
async function runMultisigScanCheck(browser, ctx, cases) {
  const where = 'scan';
  const alice = cases.find((c) => /2of3_p2wsh.* one of 2$/.test(c.label));
  const both = cases.find((c) => /2of3_p2wsh.* signed$/.test(c.label));
  if (!alice || !both) {
    fail(where, 'reference.json has no partial + complete 2-of-3 pair');
    return;
  }
  const scenarioId = alice.label.split(' ')[0];

  const page = await ctx.newPage();
  page.on('pageerror', (e) => fail(where, `multisig: pageerror: ${e.message}`));
  await page.goto(`${BASE}?tx=${scenarioId}&do=sign`, { waitUntil: 'networkidle' });
  await page.waitForFunction(() => document.getElementById('qr-canvas').width > 50,
    { timeout: 8000 }).catch(() => fail(where, 'multisig: page never rendered'));

  const scan = async (b64) => {
    await playIntoFakeCamera(page, b64);
    await page.click('#scan-again').catch(async () => { await page.click('#scan-start'); });
    await page.waitForSelector('#scan-result:not([hidden])', { timeout: 30000 })
      .catch(() => fail(where, 'multisig: no verdict within 30s'));
    return ((await page.textContent('#scan-result').catch(() => '')) || '')
      .replace(/\s+/g, ' ').trim();
  };

  const first = await scan(alice.psbt_base64);
  if (!/partly signed/i.test(first)) {
    fail(where, `multisig: one cosigner should read as partly signed; got "${first.slice(0, 120)}"`);
  }
  // Feeding the identical PSBT again must not inflate the count.
  const repeat = await scan(alice.psbt_base64);
  if (!/already counted/i.test(repeat)) {
    fail(where, `multisig: re-scanning one cosigner should say so; got "${repeat.slice(0, 120)}"`);
  }
  const second = await scan(both.psbt_base64);
  if (!/signed and verified/i.test(second)) {
    fail(where, `multisig: the threshold should complete across scans; got "${second.slice(0, 160)}"`);
  } else {
    console.log(`  scan ${'multisig, collected'.padEnd(22)} -> ${second.split('  ')[0].slice(0, 60)}`);
  }

  await page.evaluate(() => clearInterval(window.__scanTimer));
  if (SHOT_DIR) await page.screenshot({ path: `${SHOT_DIR}/scan-multisig.png` });
  await page.close();
}

async function runScanChecks(browser) {
  const where = 'scan';
  let fixtures;
  try {
    fixtures = JSON.parse(readFileSync('tools/wasm/reference.json', 'utf8'));
  } catch (e) {
    fail(where, `tools/wasm/reference.json is missing (${e.message}); `
      + 'run `python -m tools.wasm.reference` first');
    return;
  }

  const signed = (fixtures.signing || []).find((c) => /native_segwit.* signed$/.test(c.label));
  const unsigned = (fixtures.signing || []).find((c) => /native_segwit.* unsigned$/.test(c.label));
  const otherTx = (fixtures.signing || []).find((c) => /legacy.* signed$/.test(c.label));
  const renonced = (fixtures.signing || [])
    .find((c) => /native_segwit.* different nonce$/.test(c.label));
  if (!signed || !unsigned || !otherTx || !renonced) {
    fail(where, 'reference.json is missing a native-segwit signed, unsigned, or '
      + 'different-nonce case to scan');
    return;
  }
  const scenarioId = signed.label.split(' ')[0];
  const psbts = {
    'signed': signed.psbt_base64,
    'unsigned': unsigned.psbt_base64,
    'different transaction': otherTx.psbt_base64,
    'different nonce': renonced.psbt_base64,
  };

  const ctx = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 2,
  });

  // Stand in for the camera BEFORE any page script runs. captureStream only
  // emits a frame when the canvas is painted, so the animation's own 5 fps
  // paces the stream, exactly as a real camera watching a device would.
  await ctx.addInitScript(() => {
    window.__fakeCam = document.createElement('canvas');
    window.__fakeCam.width = 640;
    window.__fakeCam.height = 480;
    const ctx2d = window.__fakeCam.getContext('2d');
    ctx2d.fillStyle = '#fff';
    ctx2d.fillRect(0, 0, 640, 480);
    navigator.mediaDevices = navigator.mediaDevices || {};
    navigator.mediaDevices.getUserMedia = async () => window.__fakeCam.captureStream(15);
  });

  for (const [label, expected] of SCAN_CASES) {
    const page = await ctx.newPage();
    page.on('pageerror', (e) => fail(where, `${label}: pageerror: ${e.message}`));

    await page.goto(`${BASE}?tx=${scenarioId}&do=sign`, { waitUntil: 'networkidle' });
    await page.waitForFunction(() => document.getElementById('qr-canvas').width > 50,
      { timeout: 8000 }).catch(() => fail(where, `${label}: page never rendered`));

    // Play the "device screen" into the fake camera: a real UR fountain over
    // the PSBT under test, one frame every 200ms.
    await playIntoFakeCamera(page, psbts[label]);

    await page.click('#scan-start');

    // Progress must actually move before the result lands; otherwise a
    // verifier that somehow got the PSBT by another route would pass this.
    await page.waitForFunction(
      () => document.querySelectorAll('#scan-cells .scan-cell.is-read').length > 0,
      { timeout: 20000 },
    ).catch(() => fail(where, `${label}: no fragment was ever marked as read`));

    await page.waitForSelector('#scan-result:not([hidden])', { timeout: 30000 })
      .catch(() => fail(where, `${label}: no verdict within 30s`));

    const verdict = ((await page.textContent('#scan-result').catch(() => '')) || '')
      .replace(/\s+/g, ' ').trim();
    if (!expected.test(verdict)) {
      fail(where, `${label}: verdict did not match ${expected}; got "${verdict.slice(0, 140)}"`);
    } else {
      console.log(`  scan ${label.padEnd(22)} -> ${verdict.split('  ')[0].slice(0, 60)}`);
    }

    await page.evaluate(() => clearInterval(window.__scanTimer));
    if (SHOT_DIR) {
      await page.screenshot({ path: `${SHOT_DIR}/scan-${label.replace(/\s+/g, '-')}.png` });
    }
    await page.close();
  }

  await runMultisigScanCheck(browser, ctx, fixtures.signing || []);
  await runFreshKeyCheck(ctx);
  await runItalianUiCheck(ctx);
  await runFreshKeyCheck(ctx, 'it');
  await ctx.close();
}

const PYTHON = process.env.PYTHON
  || (existsSync('.venv/bin/python') ? '.venv/bin/python' : 'python');

/* Sign a PSBT the way a SeedSigner does (embit's sign_with), outside the page. */
function signLikeADevice(mnemonic, b64, network, passphrase = '') {
  const code = [
    'import sys',
    'from embit.psbt import PSBT',
    'from common.keys import root_key',
    'psbt = PSBT.from_string(sys.argv[2])',
    'psbt.sign_with(root_key(sys.argv[1], sys.argv[3], sys.argv[4]))',
    'print(psbt.to_string())',
  ].join('\n');
  const out = spawnSync(PYTHON, ['-c', code, mnemonic, b64, network, passphrase],
    { encoding: 'utf8' });
  if (out.status !== 0) throw new Error(`signing failed: ${out.stderr.trim().slice(-200)}`);
  return out.stdout.trim();
}

/* The same, then input 1 re-signed with another nonce: a valid signature that is
 * not the one an honest SeedSigner makes, which is what a tampered one returns. */
function signLikeATamperedDevice(mnemonic, b64, network, sighash) {
  const signed = signLikeADevice(mnemonic, b64, network);
  const code = [
    'import sys',
    'from tools.wasm.reference import renonce',
    'print(renonce(*sys.argv[1:5]))',
  ].join('\n');
  const out = spawnSync(PYTHON, ['-c', code, signed, mnemonic, network, sighash],
    { encoding: 'utf8' });
  if (out.status !== 0) throw new Error(`re-signing failed: ${out.stderr.trim().slice(-200)}`);
  return out.stdout.trim();
}

/* The fresh-key check end to end: the page makes a key and a transaction with embit
 * in its MicroPython module, the "device" (embit under CPython) signs it, and the
 * scan must come back valid AND byte-identical to the page's own reference. Then
 * the same for taproot, picked in the page, whose no-aux nonce is the convention
 * most likely to drift. */
/* Whether the mempool.space switch shows as on when the same browser opens the check
 * again. A second page shares the first one's storage; it sends nothing out. */
async function switchOnNextVisit(ctx) {
  const page = await ctx.newPage();
  await page.route('https://mempool.space/**', (route) => route.abort());
  await page.goto(`${BASE}?do=check`, { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#step-setup:not([hidden])', { timeout: 30000 });
  const on = await page.isChecked('#fresh-mempool');
  await page.close();
  return on;
}

async function runFreshKeyCheck(ctx, locale = 'en') {
  const italian = locale === 'it';
  const where = italian ? 'fresh-it' : 'fresh';
  const txTitle = italian ? 'Scansiona la transazione di prova' : 'Scan the test transaction';
  const demoTitle = italian ? 'Scansiona la transazione' : 'Scan the transaction';
  const exact = italian ? /firmata e verificata.*corrispondenza esatta/i : /signed and verified.*exact match/i;
  const mismatch = italian ? /firma non corrispondente/i : /signature mismatch/i;
  const page = await ctx.newPage();
  page.on('pageerror', (e) => fail(where, `pageerror: ${e.message}`));
  // The block height and fee rates come from mempool.space when the switch is on.
  // Answer for them here, so the test needs no network and can tell live values from
  // the page's own.
  const LIVE_TIP = 978123;
  const LIVE_FEES = { fastestFee: 1.505, halfHourFee: 0.813, hourFee: 0.342,
                      economyFee: 0.2, minimumFee: 0.1 };
  const LIVE_RATES = [1505, 813, 342];          // msat/vB, the tiers a session can take
  let mempoolRequests = 0;
  await page.route('https://mempool.space/**', (route) => {
    mempoolRequests++;
    const fees = route.request().url().endsWith('/v1/fees/precise');
    route.fulfill({ status: 200, contentType: fees ? 'application/json' : 'text/plain',
      headers: { 'access-control-allow-origin': '*' },
      body: fees ? JSON.stringify(LIVE_FEES) : String(LIVE_TIP) });
  });
  await page.goto(`${BASE}?do=check&lang=${locale}`, { waitUntil: 'networkidle' });

  // Off by default: the first key uses the page's own estimate and fee rate, and no
  // request goes out. The switch sits in plain view, not under More options; turning
  // it on makes a new key with the live height and one of the live fee rates.
  {
    await page.waitForFunction(() => window.__freshSession && window.__freshSession(),
      null, { timeout: 30000 }).catch(() => fail(where, 'no first key within 30s'));
    const first = await page.evaluate(() => window.__freshSession());
    if (mempoolRequests !== 0) fail(where, 'mempool.space was asked with the switch off');
    if (first && (first.live_fees || first.tip_height === LIVE_TIP)) {
      fail(where, 'the first key used live values with the switch off');
    }
    if (await page.isChecked('#fresh-mempool')) fail(where, 'the mempool.space switch starts on');
    if (!(await page.isVisible('#fresh-mempool'))) fail(where, 'the mempool.space switch is hidden');
    await page.check('#fresh-mempool');
    await page.waitForFunction((tip) => window.__freshSession().tip_height === tip, LIVE_TIP,
      { timeout: 30000 }).catch(() => fail(where, 'turning mempool.space on'));
    const live = await page.evaluate(() => window.__freshSession());
    if (!live.live_fees || !(LIVE_RATES.includes(live.fee_rate)
                             || (live.fee_rate >= 100 && live.fee_rate <= 342))) {
      fail(where, `live fee rate ${live.fee_rate} is not one of mempool.space's`);
    }
    if (!(await switchOnNextVisit(ctx))) fail(where, 'the browser forgot the switch was on');
  }

  for (const [sig, type, label] of [['Single sig', 'P2WPKH', 'Native SegWit'],
    ['Single sig', 'P2TR', 'Taproot'], ['Multisig', 'P2WSH', 'Native SegWit']]) {
    if (sig === 'Multisig') {
      await page.click(`#fresh-sig-seg button:has-text("${sig}")`);
    } else if (type !== 'P2WPKH') {
      await page.click(`#fresh-seg button:has-text("${label}")`);
    }
    const ready = await page.waitForFunction((want) => {
      const s = window.__freshSession && window.__freshSession();
      return s && s.script_type === want
        && !document.querySelector('#qr-stage .qr-card').classList.contains('regenerating');
    }, type, { timeout: 30000 }).then(() => true).catch(() => false);
    if (!ready) { fail(where, `${label}: no fresh key within 30s`); continue; }

    if (await page.isHidden('#view-sign')) fail(where, 'the check did not open the signing view');
    if (!(await page.isHidden('#open-picker'))) fail(where, '"Change" shows in the check');
    if (!(await page.isVisible('#check-intro'))) fail(where, 'the check has no intro');
    const checkTx = (await page.textContent('#tx-title')).trim();
    if (checkTx !== txTitle) fail(where, `step 2 reads "${checkTx}"`);
    // The settings are step 1 of their own, so the transaction is step 2
    const nums = await page.evaluate(() => ['step-setup', 'step-tx'].map((id) =>
      document.querySelector(`#${id} .step-num`).textContent));
    if (nums.join() !== '1,2') fail(where, `setup and transaction steps numbered ${nums}`);
    // Step 2 offers a new test in place of a title above the QR
    if (!(await page.isVisible('#step-tx #fresh-new'))) fail(where, 'step 2 has no new-test button');
    if (await page.isVisible('#scenario-title')) fail(where, 'the check shows a title above its QR');
    await page.waitForFunction(() => document.getElementById('qr-canvas').width > 50
      && document.getElementById('seed-canvas').width > 50, { timeout: 8000 })
      .catch(() => fail(where, `${label}: transaction or seed QR never rendered`));

    const session = await page.evaluate(() => window.__freshSession());
    if (session.tip_height !== LIVE_TIP) {
      fail(where, `${label}: block height ${session.tip_height}, not mempool.space's ${LIVE_TIP}`);
    }
    // Multisig: the test wallet's descriptor is offered wherever the device asks for
    // it, at a change screen, so only when there is change.
    if (session.sig_type === 'multisig') {
      const shown = await page.isVisible('#step-descriptor');
      if (shown !== session.needs_descriptor) {
        fail(where, `multisig: descriptor step shown=${shown}, needed=${session.needs_descriptor}`);
      }
      if (session.needs_descriptor) {
        await checkCanvas(page, where, 'descriptor-canvas', 'test wallet descriptor');
        const title = (await page.textContent('#descriptor-title')).trim();
        if (title !== (italian ? 'Carica il descrittore del wallet di prova' : 'Load the test wallet descriptor')) fail(where, `step 3 reads "${title}"`);
      }
    }
    let signed;
    try {
      signed = signLikeADevice(session.mnemonic, session.psbt_base64, session.network);
    } catch (e) {
      fail(where, `${label}: ${e.message}`);
      continue;
    }
    await playIntoFakeCamera(page, signed);
    await page.click('#scan-start');
    await page.waitForSelector('#scan-result:not([hidden])', { timeout: 30000 })
      .catch(() => fail(where, `${label}: no verdict within 30s`));
    const verdict = ((await page.textContent('#scan-result').catch(() => '')) || '')
      .replace(/\s+/g, ' ').trim();
    if (italian && (!verdict.includes('Firmata con la tua chiave di prova.') || /your test key/i.test(verdict))) {
      fail(where, `${label}: fresh test key label is not fully localized`);
    }
    if (!exact.test(verdict)) {
      fail(where, `${label}: expected an exact match; got "${verdict.slice(0, 140)}"`);
    } else {
      console.log(`  fresh ${label.padEnd(15)} -> ${verdict.slice(0, 60)}`);
    }
    // One row per input inside the green box, every one a match, and the reminder
    // that a pass is not proof.
    const rows = await page.locator('.nonce-check .sig-same').count();
    if (rows !== session.summary.num_inputs) {
      fail(where, `${label}: ${rows} matching rows for ${session.summary.num_inputs} inputs`);
    }
    if (!(italian ? /non è una prova assoluta/ : /not proof/).test(verdict)) fail(where, `${label}: the pass has no "not proof" note`);
    // The full signatures, one r and s pair per input, behind a toggle
    await page.click('.nonce-check .sig-full summary').catch(() => {});
    const full = await page.locator('.nonce-check .sig-full-hex').allTextContents();
    if (full.length !== session.summary.num_inputs
        || !full.every((t) => /^r[0-9a-f]{64}s[0-9a-f]{64}$/.test(t.replace(/\s+/g, '')))) {
      fail(where, `${label}: ${full.length} full signatures for ${session.summary.num_inputs} inputs`);
    }
    await page.evaluate(() => clearInterval(window.__scanTimer));
    if (SHOT_DIR) {
      await page.screenshot({ path: `${SHOT_DIR}/fresh-${locale}-${type}.png`, fullPage: true });
    }
  }

  // Turning mempool.space off again makes a new key with the page's own estimate, and
  // no request goes out for it.
  {
    const before = await page.evaluate(() => window.__freshSession().id);
    const requests = mempoolRequests;
    await page.uncheck('#fresh-mempool');
    await page.waitForFunction((b) => window.__freshSession().id !== b, before,
      { timeout: 30000 }).catch(() => fail(where, 'turning mempool.space off made no new key'));
    const session = await page.evaluate(() => window.__freshSession());
    if (mempoolRequests !== requests) fail(where, 'mempool.space was asked with the switch off');
    if (session.tip_height === LIVE_TIP || session.live_fees) {
      fail(where, 'the key made with the switch off used live values');
    }
    if (await switchOnNextVisit(ctx)) fail(where, 'the browser forgot the switch was off');
  }

  // More options: each setting fixed there shapes the next key, a bad amount is
  // refused in place, and Random hands a setting back to chance.
  {
    const newKeyAfter = async (action, what) => {
      const before = await page.evaluate(() => window.__freshSession().id);
      await action();
      await page.waitForFunction((b) => window.__freshSession().id !== b, before,
        { timeout: 30000 }).catch(() => fail(where, `${what} made no new key`));
      return page.evaluate(() => window.__freshSession());
    };
    await page.click('.fresh-options summary');
    await newKeyAfter(() => page.selectOption('#fresh-opt-inputs', { value: '1' }), 'Inputs');
    await newKeyAfter(() => page.selectOption('#fresh-opt-recipients', { value: '1' }), 'Recipients');
    await newKeyAfter(() => page.selectOption('#fresh-opt-change', { value: '1' }), 'Change');
    await newKeyAfter(() => page.selectOption('#fresh-opt-index_range', { value: '2' }), 'Address index');
    const session = await newKeyAfter(async () => {
      await page.fill('#fresh-opt-amount', '0.5');
      await page.press('#fresh-opt-amount', 'Enter');
      await page.locator('#fresh-opt-amount').blur();
    }, 'Amount sent');
    const external = session.summary.outputs.filter((o) => o.kind === 'external');
    const sent = external.reduce((t, o) => t + o.value, 0);
    if (session.summary.num_inputs !== 2 || external.length !== 2 || sent !== 50000000
        || !session.full_spend || external.length !== session.summary.outputs.length) {
      fail(where, `More options not applied: ${session.summary.num_inputs} inputs, `
        + `${external.length} recipients, ${sent} sats sent, full spend ${session.full_spend}`);
    } else {
      console.log('  fresh More options    -> 2 inputs, 2 recipients, 0.5 BTC, no change');
    }
    // A typed fee rate is the rate the transaction pays, to the msat/vB
    const rated = await newKeyAfter(async () => {
      await page.fill('#fresh-opt-fee_rate', '2.5');
      await page.locator('#fresh-opt-fee_rate').blur();
    }, 'Fee rate');
    if (rated.fee_rate !== 2500) fail(where, `fee rate 2.5 sat/vB came out as ${rated.fee_rate} msat/vB`);
    await page.fill('#fresh-opt-fee_rate', '0.05');
    await page.locator('#fresh-opt-fee_rate').blur();
    await page.waitForTimeout(300);
    if (!(await page.isVisible('#fresh-opt-fee_rate ~ .fresh-amount-error'))) {
      fail(where, 'a fee rate under 0.1 sat/vB shows no error');
    }
    await page.fill('#fresh-opt-fee_rate', '');
    await newKeyAfter(() => page.locator('#fresh-opt-fee_rate').blur(), 'Clearing the fee rate');
    const id = (await page.evaluate(() => window.__freshSession())).id;
    await page.fill('#fresh-opt-amount', '0.00001');
    await page.locator('#fresh-opt-amount').blur();
    await page.waitForTimeout(300);
    if (!(await page.isVisible('#fresh-opt-amount ~ .fresh-amount-error'))) {
      fail(where, 'a too-small amount shows no error');
    }
    if ((await page.evaluate(() => window.__freshSession().id)) !== id) {
      fail(where, 'a too-small amount made a new key');
    }
    await page.fill('#fresh-opt-amount', '');
    await newKeyAfter(() => page.locator('#fresh-opt-amount').blur(), 'Clearing the amount');

    // A passphrase: step 2 says to type it on the device, the words table shows both
    // fingerprints, and a device that adds it signs to an exact match.
    const PASS = 'Test "pass" phrase ~1';
    const withPass = await newKeyAfter(async () => {
      await page.fill('#fresh-opt-passphrase', PASS);
      await page.locator('#fresh-opt-passphrase').blur();
    }, 'Passphrase');
    const seedHint = (await page.textContent('#seed-hint')) || '';
    const words = (await page.textContent('#seed-words')) || '';
    if (withPass.passphrase !== PASS || !seedHint.includes(`“${PASS}”`)
        || !seedHint.includes('BIP-39 Passphrase')
        || withPass.base_fingerprint === withPass.master_fingerprint
        || !words.includes(withPass.base_fingerprint)
        || !words.includes(withPass.master_fingerprint)) {
      fail(where, 'passphrase: not in the session, the step 2 hint, or the fingerprints');
    } else {
      let signed = null;
      try {
        signed = signLikeADevice(withPass.mnemonic, withPass.psbt_base64, withPass.network, PASS);
      } catch (e) {
        fail(where, `passphrase: ${e.message}`);
      }
      if (signed) {
        await playIntoFakeCamera(page, signed);
        await page.click('#scan-start');
        await page.waitForSelector('#scan-result:not([hidden])', { timeout: 30000 })
          .catch(() => fail(where, 'passphrase: no verdict within 30s'));
        const verdict = ((await page.textContent('#scan-result').catch(() => '')) || '')
          .replace(/\s+/g, ' ').trim();
        if (!exact.test(verdict)) {
          fail(where, `passphrase: expected an exact match; got "${verdict.slice(0, 120)}"`);
        } else {
          console.log('  fresh passphrase      -> exact match');
        }
        await page.evaluate(() => clearInterval(window.__scanTimer));
      }
    }
    if (!(await page.isVisible('.fresh-options[open]'))) await page.click('.fresh-options summary');
    await page.fill('#fresh-opt-passphrase', 'café');
    await page.locator('#fresh-opt-passphrase').blur();
    await page.waitForTimeout(300);
    if (!(await page.locator('#fresh-opt-passphrase + .fresh-amount-error').isVisible())) {
      fail(where, 'a passphrase the device cannot type shows no error');
    }
    await page.fill('#fresh-opt-passphrase', '');
    await newKeyAfter(() => page.locator('#fresh-opt-passphrase').blur(), 'Clearing the passphrase');
    for (const key of ['inputs', 'recipients', 'change', 'index_range']) {
      await newKeyAfter(() => page.selectOption(`#fresh-opt-${key}`, { value: '' }), `Random ${key}`);
    }
  }

  // A tampered device: a new key, input 1 re-signed with another nonce. The alarm
  // must list that input as different and the others as matching.
  {
    const before = await page.evaluate(() => window.__freshSession().id);
    await page.click('#fresh-new');
    await page.waitForFunction((b) => window.__freshSession().id !== b, before,
      { timeout: 30000 }).catch(() => fail(where, 'the new test button made no new test'));
    await page.waitForTimeout(500);
    const session = await page.evaluate(() => window.__freshSession());
    let tampered = null;
    try {
      tampered = signLikeATamperedDevice(session.mnemonic, session.psbt_base64,
        session.network, session.verify.inputs[0].sighash);
    } catch (e) {
      fail(where, `tampered: ${e.message}`);
    }
    if (tampered) {
      await playIntoFakeCamera(page, tampered);
      await page.click('#scan-start');
      await page.waitForSelector('#scan-result:not([hidden])', { timeout: 30000 })
        .catch(() => fail(where, 'tampered: no verdict within 30s'));
      const verdict = ((await page.textContent('#scan-result').catch(() => '')) || '')
        .replace(/\s+/g, ' ').trim();
      const differ = await page.locator('.sig-alarm .sig-differ').count();
      // A differing signature shows in full next to the expected one
      const pairs = await page.locator('.sig-alarm .sig-full-hex').count();
      if (pairs !== session.summary.num_inputs + 1) {
        fail(where, `tampered: ${pairs} full signatures, expected ${session.summary.num_inputs + 1}`);
      }
      const same = await page.locator('.sig-alarm .sig-same').count();
      if (!mismatch.test(verdict) || differ !== 1
          || same !== session.summary.num_inputs - 1) {
        fail(where, `tampered: expected 1 different and the rest matching; got ${differ} `
          + `different, ${same} matching, "${verdict.slice(0, 120)}"`);
      } else {
        console.log(`  fresh tampered        -> ${verdict.slice(0, 60)}`);
      }
      await page.evaluate(() => clearInterval(window.__scanTimer));
      if (SHOT_DIR) await page.screenshot({ path: `${SHOT_DIR}/fresh-${locale}-tampered.png`, fullPage: true });
    }
  }

  // Leaving the check puts the demo transaction back.
  const checkTitle = (await page.textContent('#scenario-title')) || '';
  await page.click('#home');
  await page.click('[data-goto="sign"]');
  await page.waitForTimeout(500);
  const title = (await page.textContent('#scenario-title')) || '';
  if (title === checkTitle) fail(where, 'the demo signing view still shows the test transaction');
  if (await page.isVisible('#fresh-new')) fail(where, 'the new-test button shows on the demo');
  // The check's words must not leak into the demo either.
  if (await page.isVisible('#check-intro')) fail(where, 'the check intro shows on the demo');
  const demoTx = (await page.textContent('#tx-title')).trim();
  if (demoTx !== demoTitle) fail(where, `demo step 1 reads "${demoTx}"`);
  if (await page.isVisible('#step-setup')) fail(where, 'the check setup step shows on the demo');
  const demoNum = await page.textContent('#step-tx .step-num');
  if (demoNum !== '1') fail(where, `the demo transaction step is numbered ${demoNum}`);
  if (await page.isHidden('#open-picker')) fail(where, '"Change" did not come back after the check');
  await page.close();
}

// Exercise language switching, persistence and translated demo views at phone size.
async function runItalianUiCheck(ctx) {
  const where = 'locale-it';
  const page = await ctx.newPage();
  page.on('pageerror', e => fail(where, e.message));
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.selectOption('#site-language', 'it');
  await page.waitForFunction(() => document.documentElement.lang === 'it');
  if (!(await page.textContent('.view-intro-warn')).includes('Non usare mai con bitcoin reali')) {
    fail(where, 'Italian safety warning is missing');
  }
  await page.goto(BASE, { waitUntil: 'networkidle' });
  if (await page.getAttribute('html', 'lang') !== 'it') fail(where, 'locale not persisted');
  const views = [
    ['sign', '#tx-title', 'Scansiona la transazione'],
    ['seed', '#view-seed .view-title', 'Carica una seed'],
    ['verify', '#view-verify .view-title', 'Verifica un indirizzo'],
    ['message', '#view-message .view-title', 'Firma un messaggio'],
  ];
  for (const [mode, selector, expected] of views) {
    await page.click('[data-goto="' + mode + '"]');
    await page.waitForSelector(selector, { state: 'visible' });
    if ((await page.textContent(selector)).trim() !== expected) {
      fail(where, mode + ': incorrect Italian heading');
    }
    await page.click('#home');
    await page.waitForSelector('#site-language', { state: 'visible' });
  }
  // Representative advanced scenarios: dynamic amounts, descriptor notation and notes.
  for (const [id, title, fragment] of [
    ['test-995-legacy-fee-lie', 'Importo', 'satoshi'],
    ['test-1087-receive-branch-slot', 'Chiave del cofirmatario', '/<0;1>/*'],
    ['test-1088-change-no-xpubs', 'Resto senza xpub globali', 'Unverified Change'],
  ]) {
    await page.goto(`${BASE}?tx=${id}&do=sign&lang=it`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#test-banner', { state: 'visible' });
    const heading = await page.textContent('#scenario-title');
    const banner = await page.textContent('#test-banner');
    if (!heading.includes(title) || !banner.includes(fragment)) fail(where, id + ': missing Italian advanced text');
    if (/\{\w+\}/.test(banner) || banner.includes('Alcuni dettagli tecnici sono ancora in inglese')) {
      fail(where, id + ': incomplete advanced translation');
    }
    if (id === 'test-1087-receive-branch-slot') {
      if (!(await page.textContent('#descriptor-hint')).includes('Falsificato')) fail(where, id + ': descriptor note not translated');
    }
  }
  console.log('  Italian advanced UI: amounts, descriptor notation and notes checked');
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.selectOption('#site-language', 'en');
  await page.waitForFunction(() => document.documentElement.lang === 'en');
  await page.goto(BASE, { waitUntil: 'networkidle' });
  if (await page.getAttribute('html', 'lang') !== 'en') fail(where, 'English not restored');
  console.log('  Italian UI: switching, persistence and demo headings checked');
  await page.close();
}

// Lets you smoke-test a custom domain before local DNS has caught up, e.g.
//   SMOKE_HOST_RULES='MAP testqrs.com 185.199.108.153' node tools/smoke_site.mjs https://testqrs.com/
const hostRules = process.env.SMOKE_HOST_RULES;
const browser = await chromium.launch(
  hostRules ? { args: [`--host-resolver-rules=${hostRules}`] } : {},
);

for (const [name, viewport, dpr] of VIEWPORTS) {
  const ctx = await browser.newContext({ viewport, deviceScaleFactor: dpr });
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') fail(name, `console: ${m.text()}`); });
  page.on('pageerror', (e) => fail(name, `pageerror: ${e.message}`));

  // Optional controls live in collapsed <details>; open them all so the control
  // assertions can reach them.
  const openAll = async () => {
    await page.evaluate(() => document.querySelectorAll('details')
      .forEach((d) => { d.open = true; }));
    await page.waitForTimeout(150);
  };

  await page.goto(BASE, { waitUntil: 'networkidle' });

  // No interstitial by design: the warning lives in the sticky banner and the
  // landing paragraph, both of which stay on screen.
  if (await page.locator('#gate').count()) fail(name, 'a disclaimer dialog is back');
  const warnText = (await page.textContent('.view-intro-warn')).toLowerCase();
  for (const phrase of ['fake', 'demo keys', 'never use', 'real bitcoin']) {
    if (!warnText.includes(phrase)) fail(name, `landing warning is missing "${phrase}"`);
  }
  for (const sel of ['#fs', '#picker']) {
    if (await page.isVisible(sel).catch(() => false)) {
      fail(name, `${sel} is visible but should be hidden`);
    }
  }

  // --- landing page ---------------------------------------------------------
  if (await page.isHidden('#view-home')) fail(name, 'landing page not shown on load');
  const activities = await page.locator('.activity').count();
  console.log(`  landing lists ${activities} activities`);
  if (activities < 4) fail(name, `expected 4 activities, found ${activities}`);
  const lead = (await page.textContent('.activity-lead')).trim();
  if (!/sign a transaction/i.test(lead)) {
    fail(name, `landing should lead with signing, leads with "${lead}"`);
  }
  if (!(await page.isVisible('.banner-logo'))) fail(name, 'banner logo missing');
  // Two labeled groups: the four demo activities, then the device check on its own.
  const groups = await page.$$eval('.landing-group', (els) => els.map((g) => ({
    title: g.querySelector('.landing-group-title')?.textContent.trim() || '',
    gotos: Array.from(g.querySelectorAll('[data-goto]'), (b) => b.dataset.goto),
  })));
  const demo = groups.find((g) => /^demo$/i.test(g.title));
  const testing = groups.find((g) => /testing/i.test(g.title));
  if (!demo || demo.gotos.join() !== 'sign,seed,verify,message') {
    fail(name, `Demo group should hold the four activities, has ${JSON.stringify(demo)}`);
  }
  if (!testing || testing.gotos.join() !== 'check') {
    fail(name, `testing group should hold the check only, has ${JSON.stringify(testing)}`);
  }

  await page.click('[data-goto="sign"]');
  await page.waitForTimeout(600);
  if (await page.isHidden('#view-sign')) fail(name, 'sign view did not open');
  await page.waitForFunction(() => document.getElementById('qr-canvas').width > 50,
    { timeout: 5000 }).catch(() => fail(name, 'transaction canvas never sized'));

  // The QR must be the first thing, with the knobs tucked away.
  for (const sel of ['#format-seg', '#density-seg', '#fps-slider']) {
    if (await page.isVisible(sel)) fail(name, `${sel} should start collapsed`);
  }
  const tx = await checkCanvas(page, name, 'qr-canvas', 'transaction');
  await openAll();
  const title = (await page.textContent('#scenario-title')).trim();
  console.log(`${name}: ${tx.w}px device / ${tx.cssW}px css `
    + `(${((tx.cssW / viewport.width) * 100).toFixed(0)}% of viewport), `
    + `dark ${(tx.ratio * 100).toFixed(1)}%`);
  console.log(`  ${title} | ${(await page.textContent('#qr-progress')).trim()}`);

  // --- signing path: one scrolling page, no next-step buttons ---------------
  if (await page.locator('.cta').count()) fail(name, 'a next-step CTA is back');
  if (await page.isHidden('#step-seed')) fail(name, 'seed step should be on the page');
  await checkCanvas(page, name, 'seed-canvas', 'seed');

  // CompactSeedQR must be the default selection.
  const seedSel = await page.getAttribute('#seedqr-seg button >> nth=0', 'aria-pressed');
  const seedLabel = (await page.textContent('#seedqr-seg button >> nth=0')).trim();
  if (seedSel !== 'true' || !/compact/i.test(seedLabel)) {
    fail(name, `SeedQR default is not CompactSeedQR (first=${seedLabel}, pressed=${seedSel})`);
  }

  // Animation advances. Poll rather than sample once: the frame clock is
  // requestAnimationFrame-driven, and a single 700ms window is thin enough that
  // one throttled rAF (or a slow getImageData just before it) reads as a
  // failure when playback is fine.
  const before = await page.textContent('#qr-progress');
  await page.waitForFunction(
    (prev) => document.getElementById('qr-progress').textContent !== prev,
    before, { timeout: 4000 },
  ).catch(() => fail(name, `animation did not advance within 4s (stuck at ${before})`));
  await page.click('#playpause');
  const paused = await page.textContent('#qr-progress');
  await page.waitForTimeout(500);
  if ((await page.textContent('#qr-progress')) !== paused) fail(name, 'pause did not stop playback');

  // Once a UR animation reaches the fountain parts it must STAY there: a real
  // encoder never returns to the pure prefix.
  //
  // Rewind to frame 0 first: by this point free playback has already run past
  // the pure parts, and stepping from wherever it landed sees no pure frames at
  // all, which makes the assertion below pass without testing anything.
  // Re-selecting a density reloads the payload, which resets to frame 0 and
  // leaves playback paused.
  await page.click('#density-seg button >> nth=1');
  await page.waitForTimeout(400);

  const seen = [];
  for (let i = 0; i < 45; i++) {
    seen.push((await page.textContent('#qr-progress')).trim());
    await page.click('#step-frame');
  }
  const pureHits = seen.filter((s) => /^Part \d+ of/.test(s));
  const uniquePure = new Set(pureHits);
  if (pureHits.length === 0) {
    fail(name, 'stepped 45 frames from the start without seeing one pure part; '
      + 'the fountain assertion would be vacuous');
  } else if (pureHits.length !== uniquePure.size) {
    fail(name, 'animation looped back to the pure fragments '
      + `(${pureHits.length} pure frames, only ${uniquePure.size} distinct)`);
  }
  if (!seen.some((s) => /mixed/.test(s))) {
    fail(name, 'never reached a fountain (mixed) part');
  }
  console.log(`  fountain: ${uniquePure.size} pure part(s), each shown once, `
    + 'then stays mixed');

  await page.click('#step-frame');
  if ((await page.textContent('#qr-progress')) === paused) fail(name, 'step-frame did not advance');
  await page.click('#playpause');

  // Fullscreen round trip.
  await page.click('#qr-expand');
  if (!(await page.isVisible('#fs'))) fail(name, 'fullscreen did not open');
  await page.waitForFunction(() => document.getElementById('fs-canvas').width > 50,
    { timeout: 3000 }).catch(() => fail(name, 'fullscreen canvas never sized'));
  await page.click('#fs-close');
  if (await page.isVisible('#fs')) fail(name, 'fullscreen did not close');

  // --- picker: friendly script-type names, and a multisig scenario ---------
  await openAll();
  await page.click('#open-picker');
  if (!(await page.isVisible('#picker'))) fail(name, 'picker did not open');
  const listed = await page.locator('.scenario-item').count();
  console.log(`  picker lists ${listed} scenarios`);
  if (listed === 0) fail(name, 'picker listed no scenarios');

  const scriptOpts = await page.locator('#filters select >> nth=2').locator('option')
    .allTextContents();
  const friendly = scriptOpts.filter((t) => /\(P2\w/.test(t) && /SegWit|Taproot|Legacy/i.test(t));
  if (friendly.length === 0) {
    fail(name, `script-type options lack human names: ${scriptOpts.join(' | ')}`);
  } else {
    console.log(`  script types read like: ${friendly[0]}`);
  }

  await page.selectOption('#filters select >> nth=2', 'P2WSH').catch(() => {});
  await page.waitForTimeout(200);
  if ((await page.locator('.scenario-item').count()) === 0) {
    fail(name, 'no P2WSH scenarios after filtering');
  } else {
    await page.locator('.scenario-item').first().click();
    await page.waitForTimeout(900);
    await openAll();
    if (await page.isHidden('#step-descriptor')) {
      fail(name, 'descriptor step missing on a multisig scenario');
    }
    await checkCanvas(page, name, 'descriptor-canvas', 'wallet descriptor');
    console.log('  multisig scenario shows the descriptor step');
  }

  // A PR #1087 test scenario presents its own forged descriptor rather than the
  // wallet's: this one ships as plain text only, with a /<0;2>/* key that has to
  // reach the page as text, not as markup.
  await page.goto(`${BASE}?tx=test-1087-branch-pair-0-2`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(900);
  await openAll();
  if (await page.isHidden('#step-descriptor')) {
    fail(name, 'forged-descriptor scenario has no descriptor step');
  } else {
    const shown = (await page.textContent('#descriptor-text')) || '';
    if (!shown.includes('/<0;2>/*')) {
      fail(name, `forged descriptor not shown verbatim: "${shown.slice(0, 80)}"`);
    }
    const hint = (await page.textContent('#descriptor-hint')) || '';
    if (!hint.startsWith('Forged')) fail(name, `forged descriptor hint reads "${hint}"`);
    const banner = (await page.textContent('#test-banner')) || '';
    if (!banner.includes('once you scan the descriptor')) {
      fail(name, 'descriptor outcome missing from the test banner');
    }
    await checkCanvas(page, name, 'descriptor-canvas', 'forged descriptor');
    console.log('  PR #1087 scenario shows its forged descriptor');
  }

  // --- the other activities, each reached from the landing page ------------
  for (const [goto, view, canvases] of [
    ['seed', '#view-seed', [['only-seed-canvas', 'standalone seed']]],
    // Only the address canvas: the descriptor step is multisig-only and the
    // default wallet is single-sig, so asserting it renders here would be
    // asserting the bug.
    ['verify', '#view-verify', [['verify-address-canvas', 'verify address']]],
    ['message', '#view-message', [['message-canvas', 'sign message'],
                                  ['message-seed-canvas', 'message seed']]],
  ]) {
    await page.click('#home');
    await page.waitForTimeout(300);
    if (await page.isHidden('#view-home')) fail(name, 'banner logo did not return home');
    await page.click(`[data-goto="${goto}"]`);
    await page.waitForTimeout(700);
    if (await page.isHidden(view)) fail(name, `${view} did not open`);
    if (!(await page.isHidden('#view-sign'))) fail(name, `signing view still visible in ${goto}`);

    // A SeedQR starts behind a closed vault and opens on demand. Scope to the
    // visible view: both seed surfaces have a .fold-open button, and the one
    // in the hidden signing view would otherwise be matched first.
    const fold = page.locator(`${view} .fold`).first();
    if (await fold.count()) {
      const isOpen = () => fold.evaluate((v) => v.classList.contains('is-open'));
      if (await isOpen()) fail(name, `${goto}: sheet should start folded`);
      // Tapping the PAPER itself must unfold it, not just the button.
      await page.click(`${view} .fold-stage`, { position: { x: 60, y: 40 } });
      await page.waitForTimeout(1100);
      if (!(await isOpen())) fail(name, `${goto}: tapping the sheet did not unfold it`);
      // The card is permanently hidden (the stand-in faces are what's shown),
      // so the fold-back gesture lands on the stage.
      await page.click(`${view} .fold-stage`, { position: { x: 60, y: 40 } });
      await page.waitForTimeout(700);
      if (await isOpen()) fail(name, `${goto}: tapping the sheet did not re-fold it`);

      await page.click(`${view} .fold-open`);
      await page.waitForTimeout(1100);
      if (!(await isOpen())) fail(name, `${goto}: the unfold button did not work`);

      // Tapping the revealed sheet folds it away again. The gesture lands on the
      // stage, not the card: the card is permanently visibility:hidden (the
      // stand-in faces are what's on screen), and hidden elements take no
      // pointer events. This also guards the opposite bug: a toggle placed on
      // .fold would catch the very click that unfolded it and re-fold it, so the
      // sheet would never appear open at all.
      await page.click(`${view} .fold-stage`, { position: { x: 60, y: 40 } });
      await page.waitForTimeout(700);
      if (await isOpen()) fail(name, `${goto}: tapping the sheet did not re-fold it`);
      await page.click(`${view} .fold-open`);
      await page.waitForTimeout(800);
      if (!(await isOpen())) fail(name, `${goto}: sheet did not unfold again after re-folding`);
      console.log(`  activity "${goto}": sheet unfolds, tap-to-fold works`);
    }

    for (const [id, label] of canvases) await checkCanvas(page, name, id, label);
    console.log(`  activity "${goto}" renders`);
  }

  // --- verify-address: descriptor step is multisig-only ---------------------
  //
  // SeedSigner cannot import a single-sig wallet descriptor, so offering one
  // sends people looking for a device screen that does not exist. The address
  // is also the FIRST step, matching the device: you scan the address, and only
  // then does it need to know what to check it against.
  await page.click('#home');
  await page.waitForTimeout(250);
  await page.click('[data-goto="verify"]');
  await page.waitForTimeout(700);

  const firstVerifyStep = (await page.textContent('#view-verify .step .step-title')).trim();
  if (!/scan the address/i.test(firstVerifyStep)) {
    fail(name, `verify should start with the address, starts with "${firstVerifyStep}"`);
  }

  // Classify from the page's own catalog rather than by reading the option
  // labels. Parsing "2-of-3 · Native SegWit multisig" for a policy is guessing
  // at presentation, and the first attempt at it silently matched nothing.
  const walletOptions = await page.evaluate(async () => {
    const offered = [...document.querySelectorAll('#verify-wallet option')].map((o) => o.value);
    // Read the same public catalog as the app, without depending on its
    // module-scoped state or on translated option labels.
    const response = await fetch('data/index.json');
    if (!response.ok) throw new Error('Cannot load wallet catalog: ' + response.status);
    const index = await response.json();
    return index.wallets
      .filter((w) => offered.includes(w.name))
      .map((w) => ({ value: w.name, text: w.policy, sig: w.sig_type }));
  });
  const single = walletOptions.find((o) => o.sig === 'single-sig');
  const multi = walletOptions.find((o) => o.sig === 'multisig');

  // Step 2 exists for both policies, but is a different thing: a single-sig
  // address is derived from the seed, a multisig one only means something
  // against the wallet policy. Each must be present for its own case and absent
  // for the other; checking only one direction would pass with both shown.
  if (single) {
    await page.selectOption('#verify-wallet', single.value);
    await page.waitForTimeout(600);
    if (!(await page.isHidden('#verify-step-descriptor'))) {
      fail(name, `single-sig wallet "${single.text}" still offers a descriptor step`);
    }
    if (await page.isHidden('#verify-step-seed')) {
      fail(name, `single-sig wallet "${single.text}" is missing its seed step`);
    }
    await checkCanvas(page, name, 'verify-seed-canvas', 'verify seed');
  } else {
    fail(name, 'no single-sig wallet in the verify picker to test with');
  }
  if (multi) {
    await page.selectOption('#verify-wallet', multi.value);
    await page.waitForTimeout(700);
    if (await page.isHidden('#verify-step-descriptor')) {
      fail(name, `multisig wallet "${multi.text}" is missing its descriptor step`);
    }
    if (!(await page.isHidden('#verify-step-seed'))) {
      fail(name, `multisig wallet "${multi.text}" offers a seed step, but no single `
        + 'seed can answer for a multisig address');
    }
    await checkCanvas(page, name, 'verify-descriptor-canvas', 'verify descriptor');
  } else {
    fail(name, 'no multisig wallet in the verify picker to test with');
  }
  console.log('  verify: address first, then seed (single-sig) or descriptor (multisig)');

  // --- nothing may overflow the viewport horizontally ----------------------
  //
  // A 62-character bech32 address in a table cell whose column is `nowrap`
  // pushed the amounts off the right edge of a phone with nothing to scroll to.
  // Measuring scrollWidth is the only way to catch that class of bug: it looks
  // fine in a desktop screenshot and the failure is off-camera by definition.
  await page.click('#home');
  await page.waitForTimeout(200);
  await page.click('[data-goto="sign"]');
  await page.waitForTimeout(500);
  await openAll();
  const overflow = await page.evaluate(() => {
    const doc = document.documentElement;
    const wide = [...document.querySelectorAll('#view-sign table, #view-sign .details')]
      .filter((el) => el.scrollWidth > el.clientWidth + 1)
      .map((el) => `${el.tagName.toLowerCase()}.${el.className} `
        + `${el.scrollWidth}>${el.clientWidth}`);
    return { page: doc.scrollWidth - doc.clientWidth, wide };
  });
  if (overflow.page > 1) fail(name, `page scrolls horizontally by ${overflow.page}px`);
  if (overflow.wide.length) {
    fail(name, `content overflows its container: ${overflow.wide.join('; ')}`);
  }

  // --- the browser's Back button --------------------------------------------
  //
  // On a phone Back is the primary way out of anything, and every view change
  // used replaceState, so the history stack stayed one entry deep and Back
  // from inside the signing flow left the site entirely. That reads as a crash,
  // not as navigation.
  // The root URL must stay clean. A default transaction is preloaded so the
  // signing view opens instantly, and it used to announce itself by rewriting
  // the URL to ?tx=<default> while the landing page was still showing, so a
  // refresh landed on the signing view, and the history entry the user started
  // from no longer described the page they started on. That makes Back
  // unfixable in principle, not merely broken.
  await page.click('#home');
  await page.waitForTimeout(400);
  const homeUrl = new URL(page.url());
  if (homeUrl.search !== '') {
    fail(name, `landing page rewrote the URL to "${homeUrl.search}"; a refresh `
      + 'here would not come back to the landing page');
  }
  await page.reload({ waitUntil: 'networkidle' });
  await page.waitForTimeout(600);
  if (await page.isHidden('#view-home')) {
    fail(name, 'reloading the root did not come back to the landing page');
  }

  // Entering the signing view is what puts `tx` in the URL.
  await page.click('[data-goto="sign"]');
  await page.waitForTimeout(600);
  const deep = new URL(page.url()).searchParams.get('tx');
  if (!deep) fail(name, 'opening the signing view did not put ?tx= in the URL');

  // A deep link still has to work, and still has to be the short form.
  await page.goto(`${BASE}?tx=${deep || ''}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(700);
  if (await page.isHidden('#view-sign')) fail(name, '?tx= deep link did not open the sign view');
  if (new URL(page.url()).searchParams.get('do')) {
    fail(name, `?tx= link was rewritten to include do= (${page.url()})`);
  }

  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.waitForTimeout(500);
  await page.click('[data-goto="verify"]');
  await page.waitForTimeout(500);
  if (await page.isHidden('#view-verify')) fail(name, 'verify view did not open');
  await page.goBack();
  await page.waitForTimeout(600);
  if (await page.isHidden('#view-home')) {
    fail(name, 'Back from a view did not return to the landing page');
  }
  // Forward has to work too, or Back is just destroying state.
  await page.goForward();
  await page.waitForTimeout(600);
  if (await page.isHidden('#view-verify')) fail(name, 'Forward did not restore the view');
  console.log('  back/forward navigates between views');

  await page.click('#home');
  await page.waitForTimeout(400);
  if (await page.isHidden('#view-home')) fail(name, 'home did not return to the landing page');
  // Vaults re-lock on navigation, so the next person at the demo table starts
  // from the closed state instead of inheriting the last one's.
  const stillOpen = await page.locator('.fold.is-open').count();
  if (stillOpen) fail(name, `${stillOpen} sheet(s) stayed unfolded after navigating home`);


  if (SHOT_DIR) await page.screenshot({ path: `${SHOT_DIR}/site-${name}.png` });
  await ctx.close();
}

await runScanChecks(browser);

await browser.close();

if (problems.length) {
  console.log('\nPROBLEMS:\n - ' + problems.join('\n - '));
  process.exit(1);
}
console.log('\nPASS: no problems found.');
