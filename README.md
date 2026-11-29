# btc-datagen

A generator for **Bitcoin test data** (QR codes and PSBTs) used to exercise
scanners and signing flows such as SeedSigner's QR operations, plus a static
**demo site** that serves those QRs to a phone so someone can drive a real
SeedSigner hands-on.

Everything uses **deterministic throwaway keys**. They are insecure by design and
stored in plain text. Never put real bitcoin on anything generated here.

## Why this exists

Two jobs:

1. **Test data.** Realistic, demanding inputs that match what real wallets
   produce. The first target is **Sparrow Wallet**, because much of the user base
   drives SeedSigner from Sparrow. Sparrow has no scriptable CLI (its terminal
   mode is an interactive TUI), so instead of automating Sparrow we **replicate
   its exact QR output format**, verified against the Sparrow source. See
   [docs/knowledge/sparrow-qr-formats.md](docs/knowledge/sparrow-qr-formats.md).
2. **A demo site.** At a conference table you want to hand someone a URL, not a
   laptop, and they may only have the device in their hands for twenty seconds.
   The site is four big buttons and QRs sized to be scanned off a phone screen.

Nothing here is broadcastable. Inputs reference synthetic funding transactions
that exist on no chain; the PSBTs are structurally valid and fully signable, and
that is all they need to be.

## Layout

```
fixtures/             reusable plaintext test data (regenerate via tools/build_fixtures.py)
  test_seeds.json     named throwaway BIP39 seeds (mnemonic + fingerprint)
  test_wallets.json   wallets: descriptor, both descriptor URs, cosigners, addresses
common/
  script_types.py     the 7 script types SeedSigner supports, in one table
  keys.py             signers from mnemonics (embit)
  descriptor.py       descriptor text + ur:crypto-output / ur:crypto-account
  psbt.py             PSBT builder for every script type + output shape
  scenarios.py        the demo transaction matrix
  qr.py               Sparrow-fidelity QR rasterization + bare-matrix export
  seedqr.py           SeedQR / CompactSeedQR payload encoding
  bbqr.py             BBQR encoder (byte-for-byte replica of Sparrow's)
  fixtures.py         fixture loaders
  ur2/                vendored UR2 codec (from SeedSigner; byte-identical fountain)
generators/           standalone artifact generators (PNG/GIF into output/)
site/                 the demo site's source
  index.html app.js styles.css seedsigner-logo.svg
  ssqr.js             wrapper over the WASM module (UR codec, QR encode/decode,
                      signature verification)
  psbt.js             minimal PSBT reader + signature verification
  scan.js             camera capture -> QR decode -> UR reassembly
  freshkey.js         the random-key check's link to embit (MicroPython in WASM)
  vendor/             gitignored: built ssqr.{js,wasm} and micropython.{mjs,wasm}
site/dist/            built site; gitignored, produced by tools/build_site.py
deps/                 gitignored: everything fetch_deps.sh pins (cUR, k_quirc,
                      qrcodegen, esp-secp256k1, MicroPython, embit, mbedtls, and
                      the firmware's hash module)
tools/
  build_fixtures.py   (re)generate fixtures deterministically
  build_site.py       build the static site into site/dist/
  serve.py            local dev server (--tls for camera testing from a phone)
  verify.py           end-to-end verification of the BUILT artifacts
  smoke_site.mjs      headless-browser check of the page itself
  wasm/
    fetch_deps.sh     pull the third-party sources at pinned commits/hashes
    build.sh          Docker + pinned emsdk -> site/vendor/ssqr.{js,wasm}, then
                      build_mpy.sh
    build_mpy.sh      -> site/vendor/micropython.{mjs,wasm} (the random-key module)
    ssqr.c            the C surface the site talks to
    mpy/              its MicroPython variant, C modules, frozen manifest, and
                      freshkey.py (the session builder, run in the browser)
    reference.py      emit the reference data the round-trip test checks against
    roundtrip_test.mjs  encode -> rasterize -> decode -> reassemble -> verify
docs/knowledge/       reverse-engineering notes & format references
```

## Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install -r requirements-dev.txt   # only needed for tools/verify.py
```

`requirements-dev.txt` needs the system zbar library (`apt install libzbar0`).

The site also needs its WASM module, which requires **Docker** (a pinned emsdk
image; nothing is installed on the host):

```bash
bash tools/wasm/build.sh          # -> site/vendor/ssqr.{js,wasm}, micropython.{mjs,wasm}
```

This is not optional. Every animated transaction QR is generated in the browser
by the first module, the random-key check runs embit in the second, and
`tools/build_site.py` refuses to build without both.

## The demo site

```bash
.venv/bin/python -m tools.build_fixtures     # once, or after changing fixtures
.venv/bin/python -m tools.build_site         # both networks, ~20s
.venv/bin/python -m tools.serve 8777         # prints a LAN URL for your phone
```

Then open the printed LAN address on a phone and point a SeedSigner at it.
`--quick` skips input counts above 5 for fast UI iteration; `--network main`
builds one network only.

**To test the camera step you need `--tls`:**

```bash
.venv/bin/python -m tools.serve --tls        # https on 8443, self-signed
```

Browsers refuse `getUserMedia` on an insecure origin unless the host is
`localhost`, so a phone reaching the dev server by LAN or tailnet IP cannot open
a camera over plain http. The certificate is generated on the spot with every
one of this machine's addresses as SANs (an address missing from the SANs is
rejected outright, with no click-through offered). Chrome on Android needs one
**Advanced → Proceed**; Safari will not grant camera access to an untrusted
certificate at all, so on iOS either install the certificate or use
`adb reverse`-style port forwarding so the phone sees `localhost`. The server
prints all of this on startup.

### What the site does

Someone at a demo table may have the device in their hands for twenty seconds, so
the site is built for one glance and one tap. The landing page is a warning line
and two labeled groups of buttons. *Demo* holds the four below; *Testing and
verification* holds *Check my SeedSigner*, a different job (vetting a device, see
below).

- **Sign a transaction**: the main event. One scrolling page: *Scan the
  transaction* (QR first, right under the banner), then *Load the seed*, then for
  multisig *Load the wallet descriptor*. Numbered headings and hard dividers mark
  the sections; there are no next-step buttons, because those were only
  re-implementing the scrollbar.
- **Load a seed**: the SeedQRs on their own, CompactSeedQR by default.
- **Verify an address**: a descriptor plus an address to check against it.
- **Sign a message**: `signmessage {path} ascii:{message}`.

Every optional control (format, density, speed, pause, UR type) is folded into a
collapsed *QR options* disclosure. The defaults are what a demo wants; the knobs
are there for when something won't scan.

The wallet-descriptor step belongs to **signing**, not address verification, and
the distinction is easy to get wrong: during signing the device verifies its own
change **on board**: it needs the wallet policy to recognise a change output,
and you never scan an address at it. *Verify Address* is a separate device tool,
so it gets a separate view.

The banner doubles as the site title; tapping the SeedSigner logo returns to the
landing page.

### Playback defaults

Sparrow's **"Normal" is the higher-density option** (more data per frame); "Low"
packs less in and is easier to scan. Density is sticky per format:

| | Default |
|---|---|
| Format | UR (`ur:crypto-psbt`) |
| UR density | Normal (400-byte fragments) |
| BBQR density | Low (1000-char parts; BBQR Normal lands around v27, too dense to default to) |
| Frame rate | 5 fps, adjustable 0.5–10 |
| SeedQR type | CompactSeedQR |

### UR animations are a real fountain, generated in the browser

The BC-UR multi-part encoder is **rateless**. The first `seq_len` parts are the
*pure* fragments (sequence numbers 1..N, plain slices of the message).
Everything after that is a *mixed* part: an XOR of a pseudorandomly chosen
fragment subset, numbered N+1, N+2, … forever. Sparrow just keeps calling
`nextPart()`, so a real animation runs 1..N and then **stays in fountain mode
indefinitely; it never returns to part 1**.

No finite list of frames can be that, which is why the browser runs the encoder
itself: **cUR compiled to WASM**, the same codec the ESP32 firmware runs, so the
frames are byte-identical to a device's rather than merely equivalent. The site
ships the base64 PSBT and a fragment size; `UrFountain` in `site/app.js` pulls
parts on demand and the frame counter distinguishes `Part 3 of 7` from
`Fountain part 91 (mixed)`. Nothing ever repeats.

It is also much smaller: the 100-input stress case went from ~296 KB of
pre-rendered matrices to a ~53 KB PSBT.

BBQR has no fountain coding (it really is a fixed set of slices that a sender
loops), so BBQR frames are still pre-rendered by Python, and that case wraps
normally.

The trade is that there is now a second QR encoder (Nayuki's qrcodegen) that can
drift from Python's. `tools/wasm/roundtrip_test.mjs` is the gate; see
[docs/knowledge/runtime-qr-and-camera-readback.md](docs/knowledge/runtime-qr-and-camera-readback.md)
for what it does and does not assert, including why the two encoders pick
different QR masks and why that is fine.

### Reading the signature back

The last step of the signing flow closes the loop: point the phone's camera at
the SeedSigner's screen, read the signed transaction back, and check it.

- **QR decode** is k_quirc, SeedSigner's own decoder compiled to WASM, so the
  browser reads the device's screen with the device's code.
- **Reassembly** is cUR's fountain decoder, with a live per-fragment meter.
- **Verification** parses the returned PSBT, asserts its unsigned transaction is
  byte-identical to the one this page sent, and verifies every signature against
  a sighash digest computed at build time by embit. The verifier is libsecp256k1
  compiled into the same WASM module: the secp256k1-zkp commit that embit 0.8.0
  and the ESP32 firmware build from, with the firmware's own build config. The
  site runs no third-party JavaScript.
- **The nonce check** compares every valid signature, byte for byte, with the
  one the build made by signing the same transaction with the same throwaway key
  (embit's `sign_with`, the same call SeedSigner makes).

Verification shapes what the check means, and the UI says so: it proves the
device signed *this* transaction. A signature over anything else (a different
amount, a different recipient) does not verify against this digest.

The nonce check is what makes the page useful for vetting a device. SeedSigner
derives each signing nonce from the key and the transaction alone, so its
signatures are predictable to the byte. A signature that verifies but differs
came from a nonce the device chose some other way, and that is the channel a
malicious signer uses to leak its seed (the Dark Skippy attack). The page calls
out a match as a reassurance and a mismatch as an alarm. See
[docs/knowledge/signature-nonce-check.md](docs/knowledge/signature-nonce-check.md)
for why the comparison holds across SeedSigner's signing backends and what a
match cannot prove.

Signatures accumulate across scans, so a 2-of-3 can be completed one cosigner at
a time the way a coordinator combines PSBTs: sign with alice, read it back, load
bob's seed, scan the same transaction, read that back, and the page reports the
threshold met.

### Check my SeedSigner: a random test key

The demo seeds and transactions are published and fixed, so firmware written to
evade the nonce check could recognize them and sign honestly only for them. *Check
my SeedSigner* makes a new throwaway key on the spot and a transaction spending
made-up coins to it, then runs the same steps and the same scan check as any demo
transaction. The key lives only in the page's memory; nothing is saved.

Recognizing the key is not the only way to dodge the check: firmware only needs one
feature where test transactions differ from real ones, and it can then sign honestly
on the test side alone. So the test transaction carries every field Sparrow sends a
SeedSigner, in Sparrow's byte order (see
[docs/knowledge/sparrow-psbt-format.md](docs/knowledge/sparrow-psbt-format.md)), and
the parts a wallet's history decides vary at random over realistic ranges: one to six
coins at address indexes up to 1,999 on both the receive and change branches, worth
anywhere from 0.0001 to 10 BTC each and only as many as the payment needs; one to three
recipients of varied address types, sometimes a round amount, sometimes no change at
all; a fee from a fee rate between 0.1 and 50 sat/vB and the transaction's size; a 12-
or 24-word key, shown first as either SeedQR format. The locktime is the current block
height, as Sparrow sets it, estimated by the page. A switch, off by default, takes the
block height and the fee rate from mempool.space instead, as Sparrow does, with the fee
rate picked the way Sparrow's fee slider picks one. Under *More options* a tester can
fix any of the random choices: for the test key, 12 or 24 words, a BIP39 passphrase
(typed on the device; only characters its keyboard has), and the multisig policy; for
the test transaction, the number of inputs and recipients, whether there is change,
the amount sent, the fee rate (which overrides mempool.space's), and the address index
range.

The first choice is single sig (Native SegWit, Taproot, Nested SegWit, or Legacy) or
multisig (Native SegWit, Nested SegWit, or Legacy; SeedSigner has no taproot
multisig). A multisig test is a 2-of-3 or 3-of-5 wallet whose other cosigners are
made-up keys, with the test key at a random place among them. The device loads only
the test key, and the check is complete once that key has signed. Where the device
asks to verify the change, the page offers the test wallet's descriptor as Sparrow
shows it, a single-frame `ur:crypto-output`.

A pass is a spot check, not proof. Firmware that cheats only now and then, or that
remembers which keys it has seen, can be made harder to slip past but not ruled out,
and the page says so and asks people to run the test again from time to time.

Unlike the demo, this mode is meant for people on their own, many of them new to
SeedSigner, so it adds the words the demo leaves out: a short introduction on why
the check matters and what a mismatch means, with how it works and why it is safe to
run as questions to open; a setup step for the test's settings ahead of the signing
steps; steps titled as tests (*Scan the test transaction*, *Load the test key*); and
a hint on the test key's step that says what a SeedQR is, that the page simulates a
hand-drawn one on paper, and that the test key is disposable. The result lists each input's signature as its own
row (most people picture a transaction as having one signature), showing r and s
rather than the DER framing every ECDSA signature shares. Each new key's SeedQR is
drawn in a random ink color (any hue, darkened to the luminance of the darkest demo
pens so it still scans), a visible sign that the key is new too.

All of it (BIP39, BIP32, the PSBT, every sighash, and the reference signatures)
comes from embit itself, running in the browser on MicroPython, the interpreter
the ESP32 firmware runs. The module compiles in the firmware's own libsecp256k1
binding and hash functions and freezes upstream embit 0.8.0, so the page signs
with the code a SeedSigner signs with rather than a reimplementation of it. It is
about 390 KB gzipped and loads only when this mode opens. See
[docs/knowledge/micropython-in-the-browser.md](docs/knowledge/micropython-in-the-browser.md)
for the build and its traps.

The round-trip test holds the browser's sessions to CPython's: the same
`tools/wasm/mpy/freshkey.py`, given the same random bytes and block height, must
produce the same key, PSBT, verification data, and reference signatures under both,
for every script type, and that verification data must equal what
`tools/build_site.py` computes for the PSBT. A multisig session's descriptor must be
the CBOR urtypes builds from the PSBT's global xpubs and must derive every input.

### The handmade SeedQR

A SeedQR is normally transcribed **by hand** onto a paper template and kept in a
safe. Pulling one up on a phone and scanning it teaches the opposite lesson, so
the seed activities work to undo that:

- The QR starts **locked in a vault**. One tap parts the doors; tapping the
  revealed QR shuts it again, and navigating away re-locks everything so the next
  person at the table starts from the closed state.
- Data modules are drawn as **marker dabs**: a short round-capped drag at a
  random angle, 0.95–1.30 cells wide, so most overflow their cell and neighbours
  merge into blobs. Registration blocks stay flat and much blacker, because on a
  real template those are pre-printed. That contrast shows at a glance which
  parts came with the template and which parts a person filled in.
- Each key gets **its own marker colour**, assigned explicitly (alice purple,
  bob blue, carol green; the 2-of-3 cosigners, spread wide so they're
  distinguishable at a glance). The hand-written label uses the same marker.
- The card is one continuous sheet of **paper**: warm tint, grain, fold creases,
  and the transcription grid. The label is drawn *into the canvas* rather than
  sitting in the card as HTML: as a sibling element it was a second surface,
  and the join between the textured canvas and the flat card padding was a
  visible rectangle that broke the illusion.

Geometry rules that keep this scannable:

- **No rotation or CSS filter on the canvas.** Either resamples the bitmap and
  destroys the whole-pixel module grid. Tint, grain, creases and the label all
  live *inside* the canvas; only the surrounding card is styled in CSS.
- **Err fat.** QR codes tolerate marks that are too big far better than dots
  that are too small: an oversized dab still cannot reach a neighbouring cell's
  sample point, whereas an undersized one fails to cover its own.
- **Colours stay dark.** A decoder binarizes on luminance, so a marker colour is
  only safe while it's dark against the paper; a yellow highlighter would look
  entirely plausible and scan terribly.

Verified by rendering in a real browser and decoding with zbar: both SeedQR
variants at four sizes down to a 320px phone, and every marker colour at the
tightest size. A sweep found zbar still decoding with dot sizes down to 0.40 of
full radius, so the shipped values have wide margin, though a camera off-axis
in bad light is far less forgiving than zbar on a clean PNG, and hardware is the
only test that counts. These renderings have been confirmed scanning on a real
SeedSigner.

> Two decoder gotchas the harness has to handle, neither of which is a defect in
> the QR: zbar **charset-guesses** byte-mode payloads and returns UTF-8, using
> latin-1 for most of our seeds but Shift-JIS for one whose entropy happens to
> start with a valid double-byte sequence; and an element screenshot captures the
> **closed vault** unless it's opened first.

### The transaction matrix

Static hosting means every PSBT is precomputed, so "configurable" is a bounded
matrix (80 scenarios) rather than arbitrary runtime construction:

- **Full cross at 3 inputs**: all 7 script types × 4 output shapes.
  Single sig: native segwit, nested segwit, taproot, legacy P2PKH.
  Multisig: P2WSH, P2SH-P2WSH, legacy P2SH.
  Shapes: send-with-change, full spend, self-transfer, three-recipients+change.
- **Input-count sweep** on native-segwit single sig and 2-of-3 P2WSH:
  1 / 2 / 5 / 20 / 30 / 100 inputs. 30 is the usual stress test; 100 is extreme.
- Both networks. Each scenario ships 4 QR variants (UR/BBQR × Normal/Low).

The **default** flow is 3 inputs, native segwit single sig, one external
recipient plus change and the fee: two UR frames at Normal density, about as
easy as an animated scan gets.

### Why static QRs ship as module matrices

Every QR that isn't an animated transaction (seeds, descriptors, addresses,
messages, BBQR) is emitted as a **bare module matrix** (packed bits, row-major,
no quiet zone) rather than payload text, and the browser just blits the modules.
Python stays the only encoder for those, so their settings cannot drift from
Sparrow's, and the on-screen white border stays a front-end concern. Two
rendering rules in `site/app.js` decide whether a scan actually works, and they
apply to the runtime-generated frames too:

- **Integer module scaling only**, in device pixels. A fractional scale gives
  some modules an extra pixel and that asymmetry wrecks decoding.
- **One scale per animation.** Frames can differ by a QR version, so the scale
  locks to the largest frame and smaller ones are centred; otherwise the symbol
  resizes mid-scan and the camera re-hunts.

The on-screen quiet zone is 4 modules (spec minimum) rather than Sparrow's 2.
That's display-only and doesn't touch the encoded payload.

## Verification

```bash
.venv/bin/python -m tools.verify          # representative sample
.venv/bin/python -m tools.verify --all    # every scenario, every variant
```

This checks the artifacts that actually ship, not a fresh in-memory rebuild, so a
serialization bug can't hide behind correct intermediate values. Per scenario it:

1. renders every shipped QR matrix back to an image and **decodes it with an
   independent decoder (zbar)**, proving the bits are a readable QR;
2. feeds the decoded payloads back through the UR / BBQR decoders and asserts the
   reconstructed PSBT is byte-identical;
3. asserts the PSBT still signs with its intended seed;
4. parses it with **SeedSigner's own `PSBTParser`** and checks policy and amounts.

And because correct data can still be served by a broken page:

```bash
npm install && npx playwright install chromium   # one-off
node tools/smoke_site.mjs http://localhost:8777/
```

That drives the real page in headless Chromium at desktop and phone sizes. It is
not decoration: the first run caught two bugs that no data-level check could
see: an author-origin `display: flex` beating the UA stylesheet's
`[hidden] { display: none }`, which left a white fullscreen overlay covering the
whole page; and a step of the guided flow that was marked `hidden` in the markup
with nothing ever unhiding it.

> Use zbar, not OpenCV. OpenCV's built-in `QRCodeDetector` silently fails on
> dense symbols: it could not read a v16 QR that zbar reads perfectly,
> *including one produced by the reference encoder itself*, so it is worthless
> as a correctness gate.

## Standalone generators

```bash
.venv/bin/python -m generators.sparrow_descriptor_qr          # all wallets
.venv/bin/python -m generators.animated_psbt_qr 2of3_p2wsh 100 normal
.venv/bin/python -m generators.seed_qrs
```

These write PNG/GIF artifacts into `output/` (gitignored) for use outside the
site. Both QR generators verify their own output by decoding it back through the
vendored UR codec.

## Fixtures included

Seeds: `alice bob carol dave erin frank grace` (mix of 24- and 12-word, entropy =
SHA256 of a domain-separated name; deterministic but realistic).

Wallets, each built for mainnet **and** testnet: `ss_native_segwit`,
`ss_nested_segwit`, `ss_taproot`, `ss_legacy`, `2of3_p2wsh`, `3of5_p2wsh`,
`2of3_p2sh_p2wsh`, `2of3_p2sh`.

The two networks genuinely differ (coin type `0h` vs `1h` in the path, xpub vs
tpub version bytes in the descriptor and its UR, and different addresses), and
SeedSigner's own network setting has to match. Mainnet is the site default so a
demo attendee never has to change device settings.

## Sparrow fidelity (measured)

**Static descriptor QR**: single-part `ur:crypto-output`, uppercased (→
alphanumeric mode), EC level L, margin 2:

| Wallet | UR length | QR |
|---|---|---|
| 2of3_p2wsh | 677 chars | v15, 77×77 |
| 3of5_p2wsh | 1097 chars | v19, 93×93 |
| 2of3_p2sh_p2wsh | 683 chars | v15, 77×77 |

**Animated `ur:crypto-psbt`**: fragment cap is in CBOR **bytes** (Normal=400,
Low=80), uppercased per frame, EC-L, margin 2, 5 fps default:

| Density | fragment | per-frame QR |
|---|---|---|
| Normal | 400 B | ~v16–17 (81–85) |
| Low | 80 B | ~v7 (45×45) |

A 100-input 2-of-3 PSBT is 39,197 bytes → 98 pure frames at Normal, 490 at Low
(plus the fountain tail).
BBQR caps are in **chars** of the encoded body (Normal=2000, Low=1000).

`sortedmulti`, not `multi`: these are UR script-expression tags **407** and
**406** respectively, they are not interchangeable, and they derive *different
addresses* from the same keys. Sparrow means sortedmulti.

## License

MIT; see [LICENSE](LICENSE).

The bundled **Permanent Marker** webfont (`site/permanent-marker.woff2`, by Font
Diner) is Apache-2.0; its licence travels with it at
`site/licenses/permanent-marker-LICENSE.txt`. libsecp256k1 (ElementsProject's
secp256k1-zkp, MIT), compiled into the WASM module to verify signatures, carries its
license at `site/licenses/secp256k1-zkp-LICENSE.txt`. The SeedSigner logo
(`site/seedsigner-logo.svg`) comes from the SeedSigner project. The vendored UR2 codec in `common/ur2/` is from the
[SeedSigner](https://github.com/SeedSigner/seedsigner) project (also MIT); its
original license is preserved at `common/ur2/LICENSE`.
