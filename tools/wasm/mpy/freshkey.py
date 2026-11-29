"""A random test key and a transaction to sign with it, shaped like one from Sparrow.

Runs in the browser, frozen into the MicroPython WASM module (tools/wasm/build_mpy.sh),
and under CPython in the tests, which require both to produce the same bytes. Written
for both interpreters: no dataclasses, no f-strings, no bytes.hex(), no floats (their
last digit can differ between the two), nothing outside embit and the standard modules
MicroPython ships.

Why it looks the way it does: firmware written to dodge the signature check does not
need to recognize this key. It only needs one feature where test transactions differ
from real ones, and it can then sign honestly on the test side only. So every field a
device can see follows what Sparrow sends a SeedSigner, read from Sparrow's source
(docs/knowledge/sparrow-psbt-format.md), and the parts a wallet's history decides
(how many coins, how big, at which addresses, what the payment is) vary at random over
realistic ranges.

Everything is derived from the caller's random bytes (the page passes 64 from
crypto.getRandomValues) and the block height it passes in, so a session is a pure
function of its inputs.
"""
import binascii
import hashlib
from collections import OrderedDict

from embit import bip32, bip39, script
from embit.ec import PrivateKey
from embit.networks import NETWORKS
from embit.psbt import PSBT, SIGHASH, DerivationPath
from embit.script import Script
from embit.transaction import Transaction, TransactionInput, TransactionOutput
from embit.wordlists.bip39 import WORDLIST

HARDENED = 0x80000000
RECEIVE_BRANCH = 0
CHANGE_BRANCH = 1

# Sparrow signals RBF on every input (drongo Wallet.createWalletTransaction).
SEQUENCE_RBF = 0xFFFFFFFD

# A block Sparrow could have seen, for callers that pass no height. The page always
# passes one: the live tip from mempool.space, or its own estimate.
DEFAULT_TIP_HEIGHT = 978085

SINGLE_SIG = ("P2WPKH", "P2TR", "P2SH-P2WPKH", "P2PKH")
MULTISIG = ("P2WSH", "P2SH-P2WSH", "P2SH")

# BIP44/49/84/86 purpose per single-sig script type, as in common/script_types.py.
PURPOSE = {"P2WPKH": 84, "P2SH-P2WPKH": 49, "P2TR": 86, "P2PKH": 44}

# Sparrow's default multisig account paths (drongo ScriptType): BIP48 with script type
# 2 (native) or 1 (nested), and m/45' for legacy P2SH.
BIP48_SCRIPT = {"P2WSH": 2, "P2SH-P2WSH": 1}

LABEL = {"P2WPKH": "Native SegWit", "P2SH-P2WPKH": "Nested SegWit",
         "P2TR": "Taproot", "P2PKH": "Legacy",
         "P2WSH": "Native SegWit", "P2SH-P2WSH": "Nested SegWit", "P2SH": "Legacy"}

# The name the scan result gives the signer ("Signed by your test key.").
SEED_NAME = "your test key"

# How a wallet's random choices are weighted. Each is (value, weight).
POLICY_WEIGHTS = (((2, 3), 3), ((3, 5), 1))
INPUT_COUNT_WEIGHTS = ((1, 30), (2, 30), (3, 20), (4, 10), (5, 6), (6, 4))
RECIPIENT_COUNT_WEIGHTS = ((1, 85), (2, 11), (3, 4))
RECIPIENT_TYPE_WEIGHTS = (("P2WPKH", 40), ("P2TR", 25), ("P2SH", 15),
                          ("P2PKH", 10), ("P2WSH", 10))
# A larger multisig psbt is a longer QR animation, so multisig caps its input count.
MAX_MULTISIG_INPUTS = 5

# The smallest change Sparrow would make rather than add to the fee. Sparrow's own
# floor is the cost of creating and later spending the output, a few hundred sats at
# ordinary fee rates; this stays above it.
MIN_CHANGE = 1000
DUST = 546

# Bytewords, for the descriptor's single-part UR (BCR-2020-012).
BYTEWORDS = ('ableacidalsoapexaquaarchatomauntawayaxisbackbaldbarnbeltbetabiasbluebody'
             'bragbrewbulbbuzzcalmcashcatschefcityclawcodecolacookcostcruxcurlcuspcyan'
             'darkdatadaysdelidicedietdoordowndrawdropdrumdulldutyeacheasyechoedgeepic'
             'evenexamexiteyesfactfairfernfigsfilmfishfizzflapflewfluxfoxyfreefrogfuel'
             'fundgalagamegeargemsgiftgirlglowgoodgraygrimgurugushgyrohalfhanghardhawk'
             'heathelphighhillholyhopehornhutsicedideaidleinchinkyintoirisironitemjade'
             'jazzjoinjoltjowljudojugsjumpjunkjurykeepkenokeptkeyskickkilnkingkitekiwi'
             'knoblamblavalazyleaflegsliarlimplionlistlogoloudloveluaulucklungmainmany'
             'mathmazememomenumeowmildmintmissmonknailnavyneednewsnextnoonnotenumbobey'
             'oboeomitonyxopenovalowlspaidpartpeckplaypluspoempoolposepuffpumapurrquad'
             'quizraceramprealredorichroadrockroofrubyruinrunsrustsafesagascarsetssilk'
             'skewslotsoapsolosongstubsurfswantacotasktaxitenttiedtimetinytoiltombtoys'
             'triptunatwinuglyundouniturgeuservastveryvetovialvibeviewvisavoidvowswall'
             'wandwarmwaspwavewaxywebswhatwhenwhizwolfworkyankyawnyellyogayurtzapszero'
             'zestzinczonezoom')


def _hex(b):
    return binascii.hexlify(b).decode()


class _Random:
    """A deterministic stream over the caller's random bytes: SHA-256 in counter
    mode. Every value the session needs is drawn from it, in a fixed order."""

    def __init__(self, seed):
        self.seed = seed
        self.counter = 0
        self.pool = b""

    def take(self, n):
        while len(self.pool) < n:
            block = self.seed + self.counter.to_bytes(4, "big")
            self.pool += hashlib.sha256(block).digest()
            self.counter += 1
        out, self.pool = self.pool[:n], self.pool[n:]
        return out

    def randint(self, lo, hi):
        """lo..hi inclusive. The modulo bias is about 2**-32, which nothing here
        could notice."""
        return lo + int.from_bytes(self.take(8), "big") % (hi - lo + 1)

    def chance(self, numerator, denominator):
        return self.randint(1, denominator) <= numerator

    def pick(self, items):
        return items[self.randint(0, len(items) - 1)]

    def weighted(self, pairs):
        total = 0
        for _value, weight in pairs:
            total += weight
        roll = self.randint(1, total)
        for value, weight in pairs:
            roll -= weight
            if roll <= 0:
                return value
        return pairs[-1][0]

    def shuffle(self, items):
        """Fisher-Yates, in place."""
        for i in range(len(items) - 1, 0, -1):
            j = self.randint(0, i)
            items[i], items[j] = items[j], items[i]

    def spread(self, lo_exp, hi_exp):
        """A value spread evenly over the decades 10**lo_exp to 10**(hi_exp + 1) - 1:
        each decade is as likely as the next, so large values come up as often as
        small ones. Integer-only, unlike a log-uniform float."""
        e = self.randint(lo_exp, hi_exp)
        return self.randint(10 ** e, 10 ** (e + 1) - 1)

    def secret(self):
        """A valid secp256k1 secret key."""
        while True:
            try:
                return PrivateKey(self.take(32))
            except Exception:
                pass


# --- keys ---------------------------------------------------------------------------

def _account_path(script_type, coin):
    if script_type in PURPOSE:
        return [PURPOSE[script_type] + HARDENED, coin + HARDENED, HARDENED]
    if script_type == "P2SH":
        return [45 + HARDENED]
    return [48 + HARDENED, coin + HARDENED, HARDENED, BIP48_SCRIPT[script_type] + HARDENED]


def _path_str(path):
    parts = []
    for c in path:
        parts.append(str(c - HARDENED) + "h" if c >= HARDENED else str(c))
    return "/".join(parts)


def _keystore(root, script_type, net, coin):
    """One wallet keystore: its master fingerprint, account path, and account xpub."""
    path = _account_path(script_type, coin)
    account = root.derive(path).to_public(version=net["xpub"])
    return {"fingerprint": root.my_fingerprint, "path": path, "account": account}


# --- scripts ------------------------------------------------------------------------

def _push(data):
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([0x4C, n]) + data
    return bytes([0x4D]) + n.to_bytes(2, "little") + data


def _single_script(script_type, pub):
    """(script_pubkey, redeem_script) for one of our single-sig addresses."""
    if script_type == "P2WPKH":
        return script.p2wpkh(pub), None
    if script_type == "P2SH-P2WPKH":
        redeem = script.p2wpkh(pub)
        return script.p2sh(redeem), redeem
    if script_type == "P2TR":
        # embit's p2tr() applies the BIP86 tweak; the PSBT carries the untweaked
        # internal key with the derivation.
        return script.p2tr(pub), None
    if script_type == "P2PKH":
        return script.p2pkh(pub), None
    raise ValueError("unsupported script type: " + script_type)


def _address(wallet, branch, index):
    """Everything the PSBT says about one of the wallet's addresses: its
    scriptPubKey, the redeem and witness scripts its type needs, and each
    keystore's key and derivation, in keystore order (Sparrow's order)."""
    keys = []
    for ks in wallet["keystores"]:
        pub = ks["account"].derive([branch, index]).key
        keys.append((pub, DerivationPath(ks["fingerprint"], ks["path"] + [branch, index])))
    st = wallet["script_type"]
    if not wallet["multisig"]:
        spk, redeem = _single_script(st, keys[0][0])
        return {"spk": spk, "redeem": redeem, "witness": None, "keys": keys}
    # sortedmulti: BIP67 order in the script, whatever the keystore order
    pubs = sorted([k[0] for k in keys], key=lambda p: p.sec())
    ms = script.multisig(wallet["threshold"], pubs)
    if st == "P2WSH":
        return {"spk": script.p2wsh(ms), "redeem": None, "witness": ms, "keys": keys}
    if st == "P2SH-P2WSH":
        redeem = script.p2wsh(ms)
        return {"spk": script.p2sh(redeem), "redeem": redeem, "witness": ms, "keys": keys}
    return {"spk": script.p2sh(ms), "redeem": ms, "witness": None, "keys": keys}


def _apply(scope, wallet, addr):
    """Scripts and derivations on a PSBT input or output, as Sparrow writes them."""
    if addr["redeem"] is not None:
        scope.redeem_script = addr["redeem"]
    if addr["witness"] is not None:
        scope.witness_script = addr["witness"]
    if wallet["script_type"] == "P2TR":
        pub, der = addr["keys"][0]
        scope.taproot_internal_key = pub
        scope.taproot_bip32_derivations[pub] = ([], der)
    else:
        for pub, der in addr["keys"]:
            scope.bip32_derivations[pub] = der


def _recipient_script(rng):
    kind = rng.weighted(RECIPIENT_TYPE_WEIGHTS)
    if kind == "P2SH":
        return Script(b"\xa9\x14" + rng.take(20) + b"\x87")
    if kind == "P2WSH":
        return Script(b"\x00\x20" + rng.take(32))
    pub = rng.secret().get_public_key()
    if kind == "P2TR":
        return script.p2tr(pub)
    if kind == "P2PKH":
        return script.p2pkh(pub)
    return script.p2wpkh(pub)


# --- size and fee -------------------------------------------------------------------

def _compact_len(n):
    return 1 if n < 0xFD else (3 if n <= 0xFFFF else 5)


def _item_len(n):
    return _compact_len(n) + n


# Dummy signature sizes for the fee estimate: a DER signature with its sighash byte at
# its usual maximum, and a 64-byte Schnorr signature (DEFAULT sighash adds no byte).
ECDSA_SIG = 72
SCHNORR_SIG = 64


def _input_sizes(wallet):
    """(scriptSig bytes, witness bytes) for one signed input of the wallet's type."""
    st = wallet["script_type"]
    if not wallet["multisig"]:
        if st == "P2PKH":
            return _item_len(_item_len(ECDSA_SIG) + _item_len(33)), 1
        if st == "P2TR":
            return 1, _compact_len(1) + _item_len(SCHNORR_SIG)
        witness = _compact_len(2) + _item_len(ECDSA_SIG) + _item_len(33)
        if st == "P2SH-P2WPKH":
            return _item_len(_item_len(22)), witness
        return 1, witness
    m, n = wallet["threshold"], len(wallet["keystores"])
    ms_len = 3 + 34 * n
    if st == "P2SH":
        push = len(_push(bytes(ms_len)))
        return _item_len(1 + m * _item_len(ECDSA_SIG) + push), 1
    witness = _compact_len(m + 2) + 1 + m * _item_len(ECDSA_SIG) + _item_len(ms_len)
    if st == "P2SH-P2WSH":
        return _item_len(_item_len(34)), witness
    return 1, witness


def _weight(wallet, num_inputs, output_scripts):
    """The signed transaction's weight, as Sparrow sizes it from dummy signatures."""
    sig_len, wit_len = _input_sizes(wallet)
    base = 4 + _compact_len(num_inputs) + num_inputs * (36 + sig_len + 4)
    base += _compact_len(len(output_scripts)) + 4
    for spk in output_scripts:
        base += 8 + _item_len(len(spk.data))
    segwit = wallet["script_type"] not in ("P2PKH", "P2SH")
    return base * 4 + ((2 + num_inputs * wit_len) if segwit else 0)


def _fee(rate_msat, weight):
    """Sparrow's fee: floor(fee rate x vsize), vsize being weight / 4 unrounded."""
    return rate_msat * weight // 4000


# --- previous transactions ----------------------------------------------------------

def _parent(rng, spk, value, height):
    """A made-up previous transaction paying `value` to `spk`, mined at `height`, and
    the index of that output.

    Sparrow sends previous transactions without their witness data
    (drongo PSBTInput writes nonWitnessUtxo.bitcoinSerialize(false)), so an input
    that spent a segwit coin shows only its outpoint, sequence, and an empty
    scriptSig. A legacy P2PKH input carries its signature in the scriptSig, which a
    device could check offline: the pubkey is right there and the legacy sighash
    needs no amount. So those inputs are signed for real, with made-up keys.
    """
    num_in = rng.weighted(((1, 60), (2, 30), (3, 10)))
    locktime = 0 if rng.chance(2, 5) else max(0, height - 1 - rng.randint(0, 2))
    vin, legacy = [], []
    for j in range(num_in):
        if locktime:
            seq = rng.pick((0xFFFFFFFD, 0xFFFFFFFE))
        else:
            seq = rng.pick((0xFFFFFFFF, 0xFFFFFFFD))
        vin.append(TransactionInput(rng.take(32), rng.randint(0, 3), sequence=seq))
        if rng.chance(1, 4):
            legacy.append(j)
    num_out = rng.weighted(((1, 15), (2, 60), (3, 20), (4, 5)))
    ours = rng.randint(0, num_out - 1)
    vout = []
    for j in range(num_out):
        if j == ours:
            vout.append(TransactionOutput(value, spk))
        else:
            vout.append(TransactionOutput(rng.spread(4, 7), _recipient_script(rng)))
    tx = Transaction(version=1 if rng.chance(3, 20) else 2, vin=vin, vout=vout,
                     locktime=locktime)
    for j in legacy:
        key = rng.secret()
        pub = key.get_public_key()
        digest = tx.sighash_legacy(j, script.p2pkh(pub), SIGHASH.ALL)
        sig = key.sign(digest).serialize() + bytes([SIGHASH.ALL])
        tx.vin[j].script_sig = Script(_push(sig) + _push(pub.sec()))
    return tx, ours


# --- the descriptor (multisig only) -------------------------------------------------

class _Tag:
    def __init__(self, tag, value):
        self.tag = tag
        self.value = value


def _cbor_head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")


def _cbor(obj):
    """The few CBOR shapes crypto-output needs. Maps keep insertion order."""
    if obj is True:
        return b"\xf5"
    if obj is False:
        return b"\xf4"
    if isinstance(obj, int):
        return _cbor_head(0, obj)
    if isinstance(obj, (bytes, bytearray)):
        return _cbor_head(2, len(obj)) + bytes(obj)
    if isinstance(obj, list):
        out = _cbor_head(4, len(obj))
        for item in obj:
            out += _cbor(item)
        return out
    if isinstance(obj, (dict, OrderedDict)):
        out = _cbor_head(5, len(obj))
        for k in obj:
            out += _cbor(k) + _cbor(obj[k])
        return out
    if isinstance(obj, _Tag):
        return _cbor_head(6, obj.tag) + _cbor(obj.value)
    raise ValueError("no CBOR encoding for " + str(type(obj)))


def _crc32(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def _bytewords_minimal(data):
    out = []
    for b in data:
        out.append(BYTEWORDS[b * 4] + BYTEWORDS[b * 4 + 3])
    return "".join(out)


def _ur_hdkey(ks, testnet):
    """crypto-hdkey (BCR-2020-007) for a keystore's account xpub, with the fields
    Sparrow and common/descriptor.py write: key, chain code, origin, parent
    fingerprint, and on testnet the coin info."""
    components = []
    for c in ks["path"]:
        components.append(c - HARDENED if c >= HARDENED else c)
        components.append(c >= HARDENED)
    origin = OrderedDict()
    origin[1] = components
    origin[2] = int.from_bytes(ks["fingerprint"], "big")
    origin[3] = len(ks["path"])
    key = OrderedDict()
    key[3] = ks["account"].key.sec()
    key[4] = ks["account"].chain_code
    if testnet:
        coin = OrderedDict()
        coin[2] = 1
        key[5] = _Tag(305, coin)
    key[6] = _Tag(304, origin)
    key[8] = int.from_bytes(ks["account"].fingerprint, "big")
    return key


def _descriptor(wallet, net, testnet):
    """The wallet descriptor as text (Sparrow's form, no checksum) and as the
    single-part ur:crypto-output Sparrow shows for it. Keys in keystore order."""
    st, m = wallet["script_type"], wallet["threshold"]
    exprs, hdkeys = [], []
    for ks in wallet["keystores"]:
        exprs.append("[" + _hex(ks["fingerprint"]) + "/" + _path_str(ks["path"]) + "]"
                     + ks["account"].to_base58(version=net["xpub"]) + "/<0;1>/*")
        hdkeys.append(_Tag(303, _ur_hdkey(ks, testnet)))
    inner = "sortedmulti(" + str(m) + "," + ",".join(exprs) + ")"
    multikey = OrderedDict()
    multikey[1] = m
    multikey[2] = hdkeys
    expr = _Tag(407, multikey)                       # sortedmulti
    if st == "P2WSH":
        text, expr = "wsh(" + inner + ")", _Tag(401, expr)
    elif st == "P2SH-P2WSH":
        text, expr = "sh(wsh(" + inner + "))", _Tag(400, _Tag(401, expr))
    else:
        text, expr = "sh(" + inner + ")", _Tag(400, expr)
    body = _cbor(expr)
    ur = "ur:crypto-output/" + _bytewords_minimal(body + _crc32(body).to_bytes(4, "big"))
    return {"text": text, "ur": ur, "cbor_hex": _hex(body)}


# --- PSBT byte order ----------------------------------------------------------------

def _read_compact(raw, pos):
    first = raw[pos]
    if first < 0xFD:
        return first, pos + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    return int.from_bytes(raw[pos + 1:pos + 1 + size], "little"), pos + 1 + size


# The order drongo writes each map's keys in (PSBT.getGlobalEntries,
# PSBTInput.getInputEntries, PSBTOutput.getOutputEntries). embit's order matches
# everywhere this file writes except a taproot output, where drongo puts the
# key-path derivation (0x07) before the internal key (0x05).
_INPUT_ORDER = (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                0x0E, 0x0F, 0x10, 0x11, 0x12, 0xFC, 0x13, 0x16, 0x17)
_OUTPUT_ORDER = (0x00, 0x01, 0x02, 0x03, 0x04, 0xFC, 0x07, 0x05)


def _in_drongo_order(raw, num_inputs, num_outputs):
    pos = 5                                          # b"psbt\xff"
    maps = []
    for _ in range(1 + num_inputs + num_outputs):
        entries = []
        while raw[pos] != 0:
            start = pos
            klen, pos = _read_compact(raw, pos)
            key_type = raw[pos]
            pos += klen
            vlen, pos = _read_compact(raw, pos)
            pos += vlen
            entries.append((key_type, raw[start:pos]))
        pos += 1
        maps.append(entries)
    out = bytearray(raw[:5])
    for i, entries in enumerate(maps):
        order = None
        if 1 <= i <= num_inputs:
            order = _INPUT_ORDER
        elif i > num_inputs:
            order = _OUTPUT_ORDER
        if order is not None:
            ranked = []
            for n, (key_type, pair) in enumerate(entries):
                rank = order.index(key_type) if key_type in order else len(order)
                ranked.append((rank, n, pair))
            ranked.sort(key=lambda r: (r[0], r[1]))
            entries = [(None, r[2]) for r in ranked]
        for _key_type, pair in entries:
            out += pair
        out += b"\x00"
    return bytes(out)


# --- summary and verification data (held to tools/build_site.py's by the tests) ----

def _summary(psbt, network):
    """Same shape as common/psbt.summarize for an honest PSBT."""
    net = NETWORKS[network]
    input_amount = 0
    for inp in psbt.inputs:
        input_amount += inp.utxo.value
    outputs, output_total = [], 0
    for i, out in enumerate(psbt.outputs):
        vout = psbt.tx.vout[i]
        output_total += vout.value
        ours = out.bip32_derivations or out.taproot_bip32_derivations
        outputs.append({"address": vout.script_pubkey.address(net),
                        "value": vout.value,
                        "kind": "change" if ours else "external"})
    return {"num_inputs": len(psbt.inputs), "input_amount": input_amount,
            "outputs": outputs, "fee": input_amount - output_total}


def _verify_block(psbt, root, fingerprint_hex):
    """Same shape as tools/build_site.verification_data for one signer.

    The reference signatures come from embit's own sign_with on a copy of the PSBT,
    the call SeedSigner makes, so they carry the low-R grinding and the no-aux
    Schnorr nonce exactly as a correct device does. A multisig input lists every
    cosigner's key, but only the test key has a reference signature, and the check
    is complete once the test key has signed (threshold 1): the other cosigners are
    made up and never sign.
    """
    taproot = psbt.inputs[0].is_taproot
    sighash_type = SIGHASH.DEFAULT if taproot else SIGHASH.ALL

    signed = PSBT.parse(psbt.serialize())
    signed.sign_with(root)

    inputs = []
    for i, inp in enumerate(psbt.inputs):
        keys = []
        if taproot:
            # Signatures verify against the TWEAKED key in the scriptPubKey.
            witness = signed.inputs[i].final_scriptwitness
            sig = witness.items[0] if witness is not None and witness.items else None
            for _pk, (_leaves, der) in inp.taproot_bip32_derivations.items():
                fp = _hex(der.fingerprint)
                keys.append({"pubkey": _hex(inp.utxo.script_pubkey.data[2:34]),
                             "fingerprint": fp,
                             "seed": SEED_NAME if fp == fingerprint_hex else "?",
                             "signature": _hex(sig) if sig is not None else None})
        else:
            for pub, der in inp.bip32_derivations.items():
                fp = _hex(der.fingerprint)
                sig = signed.inputs[i].partial_sigs.get(pub)
                keys.append({"pubkey": _hex(pub.sec()), "fingerprint": fp,
                             "seed": SEED_NAME if fp == fingerprint_hex else "?",
                             "signature": _hex(sig) if sig is not None else None})
        inputs.append({"sighash": _hex(psbt.sighash(i, sighash=sighash_type)),
                       "keys": keys})

    return {"txid": _hex(psbt.tx.txid()),
            "unsigned_tx": _hex(psbt.tx.serialize()),
            "taproot": taproot, "threshold": 1, "inputs": inputs}


# --- the session --------------------------------------------------------------------

def session(rand_hex, script_type="P2WPKH", network="main", tip_height=DEFAULT_TIP_HEIGHT):
    """A new test key and a signable transaction for it, as one JSON-ready dict.

    script_type picks single sig (P2WPKH, P2TR, P2SH-P2WPKH, P2PKH) or multisig
    (P2WSH, P2SH-P2WSH, P2SH). tip_height is the current block height, which the
    locktime follows as Sparrow's does.
    """
    multisig = script_type in MULTISIG
    if not multisig and script_type not in SINGLE_SIG:
        raise ValueError("unsupported script type: " + script_type)
    rng = _Random(binascii.unhexlify(rand_hex))
    net = NETWORKS[network]
    coin = 0 if network == "main" else 1
    testnet = network != "main"

    # --- the test key: 12 or 24 words, and the SeedQR format the page shows first
    words = 12 if rng.chance(1, 2) else 24
    seedqr = "compact" if rng.chance(1, 2) else "standard"
    entropy = rng.take(16 if words == 12 else 32)
    mnemonic = bip39.mnemonic_from_bytes(entropy)
    root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(mnemonic), version=net["xprv"])
    fingerprint_hex = _hex(root.my_fingerprint)

    # --- the wallet: the test key alone, or with made-up cosigners around it at a
    # random place in the keystore order
    keystores = [_keystore(root, script_type, net, coin)]
    threshold, position = 1, 0
    if multisig:
        threshold, n = rng.weighted(POLICY_WEIGHTS)
        position = rng.randint(0, n - 1)
        others = []
        for _ in range(n - 1):
            cosigner = bip32.HDKey.from_seed(rng.take(64), version=net["xprv"])
            others.append(_keystore(cosigner, script_type, net, coin))
        keystores = others[:position] + keystores + others[position:]
    wallet = {"script_type": script_type, "multisig": multisig, "threshold": threshold,
              "keystores": keystores}

    # --- the wallet's history: how many receive and change addresses it has used
    next_receive = rng.spread(0, 1)
    next_change = rng.randint(0, next_receive)

    # --- the shape
    num_inputs = rng.weighted(INPUT_COUNT_WEIGHTS)
    if multisig:
        num_inputs = min(num_inputs, MAX_MULTISIG_INPUTS)
    next_receive = max(next_receive, num_inputs)
    num_recipients = rng.weighted(RECIPIENT_COUNT_WEIGHTS)
    full_spend = rng.chance(1, 10)

    # Coins at distinct addresses, on the receive branch or, once the wallet has made
    # change, the change branch too
    used, coins = [], []
    while len(coins) < num_inputs:
        if next_change > 0 and rng.chance(2, 5):
            where = (CHANGE_BRANCH, rng.randint(0, next_change - 1))
        else:
            where = (RECEIVE_BRANCH, rng.randint(0, next_receive - 1))
        if where in used:
            continue
        used.append(where)
        # Mostly under two years old, sometimes several
        age = rng.spread(0, 4) if rng.chance(9, 10) else rng.randint(100000, 400000)
        coins.append({"addr": _address(wallet, where[0], where[1]),
                      "confirmations": min(age, tip_height - 1)})

    recipients = [_recipient_script(rng) for _ in range(num_recipients)]
    change_addr = None if full_spend else _address(wallet, CHANGE_BRANCH, next_change)
    output_scripts = recipients + ([change_addr["spk"]] if change_addr else [])
    weight = _weight(wallet, num_inputs, output_scripts)

    # --- amounts: every coin is needed (Sparrow's coin selection adds none it doesn't
    # need), so change is smaller than the smallest coin, and the payment is at
    # least ten times the fee (SeedSigner warns past 25%)
    for _attempt in range(64):
        values = [rng.spread(4, 8) for _ in range(num_inputs)]
        rate_msat = rng.spread(3, 3) if rng.chance(7, 10) else rng.randint(10000, 40000)
        fee = _fee(rate_msat, weight)
        total = 0
        for v in values:
            total += v
        smallest = min(values)
        if full_spend:
            change = 0
        elif smallest - 1 >= max(MIN_CHANGE, DUST):
            change = rng.randint(max(MIN_CHANGE, DUST), smallest - 1)
        else:
            continue
        pay = total - fee - change
        if pay >= 10 * fee and pay >= DUST * num_recipients * 4:
            break
    else:
        raise RuntimeError("no workable amounts")

    # A single payment is often a round number; rounding it down moves the
    # difference into change, which must stay below the smallest coin
    if num_recipients == 1 and not full_spend and rng.chance(1, 3):
        for step in (10000000, 1000000, 100000, 10000, 1000):
            extra = pay % step
            if pay - extra >= 10 * fee and change + extra < smallest:
                pay, change = pay - extra, change + extra
                break

    # Split the payment among the recipients
    amounts = []
    left = pay
    for k in range(num_recipients - 1):
        share = rng.randint(left // (2 * (num_recipients - k)), left // 2)
        amounts.append(share)
        left -= share
    amounts.append(left)

    # --- locktime and sequences, as Sparrow sets them
    sequences = [SEQUENCE_RBF] * num_inputs
    locktime = tip_height
    if script_type == "P2TR":
        # drongo applySequenceAntiFeeSniping (BIP326): half the time a locktime,
        # otherwise one input's sequence carries its coin's confirmation count
        forced = False
        for c in coins:
            if c["confirmations"] > 65535:
                forced = True
        if rng.chance(1, 2) or forced:
            if rng.chance(1, 10):
                locktime = max(0, tip_height - rng.randint(0, 99))
        else:
            locktime = 0
            k = rng.randint(0, num_inputs - 1)
            seq = coins[k]["confirmations"]
            if rng.chance(1, 10):
                seq = max(1, seq - rng.randint(0, 99))
            sequences[k] = seq

    # --- previous transactions: always for legacy; for segwit multisig, Sparrow's QR
    # also carries them when a cosigner's device is a Jade or a Krux and there is more
    # than one input
    with_parents = script_type in ("P2PKH", "P2SH") or (
        multisig and num_inputs > 1 and rng.chance(3, 20))

    vin = []
    for k, c in enumerate(coins):
        c["value"] = values[k]
        height = max(1, tip_height - c["confirmations"] + 1)
        if with_parents:
            c["parent"], vout_index = _parent(rng, c["addr"]["spk"], values[k], height)
            vin.append(TransactionInput(c["parent"].txid(), vout_index,
                                        sequence=sequences[k]))
        else:
            c["parent"] = None
            vin.append(TransactionInput(rng.take(32), rng.randint(0, 3),
                                        sequence=sequences[k]))

    # Outputs in random order (drongo shuffles them so change is less obvious)
    outputs = [(TransactionOutput(amounts[k], recipients[k]), False)
               for k in range(num_recipients)]
    if change_addr:
        outputs.append((TransactionOutput(change, change_addr["spk"]), True))
    rng.shuffle(outputs)

    tx = Transaction(version=2, vin=vin, vout=[o for o, _ in outputs], locktime=locktime)
    psbt = PSBT(tx)
    # Global xpubs for every keystore, single sig included, in keystore order
    for ks in keystores:
        psbt.xpubs[ks["account"]] = DerivationPath(ks["fingerprint"], ks["path"])
    for k, c in enumerate(coins):
        inp = psbt.inputs[k]
        if c["parent"] is not None:
            inp.non_witness_utxo = c["parent"]
        if script_type not in ("P2PKH", "P2SH"):
            inp.witness_utxo = TransactionOutput(c["value"], c["addr"]["spk"])
        inp.sighash_type = SIGHASH.DEFAULT if script_type == "P2TR" else SIGHASH.ALL
        _apply(inp, wallet, c["addr"])
    for k, (_out, is_change) in enumerate(outputs):
        if is_change:
            _apply(psbt.outputs[k], wallet, change_addr)

    raw = _in_drongo_order(psbt.serialize(), num_inputs, len(outputs))
    descriptor = _descriptor(wallet, net, testnet) if multisig else None
    word_list = mnemonic.split()
    return {
        "id": "fresh-" + fingerprint_hex + "-" + script_type.lower(),
        "script_type": script_type,
        "script_label": LABEL[script_type],
        "sig_type": "multisig" if multisig else "single-sig",
        "threshold": threshold,
        "cosigners": len(keystores),
        "signer_position": position + 1,
        "network": network,
        "mnemonic": mnemonic,
        "words": len(word_list),
        "seedqr": seedqr,
        "master_fingerprint": fingerprint_hex,
        "seed_name": SEED_NAME,
        # The two SeedQR payloads: four digits per word index, or the raw entropy.
        "standard_digits": "".join("%04d" % WORDLIST.index(w) for w in word_list),
        "entropy_hex": _hex(entropy),
        "psbt_base64": binascii.b2a_base64(raw).decode().strip(),
        "psbt_bytes": len(raw),
        "tip_height": tip_height,
        "locktime": locktime,
        "full_spend": full_spend,
        "num_recipients": num_recipients,
        # The device asks for the descriptor only at a change screen
        "needs_descriptor": multisig and not full_spend,
        "descriptor": descriptor,
        "summary": _summary(psbt, network),
        "verify": _verify_block(psbt, root, fingerprint_hex),
    }
