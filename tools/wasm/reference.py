"""Emit the reference data tools/wasm/roundtrip_test.mjs checks itself against.

Reads the BUILT site in site/dist/, so the fixtures describe what actually
ships rather than a fresh in-memory rebuild.

Two independent bodies of reference data:

**UR/QR cases.** Once the browser generates UR frames at runtime, the old
guarantee ("Python pre-renders Sparrow-exact matrices, so there is no encoder
in the browser to keep faithful") is gone. These restore it as a checked
property: Python produces the UR parts and their QR versions for a sample of
real transactions, and the test asserts the WASM module agrees. The fountain
sequence is the delicate half; the mixed parts only match if cUR's Xoshiro256
sampler is seeded and stepped exactly like common/ur2's, which is the sort of
thing that is either right or wildly wrong.

**Signed-PSBT cases.** Real signatures produced by embit, plus the negative
cases that give the positives meaning: unsigned, tampered (one bit flipped
inside a signature), under-threshold, a perfectly valid signature over the
WRONG transaction, and a perfectly valid signature made with a different nonce
(which must verify but not match the build's reference signature). A verifier
that cannot reject those is decoration.

**Fresh-key sessions.** The fresh-key mode builds its key, PSBT, and verification
data in the browser, by running tools/wasm/mpy/freshkey.py inside the MicroPython
module. These are the same sessions made by the same file under CPython, one per
script type (single sig and multisig) and network plus a few with the page's options
set (live fee rates, More options), after asserting that each one's
verification data and summary equal what tools/build_site.py computes for that PSBT,
and that a multisig session's descriptor is the CBOR and UR urtypes builds and
derives the inputs. The test requires the WASM build to reproduce them exactly, and
the device side of each (an honest signature, and one re-nonced) to verify as it
should.

Run:  python -m tools.wasm.reference            (writes to the default path)
      python -m tools.wasm.reference --out X.json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import base64
import hashlib
from types import SimpleNamespace

from embit import ec
from embit.psbt import PSBT
from embit.transaction import Witness
from embit.util import secp256k1
from urtypes.crypto import PSBT as URPSBT

from common.fixtures import load_seeds
from common.keys import root_key
from common.qr import qr_matrix
from common.ur2.ur import UR
from common.ur2.ur_encoder import UREncoder
from common.psbt import summarize
from tools.build_site import FORMATS, MIN_FRAGMENT_BYTES, verification_data

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DIST = os.path.join(ROOT, "site", "dist")
DEFAULT_OUT = os.path.join(ROOT, "tools", "wasm", "reference.json")

# Parts to generate past the pure set. Enough to be well inside the fountain,
# where any disagreement in the sampler shows up; the pure prefix alone would
# pass with a completely wrong mixed-part implementation.
MIXED_TAIL = 24

# Sequence numbers to spot-check far downstream. A demo left running reaches
# five-digit sequence numbers, and that is also where the UR string grows a
# character and can push the QR to the next version, so it is worth proving the
# two encoders still agree out there rather than only near the start.
FAR_SEQ_NUMS = [500, 5000, 50000]


def load_index() -> dict:
    with open(os.path.join(DIST, "data", "index.json")) as f:
        return json.load(f)


def scenario_psbt(scenario_id: str) -> bytes:
    with open(os.path.join(DIST, "data", "scenario", f"{scenario_id}.json")) as f:
        return PSBT.from_string(json.load(f)["psbt_base64"]).serialize()


def encoder_for(raw: bytes, max_fragment: int, first_seq_num: int = 0) -> UREncoder:
    ur = UR("crypto-psbt", URPSBT(raw).to_cbor())
    return UREncoder(ur, max_fragment, first_seq_num, MIN_FRAGMENT_BYTES)


def build_case(scenario_id: str, raw: bytes, density: str, max_fragment: int) -> dict:
    encoder = encoder_for(raw, max_fragment)
    seq_len = 1 if encoder.is_single_part() else encoder.fountain_encoder.seq_len()
    count = 1 if encoder.is_single_part() else seq_len + MIXED_TAIL

    parts, frames = [], []
    for _ in range(count):
        part = encoder.next_part()
        b64, version, modules = qr_matrix(part)     # uppercases, exactly as shipped
        parts.append(part)
        frames.append({"m": modules, "v": version, "b": b64})

    # Far-downstream spot checks. Each starts its own encoder at `n`, which also
    # asserts the fountain is a pure function of the sequence number rather than
    # of how many parts happen to have been pulled already.
    far = []
    if not encoder.is_single_part():
        for n in FAR_SEQ_NUMS:
            part = encoder_for(raw, max_fragment, n).next_part()
            b64, version, modules = qr_matrix(part)
            far.append({"seq": n, "part": part,
                        "frame": {"m": modules, "v": version, "b": b64}})

    return {
        "id": scenario_id,
        "density": density,
        "psbt_base64": base64.b64encode(raw).decode("ascii"),
        "max_fragment": max_fragment,
        "seq_len": seq_len,
        "single_part": encoder.is_single_part(),
        "parts": parts,
        "frames": frames,
        "far": far,
    }


# --- signed-PSBT cases for site/psbt.js --------------------------------------

# One case per signing shape the verifier has a distinct code path for.
SIGNING_SCENARIOS = [
    "ss_native_segwit-change-3in",   # ECDSA, segwit: the common case
    "ss_legacy-change-3in",          # ECDSA, legacy sighash
    "ss_taproot-change-3in",         # Schnorr, key-path, sig in the witness
    "2of3_p2wsh-change-3in",         # multiple signatures per input
]


def sign_psbt(b64: str, mnemonics: list, network: str, passphrase: str = "") -> str:
    psbt = PSBT.from_string(b64)
    for mnemonic in mnemonics:
        # sighash=None means "sign with whatever the PSBT asks for", which is
        # what a real signer does; the default would refuse anything but DEFAULT.
        psbt.sign_with(root_key(mnemonic, network, passphrase), sighash=None)
    return psbt.to_string()


def tamper(b64: str) -> str:
    """Flip one bit deep inside the first input's signature.

    A verifier that only checks structure passes this happily, which is exactly
    why it is here: the negative cases are what prove the check can say no.

    The bit is chosen inside the signature VALUE, never its framing: byte 10 of
    a DER signature is inside `r` (the header is `30 <len> 02 20`), and byte 10
    of a Schnorr signature is inside `R`. So the result stays a well-formed,
    parseable signature that simply is not a signature over this transaction,
    which is the failure worth catching. Corrupting the DER framing instead
    would be caught by the parser and prove nothing about the curve check.

    Rewritten through embit rather than by pattern-matching raw bytes, so a
    taproot PSBT (whose signature lives in the witness, with no DER framing to
    search for) is handled by the same code.
    """
    psbt = PSBT.from_string(b64)
    inp = psbt.inputs[0]

    if inp.partial_sigs:
        pubkey, sig = next(iter(inp.partial_sigs.items()))
        raw = bytearray(sig)
        raw[10] ^= 0x01
        inp.partial_sigs[pubkey] = bytes(raw)
    elif inp.final_scriptwitness is not None:
        items = [bytearray(i) for i in inp.final_scriptwitness.items]
        items[0][10] ^= 0x01
        inp.final_scriptwitness = Witness([bytes(i) for i in items])
    else:
        raise AssertionError("nothing signed to tamper with")
    return psbt.to_string()


def renonce(b64: str, mnemonic: str, network: str, sighash_hex: str,
            passphrase: str = "") -> str:
    """Re-sign the first input with the same key over the same digest, new nonce.

    The result is a perfectly valid signature that is NOT the one the build
    shipped as the reference, which is what a signer drawing its nonce some
    other way would hand back (random aux data for Schnorr, which BIP 340
    recommends; no low-R grinding, or a different nonce function, for ECDSA).
    The verifier must accept it as valid and still report that it differs.

    The extra nonce data is a constant no grinding counter reaches, so the
    signature differs from embit's own every time, and stays reproducible.
    """
    psbt = PSBT.from_string(b64)
    inp = psbt.inputs[0]
    root = root_key(mnemonic, network, passphrase)
    digest = bytes.fromhex(sighash_hex)
    extra = bytes([0x5A]) * 32

    if inp.partial_sigs:
        for pubkey, sig in inp.partial_sigs.items():
            der = inp.bip32_derivations[pubkey]
            if der.fingerprint != root.my_fingerprint:
                continue
            prv = root.derive(der.derivation).key
            new = ec.Signature(secp256k1.ecdsa_sign(digest, prv.secret, None, extra))
            inp.partial_sigs[pubkey] = new.serialize() + sig[-1:]
            return psbt.to_string()
    elif inp.final_scriptwitness is not None:
        # Key-path spend: sign with the tweaked key, as embit's sign_with does.
        _pub, (_leaves, der) = next(iter(inp.taproot_bip32_derivations.items()))
        prv = root.derive(der.derivation).key.taproot_tweak(b"")
        new = secp256k1.schnorrsig_sign(digest, prv.secret, None, extra)
        inp.final_scriptwitness = Witness([new])
        return psbt.to_string()
    raise AssertionError("nothing signed by this seed to re-sign")


def build_signing_cases(index: dict) -> list:
    seeds = load_seeds()
    by_id = {s["id"]: s for s in index["scenarios"]}
    cases = []

    for scenario_id in SIGNING_SCENARIOS:
        entry = by_id.get(scenario_id)
        if entry is None:
            print(f"  (skipping {scenario_id}: not in this build)")
            continue
        with open(os.path.join(DIST, "data", "scenario", f"{scenario_id}.json")) as f:
            data = json.load(f)
        network = "main" if entry["network"] == "main" else "test"
        verify = data["verify"]
        b64 = data["psbt_base64"]

        cosigners = entry["signing_seeds"]
        threshold = entry["threshold"] or 1
        enough = [seeds[n]["mnemonic"] for n in cosigners[:threshold]]

        cases.append({"label": f"{scenario_id} signed", "verify": verify,
                      "psbt_base64": sign_psbt(b64, enough, network),
                      "expect": {"txMatches": True, "complete": True,
                                 "anyInvalid": False, "anyDifferent": False},
                      "expect_signers": cosigners[:threshold]})

        cases.append({"label": f"{scenario_id} unsigned", "verify": verify,
                      "psbt_base64": b64,
                      "expect": {"txMatches": True, "complete": False,
                                 "anyInvalid": False}})

        cases.append({"label": f"{scenario_id} tampered", "verify": verify,
                      "psbt_base64": tamper(sign_psbt(b64, enough, network)),
                      "expect": {"txMatches": True, "complete": False,
                                 "anyInvalid": True}})

        # Valid, complete, and still not what this device would have produced.
        cases.append({"label": f"{scenario_id} different nonce", "verify": verify,
                      "psbt_base64": renonce(sign_psbt(b64, enough, network),
                                             enough[0], network,
                                             verify["inputs"][0]["sighash"]),
                      "expect": {"txMatches": True, "complete": True,
                                 "anyInvalid": False, "anyDifferent": True}})

        if threshold > 1:
            cases.append({"label": f"{scenario_id} one of {threshold}",
                          "verify": verify,
                          "psbt_base64": sign_psbt(b64, enough[:1], network),
                          "expect": {"txMatches": True, "complete": False,
                                     "partial": True, "anyInvalid": False}})

    # A correctly signed PSBT for a DIFFERENT transaction, checked against the
    # first scenario's expectations. Every signature in it is cryptographically
    # valid (only the transaction is wrong), so this is the case that proves
    # the unsigned-transaction comparison is doing real work rather than riding
    # along behind the signature check.
    if len(cases) >= 2:
        first = next(c for c in cases if c["label"].endswith("signed"))
        other = next((c for c in cases[1:]
                      if c["label"].endswith("signed")
                      and c["verify"]["txid"] != first["verify"]["txid"]), None)
        if other is not None:
            cases.append({"label": "signed, but a different transaction",
                          "verify": first["verify"],
                          "psbt_base64": other["psbt_base64"],
                          "expect": {"txMatches": False, "complete": False}})
    return cases


def pick_scenarios(index: dict) -> list:
    """One small, one middling and the largest transaction on offer.

    Size is what moves the interesting variables: seq_len, whether a payload is
    single-part at all, and how many digits the sequence number carries.
    """
    scenarios = sorted(index["scenarios"], key=lambda s: s["psbt_bytes"])
    if not scenarios:
        return []
    picks = {scenarios[0]["id"]: scenarios[0],
             scenarios[len(scenarios) // 2]["id"]: scenarios[len(scenarios) // 2],
             scenarios[-1]["id"]: scenarios[-1]}
    return list(picks.values())


FRESH_NETWORKS = ["main", "test"]
# Any height will do; the test only needs the same one on both sides.
FRESH_TIP_HEIGHT = 978085
# crypto-output script expression tags per multisig script type (407 is sortedmulti)
FRESH_DESCRIPTOR_TAGS = {"P2WSH": [401, 407], "P2SH-P2WSH": [400, 401, 407],
                         "P2SH": [400, 407]}


def fresh_descriptor_problems(session: dict, psbt: PSBT) -> list:
    """A multisig session's descriptor, held to urtypes and embit: the same CBOR and
    UR that urtypes builds from the psbt's global xpubs (the keystores, in order),
    and text that derives every input's script."""
    from embit.descriptor import Descriptor
    from urtypes.crypto import (CoinInfo, HDKey, Keypath, MultiKey, Output,
                                SCRIPT_EXPRESSION_TAG_MAP)
    from common.keys import _path_components

    problems = []
    hdkeys = []
    for xpub, der in psbt.xpubs.items():
        path = "m/" + "/".join(f"{c - 0x80000000}h" if c >= 0x80000000 else str(c)
                               for c in der.derivation)
        components = _path_components(path)
        props = {"key": xpub.key.serialize(), "chain_code": xpub.chain_code,
                 "origin": Keypath(components, der.fingerprint, len(components)),
                 "parent_fingerprint": xpub.fingerprint}
        if session["network"] != "main":
            props["use_info"] = CoinInfo(type=None, network=1)
        hdkeys.append(HDKey(props))
    tags = FRESH_DESCRIPTOR_TAGS[session["script_type"]]
    output = Output([SCRIPT_EXPRESSION_TAG_MAP[t] for t in tags],
                    MultiKey(session["threshold"], ec_keys=[], hd_keys=hdkeys))
    if output.to_cbor().hex() != session["descriptor"]["cbor_hex"]:
        problems.append("descriptor CBOR differs from urtypes'")
    encoder = UREncoder(UR("crypto-output", output.to_cbor()), 2000, 0, 10)
    if encoder.next_part() != session["descriptor"]["ur"]:
        problems.append("descriptor UR differs from common/ur2's")
    descriptor = Descriptor.from_string(session["descriptor"]["text"])
    for i, inp in enumerate(psbt.inputs):
        der = next(iter(inp.bip32_derivations.values())).derivation
        derived = descriptor.derive(der[-1], branch_index=der[-2]).script_pubkey()
        if derived != inp.utxo.script_pubkey:
            problems.append(f"descriptor text does not derive input {i}")
    return problems


# Sessions with the page's options set, so the WASM build is held to CPython on those
# paths too: live fee rates (mempool.space's answer on 2026-11-29, in msat/vB), and
# the settings under More options.
FRESH_LIVE_RATES = {"fastest": 1505, "half_hour": 813, "hour": 342, "economy": 200,
                    "minimum": 100}
FRESH_OPTION_CASES = [
    ("P2WPKH", {"fee_rates": FRESH_LIVE_RATES}),
    ("P2TR", {"fee_rates": FRESH_LIVE_RATES, "inputs": 4, "recipients": 2,
              "index_range": [200, 1999], "words": 24}),
    ("P2PKH", {"amount": 12345678, "change": True, "inputs": 3, "fee_rate": 2500}),
    ("P2WPKH", {"fee_rates": FRESH_LIVE_RATES, "fee_rate": 1000}),
    ("P2SH-P2WPKH", {"amount": 250000000, "change": False, "recipients": 3,
                     "passphrase": "Test passphrase: ~`'\"\\ 123"}),
    ("P2WSH", {"fee_rates": FRESH_LIVE_RATES, "policy": [3, 5], "inputs": 6,
               "index_range": [20, 199], "amount": 10000}),
]


def build_fresh_cases() -> list:
    sys.path.insert(0, os.path.join(ROOT, "tools", "wasm", "mpy"))
    import freshkey

    runs = []
    for script_type in freshkey.SINGLE_SIG + freshkey.MULTISIG:
        for network in FRESH_NETWORKS:
            runs.append((f"fresh {script_type} {network}", script_type, network, {}))
    for script_type, options in FRESH_OPTION_CASES:
        runs.append((f"fresh {script_type} main {json.dumps(options, sort_keys=True)}",
                     script_type, "main", options))

    cases = []
    for label, script_type, network, options in runs:
        rand_hex = hashlib.sha512(label.encode()).hexdigest()
        session = freshkey.session(rand_hex, script_type, network, FRESH_TIP_HEIGHT,
                                   options)

        # The browser's verification data and summary must be exactly what the
        # build computes for the same PSBT, so the scan step means the same thing
        # for a fresh key as for a demo seed.
        psbt = PSBT.from_string(session["psbt_base64"])
        signer = SimpleNamespace(name=session["seed_name"],
                                 fingerprint=session["master_fingerprint"],
                                 mnemonic=session["mnemonic"], network=network,
                                 passphrase=session["passphrase"])
        assert session["verify"] == verification_data(psbt, [signer], 1), label
        assert session["summary"] == summarize(psbt, network), label
        if session["descriptor"]:
            problems = fresh_descriptor_problems(session, psbt)
            assert not problems, f"{label}: {problems}"

        # The device's side: signed the way a SeedSigner signs, and once more
        # over the same digest with a different nonce.
        signed = sign_psbt(session["psbt_base64"], [session["mnemonic"]], network,
                           session["passphrase"])
        renonced = renonce(signed, session["mnemonic"], network,
                           session["verify"]["inputs"][0]["sighash"], session["passphrase"])
        cases.append({"label": label, "rand_hex": rand_hex,
                      "script_type": script_type, "network": network,
                      "tip_height": FRESH_TIP_HEIGHT, "options": options,
                      "session": session, "signed_psbt_base64": signed,
                      "renonced_psbt_base64": renonced})
    return cases


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args()

    if not os.path.isdir(DIST):
        sys.exit(f"{DIST} not found; run `python -m tools.build_site` first.")

    index = load_index()
    cases = []
    for scenario in pick_scenarios(index):
        raw = scenario_psbt(scenario["id"])
        for density, max_fragment in FORMATS["ur"]["densities"].items():
            case = build_case(scenario["id"], raw, density, max_fragment)
            cases.append(case)
            print(f"  {scenario['id']:<44s} {density:<7s} "
                  f"{len(raw):>7,}B  seq_len {case['seq_len']:>3}  "
                  f"{len(case['parts'])} parts")

    print()
    signing = build_signing_cases(index)
    for case in signing:
        print(f"  {case['label']}")

    print()
    fresh = build_fresh_cases()
    for case in fresh:
        print(f"  {case['label']}")

    with open(args.out, "w") as f:
        json.dump({"min_fragment": MIN_FRAGMENT_BYTES, "cases": cases,
                   "signing": signing, "fresh": fresh}, f)
    print(f"\nWrote {args.out} ({os.path.getsize(args.out) / 1024:.0f} KiB)")


if __name__ == "__main__":
    main()
