"""The demo transaction matrix.

Static hosting means every PSBT has to exist before anyone loads the page, so
"configurable" is a bounded matrix presented as pickers rather than arbitrary
runtime construction. The matrix is deliberately shaped rather than a full cross
product (which would be ~340 cases, most of them redundant):

  * a **full cross** of all seven script types x all four output shapes at the
    default input count: this is the "what does each wallet type look like"
    axis, and it's the one people actually poke at;
  * an **input-count sweep** on the two representative types only, because input
    count is really a QR-payload-size axis and doesn't interact with script type
    in any way a demo reveals. 30 inputs is the usual stress test; 100 is the
    extreme.

Both are built for both networks.
"""
from dataclasses import dataclass, field

from common import script_types
from common.attack_psbt import (NEGATIVE_FEE_OVERRUN, PR1047_CASES,
                                PR995_CLAIMED_INPUT_VALUE, PR995_REAL_INPUT_VALUE,
                                PR995_TAMPER_DELTA)
from common.op_return_psbt import BURNED_SATS
from common.psbt import FEE, IN_VALUE

DEFAULT_NUM_INPUTS = 3

# Wallet fixture to use for each script type (base name; `_testnet` is appended
# for the test network).
WALLET_FOR_SCRIPT_TYPE = {
    "P2WPKH": "ss_native_segwit",
    "P2SH-P2WPKH": "ss_nested_segwit",
    "P2TR": "ss_taproot",
    "P2PKH": "ss_legacy",
    "P2WSH": "2of3_p2wsh",
    "P2SH-P2WSH": "2of3_p2sh_p2wsh",
    "P2SH": "2of3_p2sh",
}

# Input counts swept on the two representative script types.
SWEEP_SCRIPT_TYPES = ["P2WPKH", "P2WSH"]
SWEEP_INPUT_COUNTS = [1, 2, 5, 20, 30, 100]

OUTPUT_SHAPE_LABELS = {
    "change": "Send with change",
    "full_spend": "Full spend (no change)",
    "self_transfer": "Self-transfer",
    "multi_recipient": "Three recipients + change",
}

OUTPUT_SHAPE_BLURBS = {
    "change": "One external recipient, the remainder back to the wallet as change, "
              "plus the network fee.",
    "full_spend": "Sweeps the whole balance to one external recipient, no change "
                  "output at all.",
    "self_transfer": "Pays back to the wallet's own receive address rather than a "
                     "third party. SeedSigner counts both outputs as change.",
    "multi_recipient": "A batched payment: three separate external recipients plus "
                       "change.",
}


@dataclass
class Scenario:
    id: str
    wallet: str
    script_type: str
    num_inputs: int
    output_shape: str
    network: str
    title: str
    blurb: str
    is_default: bool = False
    tags: list = field(default_factory=list)
    # Adversarial / malformed test scenarios. None on the ordinary demo
    # transactions. `pr` groups them by the SeedSigner PR they exercise (each PR
    # gets its own picker toggle); `attack` selects the forgery builder;
    # `load_seed` overrides which seed the "Load the seed" step presents (the
    # point of the wrong-seed case); `expected*` describe what the device should
    # do so the sample is useful to run on hardware.
    pr: str = None                     # "1013" | "1032" | "1044" | "1040" | "1046"
                                       # | "1047" | "995" | "1041" | "1060" | "1073"
                                       # | "1042" | "1043" | "1087" | "1088"
                                       # | "dev"
    attack: str = None
    load_seed: str = None
    expected: str = None
    expected_screen: str = None
    # What the device does with this psbt, so the banner can phrase it correctly:
    #   refuse  aborts to a warning screen (expected_screen names it)
    #   warn    shows a warning screen (expected_screen names it), then lets the user
    #           continue to sign
    #   error   aborts to the generic error screen (unsupported input)
    #   spend   parses fine; the output is shown as a payment out, not change
    #   change  parses fine; the output is shown as change (correctly, or as a
    #           documented limit; expected_screen says which)
    #   display parses fine; the point is what the device puts on screen
    #   descriptor parses fine; the device objects to the descriptor the scenario
    #           presents, once it is scanned (expected_screen names the screen)
    #   unverified parses fine; the change screen marks the change unverified
    #           (expected_screen names its title), and skipping verification brings
    #           up a Caution screen
    outcome: str = None
    # The descriptor the descriptor step presents, where a scenario needs a particular
    # one rather than its own wallet's (PR #1087): "wallet" for the wallet's own,
    # "wallet:<name>" for another fixture wallet's, or a build_test_descriptor kind
    # for a forgery. `descriptor_note` is the step's hint, saying which one it is.
    descriptor: str = None
    descriptor_note: str = None
    # Whether a multisig test scenario offers the descriptor step; see
    # offers_descriptor_step. None follows the outcome.
    descriptor_step: bool = None
    # Rendered under the site's "What's in this transaction?" table, only where that
    # table gets a number wrong. It reads the psbt's own fields, so for PR #995's
    # amount lies it makes the same mistake a device without the fix makes. The
    # blurb, shown in the banner above the QR, stays about the device.
    summary_note: str = None


def _make(script_type, shape, num_inputs, network, is_default=False):
    info = script_types.get(script_type)
    base_wallet = WALLET_FOR_SCRIPT_TYPE[script_type]
    wallet = base_wallet if network == "main" else f"{base_wallet}_testnet"
    suffix = "" if network == "main" else "-testnet"
    sid = f"{base_wallet}-{shape}-{num_inputs}in{suffix}"
    inputs_label = f"{num_inputs} input" + ("s" if num_inputs != 1 else "")
    title = f"{info.label}: {OUTPUT_SHAPE_LABELS[shape]}"
    blurb = f"{inputs_label}. {OUTPUT_SHAPE_BLURBS[shape]}"
    tags = [info.sig_type, info.label]
    if num_inputs >= 20:
        tags.append("stress test")
    return Scenario(id=sid, wallet=wallet, script_type=script_type,
                    num_inputs=num_inputs, output_shape=shape, network=network,
                    title=title, blurb=blurb, is_default=is_default, tags=tags)


def all_scenarios(networks=("main", "test")) -> list:
    out, seen = [], set()
    for network in networks:
        # Full cross at the default input count.
        for script_type in script_types.SCRIPT_TYPES:
            for shape in OUTPUT_SHAPE_LABELS:
                is_default = (network == "main" and script_type == "P2WPKH"
                              and shape == "change")
                s = _make(script_type, shape, DEFAULT_NUM_INPUTS, network, is_default)
                out.append(s)
                seen.add(s.id)
        # Input-count sweep on the representative types.
        for script_type in SWEEP_SCRIPT_TYPES:
            for n in SWEEP_INPUT_COUNTS:
                s = _make(script_type, "change", n, network)
                if s.id not in seen:
                    out.append(s)
                    seen.add(s.id)
    return out


def default_scenario(scenarios: list) -> Scenario:
    return next(s for s in scenarios if s.is_default)


# --- adversarial / malformed test scenarios ----------------------------------
#
# Hidden behind per-PR "show test scenarios" toggles in the picker. These are NOT
# part of the demo; each exists to run against a build of the named PR on real
# hardware and watch the device reject it. Deliberately small and curated, and
# mainnet only (the checks are network-agnostic and the demo defaults to mainnet).

# The seed the forgeries impersonate: the honest signer of the single-sig test
# wallets and a cosigner of the multisig one, so "load this seed" is unambiguous.
TEST_VICTIM_SEED = "alice"
# A seed that is NOT a key in the native-segwit test wallet, for "Seed Can't Sign".
TEST_DECOY_SEED = "bob"

# One picker toggle per PR, in listing order. `blurb` heads the group so a tester
# knows what the whole set probes.
TEST_PR_GROUPS = [
    {
        "pr": "1013",
        "label": "PR #1013: ownership scan",
        "url": "https://github.com/seedsigner/seedsigner/pull/1013",
        "blurb": ("Re-derive every claim of this seed's fingerprint and reject a psbt "
                  "that names our fingerprint on a key the seed cannot derive."),
    },
    {
        "pr": "1032",
        "label": "PR #1032: change output ownership",
        "url": "https://github.com/seedsigner/seedsigner/pull/1032",
        "blurb": ("An output counts as change only when the script rebuilt from this "
                  "seed matches what the output commits to. Contradictions and "
                  "malformed derivation bookkeeping are refused."),
    },
    {
        "pr": "1044",
        "label": "PR #1044: every claim held to the script",
        "url": "https://github.com/seedsigner/seedsigner/pull/1044",
        "blurb": ("A multisig output may claim this seed more than once. Every claim is "
                  "now held to the committed script, so a decoy key of ours is refused "
                  "wherever the psbt lists it, not only when it is listed first."),
    },
    {
        "pr": "1040",
        "label": "PR #1040: fingerprint consistency",
        "url": "https://github.com/seedsigner/seedsigner/pull/1040",
        "blurb": ("A key's derivation entry and the global xpub that derives it both name "
                  "a fingerprint. When they disagree the psbt contradicts itself and is "
                  "refused; an all-zero fingerprint is a missing value, not a second answer."),
    },
    {
        "pr": "1046",
        "label": "PR #1046: nested change with no redeem script",
        "url": "https://github.com/seedsigner/seedsigner/pull/1046",
        "blurb": ("A nested single sig output may leave out its redeem script, which "
                  "makes it look like plain p2sh and drops it out of the change check "
                  "entirely. Such an output is now rebuilt from this seed, whatever the "
                  "psbt claims about it, and either counted as change or refused."),
    },
    {
        "pr": "1047",
        "label": "PR #1047: input scripts",
        "url": "https://github.com/seedsigner/seedsigner/pull/1047",
        "blurb": ("A p2sh or p2wsh input commits to a script by its hash, so the psbt has "
                  "to supply that script and it has to hash correctly. An input carrying "
                  "a missing, wrong, or extra script is refused, whoever the input "
                  "belongs to."),
    },
    {
        "pr": "995",
        "label": "PR #995: input amounts",
        "url": "https://github.com/seedsigner/seedsigner/pull/995",
        "blurb": ("Fee is inputs minus outputs, so an input amount the device cannot prove "
                  "lets a coordinator display any fee it likes. Legacy inputs are the worst "
                  "case: their signatures commit no amount, so the lie survives signing and "
                  "the difference burns as miner fee."),
    },
    {
        "pr": "1041",
        "label": "PR #1041: outputs exceed inputs",
        "url": "https://github.com/seedsigner/seedsigner/pull/1041",
        "blurb": ("A transaction cannot pay out more than it takes in. embit computes "
                  "the fee as inputs minus outputs and does not check the sign, so "
                  "without this the device reviews the transaction quoting a negative "
                  "fee."),
    },
    {
        "pr": "1060",
        "label": "PR #1060: input claims",
        "url": "https://github.com/seedsigner/seedsigner/pull/1060",
        "blurb": ("Anyone holding the account xpub can derive this seed's keys and write a "
                  "true claim of ours where it does not belong. A key of ours on an input "
                  "must now be one the input's script really uses. Milder findings wait "
                  "until the outputs are read, so an attack there is the one reported."),
    },
    {
        "pr": "1073",
        "label": "PR #1073: change paths",
        "url": "https://github.com/seedsigner/seedsigner/pull/1073",
        "blurb": ("Proving a change output pays this seed does not prove your wallet will "
                  "ever look for it. Change must now come back to the wallet the inputs "
                  "spend from, on its receive or change branch, at an ordinary address "
                  "index. Change far past the inputs' address indexes gets a warning."),
    },
    {
        "pr": "1042",
        "label": "PR #1042: OP_RETURN push encodings",
        "url": "https://github.com/seedsigner/seedsigner/pull/1042",
        "blurb": ("No forgery. Most carry an OP_RETURN encoded a different legal way; "
                  "before the fix the payload was read at a fixed offset that only "
                  "OP_PUSHDATA1 satisfies, so every other encoding lost or gained a "
                  "byte at the front. The last three carry a malformed OP_RETURN, which "
                  "the device now refuses instead of showing. Fixes issue #963."),
    },
    {
        "pr": "1043",
        "label": "PR #1043: OP_RETURN display and accounting",
        "url": "https://github.com/seedsigner/seedsigner/pull/1043",
        "blurb": ("What the device does with an OP_RETURN once it has parsed it. "
                  "Before the fix only the last of several survived the parse, sats "
                  "attached to one were added to no total so the amounts on screen "
                  "stopped adding up to the inputs, and the payload was drawn with no "
                  "bound on its size."),
    },
    {
        "pr": "1087",
        "label": "PR #1087: descriptor checked against the inputs",
        "url": "https://github.com/seedsigner/seedsigner/pull/1087",
        "blurb": ("Without global xpubs the device can confirm only your own key in a "
                  "multisig change output, and leaves the other keys to the descriptor "
                  "you scan, which a coordinator can forge. A scanned descriptor must "
                  "now be sortedmulti() with every key ranged on /<0;1>/*, and must "
                  "derive the inputs before it can verify change. Change whose keys "
                  "are not BIP-67 sorted is refused, and with global xpubs, change must "
                  "hold its keys at one branch and address index."),
    },
    {
        "pr": "1088",
        "label": "PR #1088: unverified multisig change",
        "url": "https://github.com/seedsigner/seedsigner/pull/1088",
        "blurb": ("A multisig change screen now says whether the change is verified. "
                  "When the psbt's global xpubs trace every key in the inputs, the "
                  "device has already checked the change and the screen is unchanged. "
                  "Without them it can confirm only your own key, so the change is "
                  "marked unverified and skipping its verification brings up a Caution "
                  "screen."),
    },
    {
        "pr": "dev",
        "label": "dev: current behavior",
        "url": "https://github.com/seedsigner/seedsigner/tree/dev",
        "blurb": ("Not tied to a hardening PR. These record what the current dev build "
                  "does with a psbt, so what they document can change as PRs land."),
    },
]

# script_type -> (short family name, wallet fixture base name), for PR #1013.
TEST_SCRIPT_FAMILIES = [
    ("P2WPKH", "Native SegWit"),
    ("P2TR", "Taproot"),
    ("P2WSH", "Multisig (2-of-3)"),
]

_ATTACK_DEFS = {  # PR #1013
    "fake_change": {
        "label": "Fake change attack",
        "expected_screen": "Suspicious Transaction / Likely an Attack!",
        "expected": "Device should refuse it as likely an attack.",
        # Single-key families (native segwit, taproot): the scriptPubKey is
        # repointed at the attacker, so the funds really leave.
        "blurb": ("An output is dressed up as change back to your own wallet, but the "
                  "key it names is one your seed does not own, so the funds actually "
                  "leave to an attacker. The device re-derives the key and the claim "
                  "collapses."),
        # Multisig: the real change script is left in place (the funds return to
        # your own 2-of-3); only the ownership claim is forged. This is the case
        # 0.8.7 misses, because it checks the script, not the claimed key.
        "blurb_multisig": ("The output really is your own change, back to your 2-of-3, "
                           "so no funds move. But the psbt annotates it with a key your "
                           "seed cannot derive, a false ownership claim that nothing in "
                           "0.8.7 objects to."),
    },
    "bad_input": {
        "label": "Malformed input ownership",
        "expected_screen": "Transaction Problem",
        "expected": "Device should reject it as a malformed transaction.",
        "blurb": ("An input claims your fingerprint on a key your seed does not derive. "
                  "It gains an attacker nothing (it is unsignable either way), so the "
                  "device treats it as broken data rather than an attack."),
    },
    "wrong_seed": {
        "label": "Wrong seed loaded",
        "expected_screen": "Seed Can't Sign",
        "expected": "Device should say this seed can't sign it.",
        "blurb": ("A perfectly ordinary, honest transaction, for a wallet this seed is "
                  "not part of. Load the decoy seed and the device finds no input it "
                  "can sign."),
    },
}


def _make_test(attack, script_type, family):
    info = script_types.get(script_type)
    base_wallet = WALLET_FOR_SCRIPT_TYPE[script_type]
    d = _ATTACK_DEFS[attack]
    slug = script_type.lower().replace("-", "_")
    sid = f"test-{attack.replace('_', '-')}-{slug}"
    # Some forgeries behave differently for multisig (see fake_change: single-key
    # families redirect the funds, multisig does not), so a per-family blurb wins.
    blurb = d["blurb_multisig"] if (info.is_multisig and "blurb_multisig" in d) else d["blurb"]
    load_seed = TEST_DECOY_SEED if attack == "wrong_seed" else TEST_VICTIM_SEED
    return Scenario(
        id=sid, wallet=base_wallet, script_type=script_type,
        num_inputs=DEFAULT_NUM_INPUTS, output_shape="change", network="main",
        title=f"⚠ {d['label']} ({family})", blurb=blurb, is_default=False,
        tags=["test", d["label"], info.label],
        pr="1013", attack=attack, load_seed=load_seed,
        expected=d["expected"], expected_screen=d["expected_screen"], outcome="refuse",
    )


# PR #1032, #1044, and #1040: one def list per PR. Each entry pins the forgery
# builder (common/attack_psbt.build_test_psbt), the wallet it runs on, and the
# expected outcome. Most refuse to a warning screen; some parse fine but classify
# the output (spend, or change: correctly, or for a documented limitation).
# `screen` is the label a tester looks for; `outcome` tells the banner how to
# phrase it.
_ATTACK_SCREEN = "Suspicious Transaction / Likely an Attack!"
_PROBLEM_SCREEN = "Transaction Problem"
# The controller's catch-all for an exception no view handles: title / headline,
# where the headline is the exception's type.
_ERROR_SCREEN = "System Error / RuntimeError"
_CANT_SIGN_SCREEN = "Seed Can't Sign"
_NOT_YET_SCREEN = "Not Yet Implemented"
_UNSAFE_PATH_SCREEN = "Suspicious Transaction / Unsafe Derivation Path"
_DISTANT_SCREEN = "Distant Address"
_SPEND_RESULT = "Shown as a payment, not change"
_CHANGE_RESULT = "Shown as change (a limitation)"
_CHANGE_OK_RESULT = "Shown as change (correct)"
_OP_RETURN_SCREEN = "OP_RETURN"
_WRONG_DESCRIPTOR_SCREEN = "Wrong Descriptor / Descriptor Mismatch"
_UNSUPPORTED_DESCRIPTOR_SCREEN = "Caution / Unsupported Descriptor"
_VERIFICATION_FAILED_SCREEN = "Suspicious Transaction / Address Verification Failed"

_REFUSE = "Device should refuse it as likely an attack."
_MALFORMED = "Device should reject it as a malformed transaction."
_ERROR = "Device should abort to the System Error screen."
_SPEND = "Device should show the output as a payment out, not change."
_CHANGE = "Without a descriptor the device shows it as change; load the descriptor to catch it."
_CHANGE_OK = "Device should parse it and show the output as change."
_CHANGE_NO_XPUBS = "With no global xpubs there is nothing to compare, so the device shows it as change."
_UNVERIFIED = "Device should discard it: the input amounts cannot be confirmed."
_CANT_SIGN = "Device should say this seed can't sign it."
_UNSUPPORTED = "Device should refuse it as not yet supported."
_MIXED_WALLETS = "Device should discard it: it cannot tell which of the inputs' wallets is real."
_DISPLAY = "Device should parse it and show the OP_RETURN screen."
_DESCRIPTOR_REFUSED = "Device should object to the descriptor once it is scanned."
_PR1088_UNVERIFIED = ("Device should mark the change unverified and show a Caution "
                      "screen if you skip verifying it.")

# `expected` serves two readers: whoever maintains these definitions, and the
# tester holding the device. Most of them only restate `outcome` and the screen
# name, which the banner already prints, and on-screen text here is deliberately
# minimal, so those are not shipped to the site. An expectation reaches the page
# only when it says something a tester cannot read off the screen title: that a
# refusal is a known gap rather than the right answer, or what to load to catch
# what the device just missed.
_OBVIOUS_EXPECTATIONS = frozenset({
    _REFUSE, _MALFORMED, _ERROR, _SPEND, _CHANGE_OK, _UNVERIFIED, _CANT_SIGN,
    _UNSUPPORTED, _MIXED_WALLETS, _DISPLAY, _DESCRIPTOR_REFUSED, _PR1088_UNVERIFIED,
})


def tester_note(scenario) -> str:
    """The scenario's expectation, or None where it only restates the screen."""
    if scenario.expected in _OBVIOUS_EXPECTATIONS:
        return None
    return scenario.expected


# Outcomes after which a build with the fix never reaches a change screen, so it never
# asks for a descriptor
_NO_CHANGE_SCREEN = frozenset({"refuse", "error", "spend"})


def offers_descriptor_step(scenario) -> bool:
    """Whether a multisig test scenario offers its descriptor step: only where a build
    with the fix asks for the descriptor, or where the scenario sets descriptor_step
    because its account of a build without the fix needs one scanned."""
    if scenario.descriptor_step is not None:
        return scenario.descriptor_step
    return scenario.outcome not in _NO_CHANGE_SCREEN


# Icon by outcome: a warning triangle where the device stops or warns, an arrow where
# the output leaves as a spend, an info mark where it is (mis)counted as change or
# where what matters is what a screen shows.
_ICON = {"refuse": "⚠", "warn": "⚠", "error": "⚠", "spend": "→", "change": "ℹ",
         "display": "ℹ", "descriptor": "⚠", "unverified": "⚠"}

_PR1032_DEFS = [
    # --- refusals: ownership contradictions (attack warning) -----------------
    {"kind": "contradiction_singlesig", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Fake change pays another key", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("It is labeled as change back to this seed, but the scriptPubKey pays a "
               "key you do not own, so the funds really leave.")},
    {"kind": "contradiction_pays_us_claims_other", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change claims a stranger's key", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("It really is your change and the script pays your key, but the derivation "
               "entry claims a stranger's fingerprint. Any wrong ownership claim is refused.")},
    {"kind": "contradiction_taproot_claims_other", "script_type": "P2TR", "family": "Taproot",
     "label": "Taproot change claims a stranger", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("It really is your taproot change and the output pays your internal key, "
               "but the derivation entry claims a stranger's fingerprint. Any wrong "
               "ownership claim is refused.")},
    {"kind": "contradiction_multisig", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Fake change to a foreign multisig", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("It is labeled as change back to this seed, but it pays an attacker's "
               "2-of-3 that holds none of your keys, so the funds really leave.")},
    {"kind": "contradiction_multisig_unclaimed", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change hidden behind relabeled fingerprints", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("It really is your own change output, but every derivation fingerprint is "
               "relabeled to a stranger's, hiding that it belongs to you.")},
    {"kind": "contradiction_multisig_decoy_first", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Decoy key listed first", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A genuine multisig change output, plus a decoy entry, a key you own that "
               "is not in the script, listed first. The recorded key is not in the "
               "committed script.")},
    {"kind": "contradiction_multisig_bad_script", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Supplied script is not the committed one", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("Only the scriptPubKey is repointed at a stranger's 2-of-3; the supplied "
               "witness script and every entry are kept, so the script no longer hashes "
               "to what the output commits to.")},

    # --- refusals: malformed derivation bookkeeping ("Transaction Problem") ---
    {"kind": "surplus_singlesig", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Surplus derivation paths (single-key)", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("It is a valid change output back to this seed, but it lists two "
               "derivation paths for a single-key script.")},
    {"kind": "surplus_multisig", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Surplus derivation paths (multisig)", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("It is a valid 2-of-3 change output, but it lists four derivation paths "
               "for a script that has only three keys.")},
    {"kind": "surplus_taproot", "script_type": "P2TR", "family": "Taproot",
     "label": "Surplus internal keys (taproot)", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("It is a valid taproot change output, but it claims two internal keys "
               "where there can be only one.")},
    {"kind": "mixed_types", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Mixed derivation path types", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("It is a valid change output, but its scope lists derivation paths in "
               "both the ecdsa and taproot maps, which no script type can use.")},

    # --- accepted, output correctly shown as a spend -------------------------
    {"kind": "multisig_external_spend", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Payment to another multisig", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("An honest payment to a different multisig, fully annotated with that "
               "wallet's own keys. None are yours, so it is a plain external spend.")},
    {"kind": "multisig_change_no_paths", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change with no derivation paths", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("Your real multisig change, with the derivation entries omitted (BIP-174 "
               "allows it). With no path to derive, the device cannot see your key in "
               "the script, so it over-reports the output as leaving.")},
    {"kind": "multisig_change_no_script", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change with no script", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("Your real multisig change, with the witness script omitted. With no "
               "script there is no m-of-n to match, so the output is shown as a spend.")},
    {"kind": "taproot_scripttree_internal", "script_type": "P2TR", "family": "Taproot",
     "label": "Taproot change with a script tree", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("Taproot change you own through the key path, but the address commits to a "
               "script tree the device does not yet parse, so it cannot confirm the "
               "output and shows it as a spend.")},
    {"kind": "taproot_scripttree_leaf", "script_type": "P2TR", "family": "Taproot",
     "label": "Taproot script-path change", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("A script-path-only taproot address whose leaf holds your key. The "
               "device does not yet parse script trees, so it cannot confirm the output "
               "and shows it as a spend.")},
    {"kind": "diff_quorum_xpubs", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Different quorum, global xpubs", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("The output pays a 2-of-3 that holds your key but swaps one cosigner for "
               "an outsider. With the wallet's global xpubs present, the mismatch is "
               "caught and the output is shown as a spend.")},
    {"kind": "diff_quorum_outsider_xpub", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Different quorum, outsider xpub supplied", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("The output pays a 2-of-3 that holds your key but swaps one cosigner for "
               "an outsider, and the outsider's xpub is in the global xpubs too. Every "
               "key resolves, but the cosigner set still differs, so it is shown as a "
               "spend.")},

    # --- accepted, shown as change (documented limitation) -------------------
    {"kind": "diff_quorum_no_xpubs", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Different quorum, no global xpubs", "outcome": "change",
     "screen": _CHANGE_RESULT, "expected": _CHANGE,
     "blurb": ("The output pays a 2-of-3 that holds your key but swaps one cosigner for "
               "an outsider, and the psbt carries no global xpubs. Without them the "
               "device cannot compare cosigners, so the matching shape lets it be "
               "shown as your change though it pays a different wallet. Load the "
               "descriptor to catch it.")},
]


# PR #1044: the PR's own test matrix, a decoy entry (a key this seed owns that is
# not in the output's script) in each placement, plus the stranger-padding case
# that still lands on the surplus count. Decoy-first and stranger-padding are
# unchanged from #1032 and reuse its builders; the blurbs lead with what a #1032
# build does so a tester can tell the two apart.
_PR1044_DEFS = [
    {"kind": "contradiction_multisig_decoy_first", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Decoy key listed first", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A genuine multisig change output, plus a decoy entry (a key you own that "
               "is not in the script) listed ahead of your real one. Already refused by "
               "#1032; unchanged here.")},
    {"kind": "decoy_last", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Decoy key listed last", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A genuine multisig change output, plus a decoy entry (a key you own that "
               "is not in the script) listed after your real one. A #1032 build stops at "
               "the first verified entry and only the surplus count objects, a plain "
               "\"Transaction Problem\". Now every claim is held to the script and the "
               "decoy is refused as an attack.")},
    {"kind": "decoy_substituted", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Decoy key in a cosigner's place", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A genuine multisig change output where a decoy entry (a key you own that "
               "is not in the script) replaces another cosigner's entry, so the output "
               "lists exactly three entries for three keys and the surplus count has nothing to say. A "
               "#1032 build shows this as change with no warning at all.")},
    {"kind": "surplus_multisig", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Padded with a stranger's entry", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A genuine change output plus one extra entry claiming a stranger's "
               "fingerprint. Nothing of yours is misdescribed, so this still lands on "
               "the surplus count, unchanged from #1032.")},
]

# PR #1040: the two fingerprint records for one key must agree. The check needs
# the global xpubs to have anything to compare, so these builders add the
# wallet's; one leaves them out on purpose to show the limitation.
_PR1040_DEFS = [
    {"kind": "cosigner_mismatch", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Cosigner fingerprint disagrees with its xpub", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("Honest change, global xpubs present, but one cosigner's entry on the "
               "change output names a different fingerprint than that cosigner's xpub. "
               "The key and path are right, so only the consistency check objects. "
               "Earlier builds ignore the mislabel and show change.")},
    {"kind": "cosigner_mismatch_input", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Cosigner fingerprint disagrees on an input", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("Honest change, global xpubs present, but one cosigner's entry on an "
               "input names a different fingerprint than that cosigner's xpub. The check "
               "walks inputs and outputs alike.")},
    {"kind": "singlesig_xpub_mismatch", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Global xpub fingerprint disagrees with its keys", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("Honest single-sig change with the wallet's global xpub added, then the "
               "xpub's fingerprint mislabeled. Every key entry is correct and claims "
               "your seed; only the xpub record disagrees.")},
    {"kind": "mismatch_beneath_contradiction", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Mismatch beneath a fake change", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("The #1032 fake change (the output pays an attacker's 2-of-3 while "
               "claiming your key) with a cosigner mislabel on an input as well. The "
               "fingerprint check runs last, so the device must report the attack, "
               "not the mismatch.")},
    {"kind": "cosigner_missing", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Cosigner fingerprint is all zeros", "outcome": "change",
     "screen": _CHANGE_OK_RESULT, "expected": _CHANGE_OK,
     "blurb": ("Honest change, global xpubs present, but one cosigner's entry on the "
               "change output carries the all-zero fingerprint a coordinator writes for a "
               "key it cannot identify. A missing value is not a second "
               "answer, so it is skipped and the output is correctly counted as change.")},
    {"kind": "cosigner_mismatch_no_xpubs", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Mismatch with no global xpubs", "outcome": "change",
     "screen": _CHANGE_RESULT, "expected": _CHANGE_NO_XPUBS,
     "blurb": ("Honest change where one cosigner's entry on the change output names the "
               "wrong fingerprint, but the psbt carries no global xpubs. "
               "With no second record there is nothing to compare, so the mislabel "
               "goes unnoticed and the output is shown as change.")},
]

# PR #995: the fee a device that trusts the forged amount displays, and the fee
# the transaction really pays. The lie replaces one input's honest IN_VALUE with
# PR995_CLAIMED_INPUT_VALUE while the non_witness_utxo it carries really pays
# PR995_REAL_INPUT_VALUE. Derived, never hardcoded, so the two cannot drift.
_PR995_OUTPUT_TOTAL = DEFAULT_NUM_INPUTS * IN_VALUE - FEE
_PR995_SHOWN_INPUT_TOTAL = PR995_CLAIMED_INPUT_VALUE + (DEFAULT_NUM_INPUTS - 1) * IN_VALUE
_PR995_REAL_INPUT_TOTAL = PR995_REAL_INPUT_VALUE + (DEFAULT_NUM_INPUTS - 1) * IN_VALUE
_PR995_SHOWN_FEE = _PR995_SHOWN_INPUT_TOTAL - _PR995_OUTPUT_TOTAL
_PR995_REAL_FEE = _PR995_REAL_INPUT_TOTAL - _PR995_OUTPUT_TOTAL

_PR995_FEE_LIE_BLURB = (
    f"Input 0's non-witness UTXO hashes to its txid and proves the input is worth "
    f"{PR995_REAL_INPUT_VALUE:,} sats, but a witness UTXO slipped in beside it claims "
    f"only {PR995_CLAIMED_INPUT_VALUE:,}. A device without the fix believes the witness "
    f"UTXO and shows a {_PR995_SHOWN_FEE:,}-sat fee, while the transaction really pays "
    f"{_PR995_REAL_FEE:,} sats to the miner. The cross-check refuses the disagreement.")

_PR995_FEE_LIE_NOTE = (
    f"Like a device without the fix, this table counts input 0 at the witness UTXO's "
    f"{PR995_CLAIMED_INPUT_VALUE:,} sats, so its fee is wrong: input 0 is really worth "
    f"{PR995_REAL_INPUT_VALUE:,} and the real fee is {_PR995_REAL_FEE:,} sats.")

_PR995_NO_PREV_TX_BLURB = (
    "Every input carries a witness UTXO and no non-witness UTXO at all, so not one "
    "input amount here can be proven from the psbt. These particular amounts are "
    f"honest, so a device without the fix shows the correct {FEE:,}-sat fee, with "
    "nothing to back it. A legacy sighash commits to no amount, which is why a "
    "coordinator that did lie here would still collect a valid signature.")

_PR995_TAMPERED_BLURB = (
    "Input 0's non-witness UTXO has its amount edited, so it no longer hashes to the "
    "txid the outpoint claims to spend. A device without the fix never hashes it, so "
    f"it counts the edited amount and shows a {FEE + PR995_TAMPER_DELTA:,}-sat fee "
    f"where the real fee is {FEE:,}.")

_PR995_TAMPERED_NOTE = (
    f"Like a device without the fix, this table counts the edited "
    f"{IN_VALUE + PR995_TAMPER_DELTA:,} sats for input 0, so its fee is wrong: the "
    f"coin the txid names holds {IN_VALUE:,} and the real fee is {FEE:,} sats.")

_PR995_DEFS = [
    {"kind": "legacy_fee_lie", "script_type": "P2PKH", "family": "Legacy",
     "label": "Forged input amount (single-sig)", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _UNVERIFIED,
     "blurb": _PR995_FEE_LIE_BLURB, "summary_note": _PR995_FEE_LIE_NOTE},
    {"kind": "legacy_fee_lie_multisig", "script_type": "P2SH", "family": "Legacy multisig (2-of-3)",
     "label": "Forged input amount (multisig)", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _UNVERIFIED,
     "blurb": _PR995_FEE_LIE_BLURB, "summary_note": _PR995_FEE_LIE_NOTE},
    {"kind": "legacy_no_prev_tx", "script_type": "P2PKH", "family": "Legacy",
     "label": "No non-witness UTXO (single-sig)", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _UNVERIFIED,
     "blurb": _PR995_NO_PREV_TX_BLURB},
    {"kind": "legacy_no_prev_tx_multisig", "script_type": "P2SH", "family": "Legacy multisig (2-of-3)",
     "label": "No non-witness UTXO (multisig)", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _UNVERIFIED,
     "blurb": _PR995_NO_PREV_TX_BLURB},
    {"kind": "legacy_prev_tx_tampered", "script_type": "P2PKH", "family": "Legacy",
     "label": "Non-witness UTXO doesn't match its txid (single-sig)", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _UNVERIFIED,
     "blurb": _PR995_TAMPERED_BLURB, "summary_note": _PR995_TAMPERED_NOTE},

    # The two shapes that crash a build without the check rather than merely
    # misreporting the fee. Nothing is forged in either: both are simply psbts
    # that cannot say what an input is worth.
    {"kind": "legacy_outpoint_out_of_range", "script_type": "P2PKH", "family": "Legacy",
     "label": "Outpoint index does not exist", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("Input 0's non-witness UTXO is genuine, but the input claims to "
               "spend an output one past the end of it, so no amount can be read for it "
               "at all. Checking the txid does not catch this, since the txid is "
               "correct and only the index is impossible. Without the check the first "
               "code to use that index is the code adding the amounts up, which fails "
               "on an unhandled error rather than reporting anything.")},
    {"kind": "legacy_no_utxo_data", "script_type": "P2PKH", "family": "Legacy",
     "label": "No input amount data at all", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("Input 0 carries neither a non-witness UTXO nor a witness UTXO, so the "
               "psbt says nothing at all about what it is worth: there is not even a "
               "claim to disbelieve. Without the check this one also aborts on an "
               "unhandled error, part way through reading the input.")},
]


# PR #1046: nested single sig change whose redeem script is omitted. BIP-174 makes
# that field optional and BlueWallet's BIP-49 wallets really do leave it out, so the
# first case is an ordinary transaction rather than a forgery. Candidacy rests on
# three conditions: nested single sig inputs, an output that parses as plain p2sh,
# and an output that omits its redeem script. The last three cases pin those, each
# paying another wallet of this same seed so that the condition under test is the
# only thing keeping the output a spend.
_PR1046_DEFS = [
    {"kind": "nested_change_no_redeem", "script_type": "P2SH-P2WPKH", "family": "Nested SegWit",
     "label": "Own change, redeem script omitted", "outcome": "change",
     "screen": _CHANGE_OK_RESULT, "expected": _CHANGE_OK,
     "blurb": ("Your own nested single sig change, with the optional redeem script left "
               "out, which is what BlueWallet emits. Nothing is forged. Before the fix "
               "the output looked like plain p2sh, missed the change check and was shown "
               "as a payment out to a stranger; now it is counted as change.")},
    {"kind": "nested_change_repointed", "script_type": "P2SH-P2WPKH", "family": "Nested SegWit",
     "label": "Claims your key, pays an attacker", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("Nested single sig change with its redeem script omitted, but the "
               "scriptPubKey repointed at an attacker's nested address. The derivation "
               "entry still truthfully names a key you own, so the claim and the script "
               "contradict each other. Before the fix this passed as an ordinary "
               "external spend and the contradiction was never looked at.")},
    {"kind": "nested_change_pays_us_lists_other", "script_type": "P2SH-P2WPKH", "family": "Nested SegWit",
     "label": "Pays your key, names someone else's", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("Nested single sig change with its redeem script omitted. The output "
               "really is your change address, but its entry names a stranger's key and fingerprint at the same path. "
               "The rebuild uses the path, not the name, so the output is reached and "
               "the disagreement refused. Earlier builds, including the first revision "
               "of this PR, showed it as a payment out to your own address.")},
    {"kind": "bare_p2sh_two_entries", "script_type": "P2SH-P2WPKH", "family": "Nested SegWit",
     "label": "Bare p2sh listing two of your keys", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A bare p2sh output listing two derivation entries, both genuinely yours. "
               "One key cannot own two paths, so once the output is admitted to the "
               "rebuild the single sig surplus check refuses it. The first revision of this PR kept it out "
               "of the rebuild entirely and showed it as a payment out.")},
    {"kind": "bare_p2sh_unclaimed", "script_type": "P2SH-P2WPKH", "family": "Nested SegWit",
     "label": "Bare p2sh claiming nobody", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("A bare p2sh output with no derivation entries at all, under nested "
               "single sig inputs. With its redeem script omitted it qualifies for the "
               "rebuild, but with no path to derive from there is nothing to compare "
               "against the scriptPubKey. Qualifying is not proof: it stays a payment "
               "out.")},
    {"kind": "other_wallet_nested_output", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Native segwit inputs paying your nested wallet", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("A payment from your native segwit wallet to your own nested segwit "
               "wallet, with the output's redeem script omitted. The output looks "
               "exactly like nested change with no redeem script, but the inputs are not nested single "
               "sig, so there is no rebuild to attempt. A payment out, correctly.")},
    {"kind": "other_wallet_native_output", "script_type": "P2SH-P2WPKH", "family": "Nested SegWit",
     "label": "Nested inputs paying your native segwit wallet", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("A payment from your nested wallet to your own native segwit wallet. That "
               "output names its key directly rather than hiding it behind a script "
               "hash, so it never looks like plain p2sh and the exception does not "
               "apply. A payment out, correctly.")},
    {"kind": "other_wallet_legacy_multisig_output", "script_type": "P2SH-P2WPKH", "family": "Nested SegWit",
     "label": "Nested inputs paying a multisig you are in", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("A payment from your nested wallet to a legacy 2-of-3 you are a cosigner "
               "of. It parses as plain p2sh just like nested change with no redeem "
               "script, but it supplies "
               "its redeem script, and a supplied script is exactly what the exception "
               "exists to cover the absence of. A payment out, correctly.")},
]


# PR #1047: every input must supply exactly the scripts its scriptPubKey commits to.
# The script type is not a free choice here, it is the variable under test, so each
# case reads its type from PR1047_CASES in common/attack_psbt.py rather than
# repeating it. `before` is what the PR's base, dev, does with the same psbt. It goes at
# the end of every blurb because that is what tells a tester whether the build in front
# of them has the fix. It is not a record of how releases behave, so re-measure it on
# dev whenever dev moves: #995 merging changed four of them.
_PR1047_MIXED = ("Before the fix the input's apparent type changed with the script "
                 "gone, so it aborted on \"Mixed inputs in the transaction\" instead.")
_PR1047_CRASH = ("Before the fix the extra witness script made the parser read this as "
                 "nested segwit multisig and then fail inside embit with a raw "
                 "\"Not a multisig script\" error.")
_PR1047_UNPROVEN = ("Before the fix the input missing its script read as legacy p2sh, "
                    "which must carry a non-witness UTXO. It has only a witness UTXO, so "
                    "it was refused on the attack screen instead.")
_PR1047_SILENT = "Before the fix the psbt parsed and the transaction was reviewed as normal."

_PR1047_DEFS = [
    # --- a script the input commits to is absent (correctness problem) -------
    {"kind": "missing_witness_p2wsh", "label": "Witness script omitted",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A native segwit multisig input whose witness script is left out. The "
               "scriptPubKey is only a hash of it, so with the script gone there is "
               "nothing to check and nothing to read the wallet policy from. " + _PR1047_MIXED)},
    {"kind": "missing_redeem_p2sh", "label": "Redeem script omitted",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A legacy p2sh multisig input with no redeem script. For legacy p2sh the "
               "redeem script is the multisig itself, so this is the whole script the "
               "input spends with. " + _PR1047_MIXED)},
    {"kind": "missing_redeem_nested_singlesig", "label": "Redeem script omitted",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A nested single sig input with no redeem script. Note this is the input "
               "side of the same omission PR #1046 handles on an output, where leaving "
               "it out is legal; on an input it is the one thing being checked. " + _PR1047_UNPROVEN)},
    {"kind": "missing_witness_nested_multisig", "label": "Witness script omitted",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A nested segwit multisig input missing the second of its two layers. The "
               "redeem script is present and commits to a witness script that is not "
               "there. " + _PR1047_UNPROVEN)},
    {"kind": "missing_redeem_nested_multisig", "label": "Redeem script omitted",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A nested segwit multisig input with its redeem script, the outer of its "
               "two layers, left out. This one is inert: the "
               "signature and the wallet policy both read the witness script, which is "
               "still correct, so nothing downstream is affected. It is refused because "
               "a rule about which script matters would move with the policy code. " + _PR1047_SILENT)},

    # --- a supplied script hashes to the wrong value (attack) ----------------
    {"kind": "wrong_witness_p2wsh", "label": "Witness script is a stranger's",
     "outcome": "refuse", "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A native segwit multisig input supplying a 2-of-3 that holds none of "
               "your keys. It does not hash to the scriptPubKey, so the input's own "
               "account of what it spends contradicts itself. " + _PR1047_SILENT)},
    {"kind": "wrong_redeem_p2sh", "label": "Redeem script is a stranger's",
     "outcome": "refuse", "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A legacy p2sh multisig input supplying a stranger's 2-of-3 as its redeem "
               "script. " + _PR1047_SILENT)},
    {"kind": "wrong_redeem_nested_singlesig", "label": "Redeem script is a stranger's",
     "outcome": "refuse", "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A nested single sig input whose redeem script wraps a key you do not "
               "own. " + _PR1047_SILENT)},
    {"kind": "wrong_witness_nested_multisig", "label": "Witness script is a stranger's",
     "outcome": "refuse", "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A nested segwit multisig input whose witness script does not hash to the "
               "redeem script that is supplied beside it. The inner of the two layers "
               "fails. " + _PR1047_SILENT)},
    {"kind": "wrong_redeem_nested_multisig", "label": "Redeem script is a stranger's",
     "outcome": "refuse", "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A nested segwit multisig input whose redeem script does not hash to the "
               "scriptPubKey, while its witness script is still correct. This one is "
               "inert: the signature and the wallet policy both read the witness script, "
               "so nothing downstream is affected. It is refused anyway, because a rule "
               "about which script matters would move with the policy code. " + _PR1047_SILENT)},

    # --- a script the input commits to nowhere (ungraded) --------------------
    {"kind": "extra_witness_p2sh", "label": "Extra witness script",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A legacy p2sh multisig input with a witness script added. Legacy p2sh "
               "commits to no witness script, so there is no hash it could be checked "
               "against. This is the shape that distorts the wallet policy. " + _PR1047_CRASH)},
    {"kind": "extra_redeem_p2wpkh", "label": "Extra redeem script",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A native segwit input with a redeem script added. The scriptPubKey names "
               "the key directly and commits to no script at all. " + _PR1047_SILENT)},
    {"kind": "extra_witness_nested_singlesig", "label": "Extra witness script",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A nested single sig input with a witness script added. Its redeem script "
               "is a p2wpkh, not a script hash, so nothing commits to a witness "
               "script. " + _PR1047_CRASH)},
    {"kind": "extra_redeem_p2wsh", "label": "Extra redeem script",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A native segwit multisig input with a redeem script added. Native segwit "
               "has no p2sh layer to commit to one. Inert, and refused because a script "
               "outside the input's commitments is provably foreign to it. " + _PR1047_SILENT)},

    # --- the rule applies to another party's input too -----------------------
    {"kind": "payjoin_ok", "label": "Collaborative spend, well formed",
     "outcome": "change", "screen": _CHANGE_OK_RESULT, "expected": _CHANGE_OK,
     "blurb": ("Two inputs: yours, and another party's that claims none of your keys, as "
               "a payjoin would. Every script is correct. Nothing should be refused "
               "here; this is the case that shows the new check leaves an honest "
               "collaborative spend alone.")},
    {"kind": "payjoin_missing_redeem", "label": "Their input omits its redeem script",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("A collaborative spend, as a payjoin would build, with the other party's "
               "redeem script left out. Whose input it is rests on the psbt's own claims, so exempting "
               "another party's input would let a coordinator claim the exemption for "
               "any input by stripping its derivation paths. " + _PR1047_UNPROVEN)},
    {"kind": "payjoin_finalized", "label": "Their input is already finalized",
     "outcome": "refuse", "screen": _PROBLEM_SCREEN,
     "expected": "Device refuses it, which is a known gap rather than the right answer.",
     "blurb": ("A collaborative spend where the other party has already finalized their "
               "input. Nothing is forged and nothing is wrong with the transaction: "
               "finalizing just moves the script into the final scriptSig and witness "
               "and clears the field the check reads, so an honest input looks like one "
               "that omitted its redeem script. The PR records this as a TODO, to "
               "recover the script from the final fields and verify it the same way. "
               "Until then it is refused. A build without the fix refuses it too, but "
               "on the attack screen: with its script cleared the input reads as legacy "
               "p2sh, which must carry a non-witness UTXO, and it has only a witness "
               "UTXO.")},
    {"kind": "payjoin_wrong_redeem", "label": "Their input supplies the wrong script",
     "outcome": "refuse", "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A collaborative spend where the other party's redeem script is built "
               "from their next address rather than the one their scriptPubKey commits "
               "to. Their input is checked exactly as yours would be. " + _PR1047_SILENT)},
]


# PR #1041: a negative fee. Not a forgery: every key claim in this psbt is honest
# and the change output is genuinely ours. Only the arithmetic is impossible, the
# outputs move more than the inputs hold. The check is a single comparison on the
# parsed fee, so it is script-type agnostic and one family is enough to exercise it.
_PR1041_DEFS = [
    {"kind": "negative_fee", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Outputs exceed inputs", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("An ordinary change transaction with its change output inflated "
               f"{NEGATIVE_FEE_OVERRUN:,} sats past what the inputs hold, so the fee "
               "comes out negative. Nothing about the keys is false; the transaction is "
               "simply impossible and no network would relay it. Before the fix the "
               "psbt parsed and the device reviewed it as normal, quoting a fee of "
               f"-{NEGATIVE_FEE_OVERRUN:,} sats.")},
]


# PR #1060: each claim of ours on an input is held to the script the input commits to.
# "Before the fix" is measured on dev, #1060's base now that #1047 has merged. A build
# without the fix parses all but the held and wrong-seed cases, then signs. The taproot
# refusals forge every input, so that build adds no signature at all and stops on
# "Signing Failed" after the review; the one-input merkle root case shows what happens
# when it can sign the rest.
_PR1060_HELD = ("Before the fix the milder finding was checked first and the device "
                "stopped on it, as \"Transaction Problem\" rather than an attack warning.")
_PR1060_SIGNING_FAILED = ("Before the fix the transaction was reviewed as normal and then "
                          "stopped on \"Signing Failed\", since embit added no signature.")
_PR1060_FAKE_CHANGE = ("Two problems. The change output claims your key at your change path "
                       "but pays someone else's, so the funds really leave. ")

_PR1060_DEFS = [
    # --- a true key of ours that the input's script does not use (attack) ----
    {"kind": "planted_claim", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Your key planted on their input", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("A collaborative spend, as a payjoin would build: your three inputs and "
               "another party's. Their input carries a true claim of yours, your "
               "fingerprint on a key your seed really derives, which anyone with your "
               "account xpub can work out. But their input's script pays their own key. "
               "Before the fix the device signed as normal, adding a signature for their "
               "input that can never spend it.")},
    {"kind": "decoy_input_multisig", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Decoy key on your own input", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("Your own 2-of-3 input, with its real derivation entries plus a decoy: a "
               "key your seed really derives, at an address index no input uses, so the "
               "input's witness script has no place for it. Before the fix the device "
               "signed as normal, adding a signature with the decoy key that can never "
               "help spend the coin.")},
    {"kind": "taproot_claim_on_p2wpkh", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Taproot claim on a native segwit input", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("Input 0's only claim of yours sits in the taproot derivation map, on a key "
               "of yours its p2wpkh script does not use. Only a taproot input commits to "
               "a tweaked key, so nothing can explain the mismatch. Before the fix the "
               "psbt parsed and the device signed it.")},
    {"kind": "taproot_root_contradicts", "script_type": "P2TR", "family": "Taproot",
     "label": "Merkle root the address does not commit to", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": ("Every input is your own key path taproot coin with no script tree, but "
               "the psbt supplies a merkle root for each one anyway. Your internal key "
               "tweaked by that root is not the key the input pays, so the psbt "
               "contradicts its own claim. " + _PR1060_SIGNING_FAILED)},

    # --- shapes the device cannot check or sign yet ---------------------------
    {"kind": "taproot_leaf_only", "script_type": "P2TR", "family": "Taproot",
     "label": "Your key only in a script leaf", "outcome": "refuse",
     "screen": _NOT_YET_SCREEN, "expected": _UNSUPPORTED,
     "blurb": ("Every input pays a taproot address spendable only through its script "
               "tree: the internal key is the provably unspendable NUMS point, and your "
               "key is in the tree's one leaf. The device cannot sign a script path "
               "spend yet. " + _PR1060_SIGNING_FAILED)},
    {"kind": "taproot_root_omitted", "script_type": "P2TR", "family": "Taproot",
     "label": "Merkle root left out", "outcome": "refuse",
     "screen": _CANT_SIGN_SCREEN, "expected": _CANT_SIGN,
     "blurb": ("Every input is your own taproot coin, spendable through its key path, at "
               "an address that tweaks your internal key by a script tree. Nothing is "
               "forged, but the psbt leaves out the optional merkle root needed to "
               "rebuild that address, so each claim can be neither confirmed nor "
               "refuted. Each is set aside, which leaves no input this seed can sign. "
               + _PR1060_SIGNING_FAILED)},
    {"kind": "taproot_root_omitted_one_input", "script_type": "P2TR", "family": "Taproot",
     "label": "Merkle root left out on one input", "outcome": "change",
     "screen": _CHANGE_OK_RESULT,
     "expected": ("Device signs the other two inputs and leaves input 0 unsigned, with no "
                  "warning. The PR sets that input aside by design."),
     "blurb": ("Input 0 is your own taproot coin, spendable through its key path, at an "
               "address that tweaks your internal key by a script tree. Nothing is "
               "forged, but the psbt leaves out the optional merkle root needed to "
               "rebuild that address, so the claim on input 0 can be neither confirmed "
               "nor refuted. The other two inputs are ordinary. The fix sets input 0 "
               "aside as not yours and signs the other two, and nothing on screen says "
               "input 0 was skipped. Builds without the fix end the same way, because "
               "embit cannot sign input 0 without the merkle root.")},

    # --- claims at paths no wallet uses ("Transaction Problem") --------------
    {"kind": "master_key_input", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Input at the master key", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("Input 0 really pays your seed's master key and claims it at the empty "
               "path m. No wallet spends from the master key, though embit will sign for "
               "it. Before the fix the device signed as normal, including a valid "
               "signature for that coin.")},
    {"kind": "master_key_change", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change to the master key", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("The change output really pays your seed's master key and claims it at the "
               "empty path m. No wallet receives at the master key. Before the fix the "
               "device showed it as your change.")},
    {"kind": "one_level_input", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Input at a one-level path", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("Input 0 really pays your seed's key at m/5 and claims it at that path. A "
               "path of one level cannot hold both a branch and an address index, so no "
               "wallet spends from one. Before the fix the device signed as normal, "
               "including a valid signature for that coin.")},
    {"kind": "one_level_change", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change at a one-level path", "outcome": "change",
     "screen": _CHANGE_RESULT,
     "expected": "Device counts it as yours, a known gap that PR #1073 closes.",
     "blurb": ("The change output really pays your seed's key at m/5 and claims it at that "
               "path. The fix refuses that path on an input but not on an output, where "
               "the rules for change paths are left to PR #1073, so the device still "
               "counts it as yours, on a screen titled Self-Transfer. Builds without the "
               "fix do the same.")},

    # --- a milder finding held until the outputs are read (attack) -----------
    {"kind": "held_false_input_claim", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Fake change behind a false input claim", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": (_PR1060_FAKE_CHANGE + "Input 0 also claims your fingerprint on a key your "
               "seed does not derive, which could be an honest bug. " + _PR1060_HELD)},
    {"kind": "held_mixed_types_input", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Fake change behind mixed path types", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": (_PR1060_FAKE_CHANGE + "Input 0 also lists entries in both the ecdsa and "
               "taproot derivation maps, which no script can use and which could be an "
               "honest bug. " + _PR1060_HELD)},
    {"kind": "held_surplus_output", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Fake change behind a surplus path entry", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE,
     "blurb": (_PR1060_FAKE_CHANGE + "A second output of yours, listed ahead of it, gives "
               "two derivation paths for its one key, which could be an honest bug. "
               + _PR1060_HELD)},

    # --- the wrong-seed check now waits for the input checks ------------------
    {"kind": "wrong_seed_fee_lie", "script_type": "P2PKH", "family": "Legacy",
     "label": "Wrong seed, forged input amount", "outcome": "refuse",
     "screen": _ATTACK_SCREEN, "expected": _REFUSE, "load_seed": TEST_DECOY_SEED,
     "blurb": ("The seed to load is not in this wallet, and input 0 is also forged: its "
               "non-witness UTXO proves it is worth "
               f"{PR995_REAL_INPUT_VALUE:,} sats, but a witness UTXO beside it claims "
               f"only {PR995_CLAIMED_INPUT_VALUE:,}. The fix checks the inputs before "
               "asking whether the seed can sign, so the forgery is reported. Before the "
               "fix the device said only that this seed can't sign it."),
     "summary_note": _PR995_FEE_LIE_NOTE},
]


# PR #1073: change has to come back where the wallet will look for it. #1073 is stacked
# on #1060, so "before the fix" is measured on #1060's head; current dev does the same
# with every psbt here. A build without the fix parses all of them with no warning and
# signs.
_PR1073_LOST = ("Your wallet never scans that path, so the change would vanish from your "
                "balance. ")
_PR1073_BEFORE_CHANGE = "Before the fix the device showed it as your change and signed."
_PR1073_BEFORE_SELF = ("Before the fix the device showed it as a self-transfer back to your "
                       "wallet and signed.")

_PR1073_DEFS = [
    # --- change at a path the wallet does not scan (attack) ------------------
    {"kind": "change_extra_level", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change at an extra path level", "outcome": "refuse",
     "screen": _UNSAFE_PATH_SCREEN, "expected": _REFUSE,
     "blurb": ("The change output really pays your key, at m/84'/0'/0'/7/1/0: a level no "
               "wallet uses sits between the account and the change branch, and anyone "
               "with your account xpub can derive keys there. " + _PR1073_LOST
               + _PR1073_BEFORE_CHANGE)},
    {"kind": "change_extra_level_taproot", "script_type": "P2TR", "family": "Taproot",
     "label": "Change at an extra path level", "outcome": "refuse",
     "screen": _UNSAFE_PATH_SCREEN, "expected": _REFUSE,
     "blurb": ("The taproot change output really pays your key, at m/86'/0'/0'/7/1/0: a "
               "level no wallet uses sits between the account and the change branch, and "
               "anyone with your account xpub can derive keys there. " + _PR1073_LOST
               + _PR1073_BEFORE_CHANGE)},
    {"kind": "change_extra_level_multisig", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change at an extra path level", "outcome": "refuse",
     "screen": _UNSAFE_PATH_SCREEN, "expected": _REFUSE,
     "blurb": ("The change output really pays your 2-of-3, with every cosigner's key at "
               "m/48'/0'/0'/2'/7/1/0: a level no wallet uses sits between the account and "
               "the change branch. " + _PR1073_LOST + "The psbt carries no global xpubs. "
               "Before the fix the device showed it as your change, and only a loaded "
               "wallet descriptor caught it, as \"Address Verification Failed\".")},
    {"kind": "change_other_branch", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change on branch 2", "outcome": "refuse",
     "screen": _UNSAFE_PATH_SCREEN, "expected": _REFUSE,
     "blurb": ("The change output really pays your key, at m/84'/0'/0'/2/0. Wallets scan "
               "only branch 0 (receive) and branch 1 (change), so the change would vanish "
               "from your balance. " + _PR1073_BEFORE_SELF)},
    {"kind": "change_hardened_index", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change at a hardened address index", "outcome": "refuse",
     "screen": _UNSAFE_PATH_SCREEN, "expected": _REFUSE,
     "blurb": ("The change output really pays your key, at m/84'/0'/0'/1/0', a hardened "
               "address index. Wallets derive their addresses from the account xpub, "
               "which cannot reach a hardened index, so the change would vanish from your "
               "balance. " + _PR1073_BEFORE_CHANGE)},
    {"kind": "one_level_change", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change at a one-level path", "outcome": "refuse",
     "screen": _UNSAFE_PATH_SCREEN, "expected": _REFUSE,
     "blurb": ("The change output really pays your seed's key at m/5 and claims it at that "
               "path. A path of one level cannot hold both a branch and an address index, "
               "so no wallet would find the change. " + _PR1073_BEFORE_SELF)},
    {"kind": "change_other_account", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Output to your second account", "outcome": "refuse",
     "screen": _UNSAFE_PATH_SCREEN, "expected": _REFUSE,
     "blurb": ("An output pays the first receive address of your seed's second account, "
               "m/84'/0'/1'/0/0, and says so, while every input spends from the first "
               "account. The fix refuses an output of yours that goes to a wallet the "
               "inputs do not spend from, and that includes an honest transfer between "
               "your own accounts annotated like this one. The PR notes Bitcoin Core "
               "annotates such transfers; left unannotated, the output is shown as a "
               "payment. " + _PR1073_BEFORE_SELF)},

    # --- change far past the inputs' address indexes (warning) ---------------
    {"kind": "distant_change", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change at a distant address index", "outcome": "warn",
     "screen": _DISTANT_SCREEN,
     "expected": "The change screen then marks it \"Distant index #20000\", and signing is allowed.",
     "blurb": ("The change output pays your key at m/84'/0'/0'/1/20000, while the inputs "
               "spend from receive indexes 0 to 2. A wallet looks only a limited distance "
               "past the addresses it has used, so it may never find change this far "
               "along. The device cannot see how far the wallet has handed out addresses, "
               "so change more than 10,000 indexes past the smallest input index gets a "
               "warning and you decide. Before the fix there was no warning.")},
    {"kind": "distant_change_far_input", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Distant change behind a far input", "outcome": "warn",
     "screen": _DISTANT_SCREEN,
     "expected": "The change screen then marks it \"Distant index #20000\", and signing is allowed.",
     "blurb": ("The change output pays your key at m/84'/0'/0'/1/20000. Inputs 0 and 1 "
               "spend from receive indexes 0 and 1, and input 2 from receive index 50,000. "
               "A coordinator could add an input like that to make the change look close "
               "to addresses in use, but the device measures from the smallest input "
               "index, so the warning still shows. Before the fix there was no warning.")},

    # --- inputs of yours from two wallets ------------------------------------
    {"kind": "added_input", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Change under an added input's path", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MIXED_WALLETS,
     "blurb": ("A fourth input claims your key at m/84'/0'/0'/7/0/0 and carries only a "
               "witness UTXO, and the change goes to m/84'/0'/0'/7/1/0, under that input's "
               "path. A segwit v0 signature commits only to its own input, so this may be "
               "the coordinator's own coin described as yours, and your signatures on the "
               "other three stay valid either way. The device cannot tell which of the "
               "inputs' wallets is real. " + _PR1073_BEFORE_CHANGE)},
    {"kind": "two_accounts", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Honest spend from two accounts", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN,
     "expected": ("A known cost of the fix: this psbt is honest. With each input's previous "
                  "transaction attached, it would pass."),
     "blurb": ("An honest spend from two of your accounts: input 0 from m/84'/0'/1'/0/0, "
               "the other inputs and the change in the first account. Every input carries "
               "only a witness UTXO, so the device cannot tell this from a coordinator "
               "adding a coin it describes as yours, and refuses it. "
               + _PR1073_BEFORE_CHANGE)},
    {"kind": "two_accounts_previous_txs", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Two accounts, previous transactions attached", "outcome": "change",
     "screen": _CHANGE_OK_RESULT, "expected": _CHANGE_OK,
     "blurb": ("An honest spend from two of your accounts: input 0 from m/84'/0'/1'/0/0, "
               "the other inputs and the change in the first account. Every input carries "
               "a non-witness UTXO, its previous transaction, which the device checks "
               "against the input's txid. With every input proven, inputs from two "
               "wallets are allowed. Builds without the fix show the change too.")},

    # --- a gap the PR documents ----------------------------------------------
    {"kind": "added_input_taproot", "script_type": "P2TR", "family": "Taproot",
     "label": "Change under a real coin's path", "outcome": "change",
     "screen": _CHANGE_RESULT,
     "expected": ("Device shows it as change, a known gap: a real coin of yours at a path "
                  "the coordinator chose lets change go there. The overview shows 4 inputs."),
     "blurb": ("A fourth input pays your key at m/86'/0'/0'/7/0/0, and the change goes to "
               "m/86'/0'/0'/7/1/0, under that input's path. Every taproot signature commits "
               "to every input's script and amount, so this coin has to be real: a "
               "coordinator would first have to send it to you. The fix then takes the "
               "input's path as a wallet you spend from and accepts the change there. "
               "Builds without the fix do the same.")},
]


# PR #1042: an OP_RETURN payload read correctly however it is pushed, and refused when
# it is not made of complete pushes. Nothing here is forged: all that varies is how the
# OP_RETURN output is encoded and how much it carries. The builder
# is common/op_return_psbt.py, which documents each case. OP_RETURN handling is
# script-type agnostic, and the single sig flow keeps the tester on the screen that
# matters instead of walking a descriptor step first, so every case is native segwit.
#
# Ordered the way a tester should work through them: the two that show the mis-slice
# most plainly first, then the remaining encodings, then the control that must look
# identical either way, then the empty edge case, then the malformed scripts the device
# should refuse. The cases for #1043 fail on defects #1042 does not touch, so mixing
# them in would read as failures against it.
_PR1042_DEFS = [
    {"kind": "direct_push", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Text payload, pushed directly", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": ("A 40-byte message pushed the way Bitcoin Core encodes one: the push "
               "opcode is itself the length, so the prefix is two bytes, not three. "
               "Before the fix the device read past three and showed the message "
               "missing its first letter. With the fix it shows the message whole.")},
    {"kind": "binary", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Binary payload, shown as hex", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": ("75 bytes that are not text, the largest a direct push can carry, "
               "shown as hex. Before the fix the hex started 81 82 83, a byte in, "
               "with nothing in a wall of hex to give it away. With the fix it starts "
               "80 81 82.")},
    {"kind": "multi_push", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Two pushes in one script", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": ("One OP_RETURN script holding two pushes rather than one. Unusual but "
               "legal; the data the transaction commits to is both. Before the fix "
               "the device dropped the first byte and left the second push's length "
               "byte sitting in the middle of the data. With the fix it shows both "
               "pushes back to back.")},
    {"kind": "pushdata2", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "300 bytes needs a two-byte length", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": ("300 bytes, which needs a two-byte length on the push. Before the fix "
               "the device read past only one of them, leaving the other stuck on the "
               "front of the payload. With the fix the payload starts where it "
               "should; it still runs off the bottom of the screen until PR #1043 "
               "cuts it to one screen.")},
    {"kind": "pushdata1", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "80 bytes, the old relay ceiling", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": ("80 bytes pushed with OP_PUSHDATA1, the one encoding the device "
               "already read correctly, and the largest payload relay policy allowed "
               "before Bitcoin Core v30. This screen looks the same before and after "
               "the fix.")},
    {"kind": "empty", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Bare OP_RETURN, no payload", "outcome": "display",
     "screen": "Review Transaction",
     "expected": ("With or without the fix the device skips the OP_RETURN screen here, "
                  "a known gap that PR #1043 closes."),
     "blurb": ("An OP_RETURN output that pushes nothing at all. The output is still "
               "there and still unspendable. Before and after this fix the device "
               "skips its screen, since it routes on whether there is any data; "
               "PR #1043 gives it a screen that says (no data).")},
    {"kind": "truncated_push", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Push longer than its script", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("An OP_RETURN push that declares 40 bytes but carries only the first 20 "
               "of the message. Bitcoin Core will not relay a script like this. Before "
               "the fix the device showed what was there, minus its first letter: "
               "\"hancellor on the br\". With the fix it refuses the transaction as "
               "malformed.")},
    {"kind": "truncated_length", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Push length cut short", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("OP_PUSHDATA2 followed by one length byte instead of two, so the script "
               "ends before it says how much it pushes. Before the fix the device found "
               "nothing past its fixed offset and skipped the OP_RETURN screen as if the "
               "output carried no data. With the fix it refuses the transaction as "
               "malformed.")},
    {"kind": "non_push_opcode", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Opcode that pushes nothing", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("The message pushed correctly, then OP_CHECKSIG, which pushes nothing. "
               "Bitcoin Core only relays an OP_RETURN whose script is all pushes. Before "
               "the fix the device showed the message minus its first letter, as hex "
               "because of the stray byte on the end. With the fix it refuses the "
               "transaction as malformed.")},
]


# PR #1043: what the device does with an OP_RETURN once it has parsed it. These parse
# correctly even with the push-opcode fix in place. What they exercise is everything
# after the parse: how many OP_RETURNs survive it, whether their value is counted,
# and what the screen does with a payload too large to show.
_PR1043_DEFS = [
    {"kind": "two_outputs", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Two OP_RETURN outputs", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": ("Two OP_RETURN outputs in one transaction. Several have always been "
               "consensus-valid, and Bitcoin Core v30 dropped the one-per-transaction "
               "relay limit. Before the fix the device showed only the second. With "
               "the fix it shows both, numbered, in output order. The overview still "
               "draws a single OP_RETURN row for the two.")},
    {"kind": "many_outputs", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Five outputs, one of them burning sats", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": (f"Five OP_RETURN outputs, the middle one burning {BURNED_SATS:,} sats. "
               "Before the fix the device showed only the last of the five and the "
               "burn nowhere. With the fix the overview's single OP_RETURN row is marked "
               f"(!), a Caution screen showing {BURNED_SATS:,} sats comes right after the "
               f"overview, the math screen shows {BURNED_SATS:,} burned, and each output "
               "gets its own screen, the third saying how much it burns.")},
    {"kind": "nonzero_value", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Sats burned on the OP_RETURN", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": (f"The OP_RETURN output carries {BURNED_SATS:,} sats, which the "
               "transaction destroys. Before the fix that amount appeared on no "
               "screen, and inputs no longer equalled spend + change + fee. With the "
               "fix the overview marks the OP_RETURN row (!), a Caution screen showing "
               f"{BURNED_SATS:,} sats comes right after the overview, the math screen "
               "gets a burned line, and the OP_RETURN screen also says how much it "
               "burns.")},
    {"kind": "large_burn", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Too large to show, and burning sats", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": (f"4 KB of payload and {BURNED_SATS:,} sats burned, on the same output. "
               "Before the fix the device drew the payload off the screen and never "
               "mentioned the sats. With the fix a Caution screen comes right after the "
               "overview, and the OP_RETURN screen shows the first 80 bytes (0000 through "
               "0015), says how many bytes could not be shown, and says how much it "
               "burns.")},
    {"kind": "kitchen_sink", "script_type": "P2WPKH", "family": "Native SegWit",
     "label": "Everything at once", "outcome": "display",
     "screen": _OP_RETURN_SCREEN, "expected": _DISPLAY,
     "blurb": ("One transaction carrying five OP_RETURN outputs: a readable payload, a "
               "binary one shown as hex, one too large for one screen, two pushes in a "
               "single script, and a bare OP_RETURN that also burns sats. Before the "
               "fix only the last survived the parse, and being bare it got no screen, "
               "so the device showed none of the five and none of the sats. With the "
               "fix a Caution screen for the burned sats comes right after the "
               "overview, it walks through all five, and the totals add up.")},
]


# PR #1087: multisig change checked against the descriptor the user scans, and the
# descriptor checked against the inputs. Most of these hand the device a descriptor of
# the coordinator's making (common/attack_psbt.build_test_descriptor). Where the fix
# refuses the psbt at parse, there is no descriptor step, except for the multi()
# forgery, which a build without the fix showed as "Address verified!". Every case is a
# 2-of-3 native segwit wallet: the PR's own measurements gave the same result on all
# three multisig script types.
_PR1087_REAL_NOTE = "Your wallet's real descriptor."
_PR1087_MULTI_NOTE = ("A forged multi() descriptor of your wallet's real xpubs, in the "
                      "order that derives this transaction's one input.")
_PR1087_RANSOM = ("Nobody else can spend it, but your wallet never derives that "
                  "address, so your coordinator would not show the funds. ")
_PR1087_SKIP = ("Skip verification still lets you sign it: with no global xpubs, only "
                "your known-good descriptor protects you here.")

_PR1087_DEFS = [
    # --- the descriptor scanned against the transaction ---------------------
    {"kind": "theft", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Forged descriptor hides the theft", "outcome": "descriptor",
     "screen": _WRONG_DESCRIPTOR_SCREEN, "expected": _PR1087_SKIP,
     "descriptor": "theft",
     "descriptor_note": ("Forged: your real xpub, with the attacker's xpubs under the "
                         "other two cosigners' fingerprints."),
     "blurb": ("The change output pays your key plus two attacker keys, each listed "
               "under a real cosigner's fingerprint and path, and the psbt has no global "
               "xpubs, so the device can confirm only your key. The attacker's two keys "
               "can spend that output. The descriptor below is forged to match: your "
               "real xpub, with the attacker's xpubs under the other two cosigners' "
               "fingerprints and paths, so its fingerprints and 2-of-3 match your real "
               "descriptor's. With the fix the device finds it does not derive the "
               "inputs. Before the fix the device checked it against the change alone "
               "and showed \"Address verified!\".")},
    {"kind": "theft_real_descriptor", "script_type": "P2WSH",
     "family": "Multisig (2-of-3)",
     "label": "Your real descriptor catches the theft", "outcome": "descriptor",
     "screen": _VERIFICATION_FAILED_SCREEN, "expected": _DESCRIPTOR_REFUSED,
     "descriptor": "wallet", "descriptor_note": _PR1087_REAL_NOTE,
     "blurb": ("The change output pays your key plus two attacker keys, each listed "
               "under a real cosigner's fingerprint and path, and the psbt has no global "
               "xpubs. You scan your wallet's real descriptor, as you should. It derives "
               "the inputs but not the change, so the device discards the transaction. A "
               "build without the fix reaches the same screen; with the fix its text "
               "says the descriptor matches the inputs, which rules out a wrong "
               "descriptor as the cause.")},
    {"kind": "other_wallet_descriptor", "script_type": "P2WSH",
     "family": "Multisig (2-of-3)",
     "label": "Another wallet's descriptor", "outcome": "descriptor",
     "screen": _WRONG_DESCRIPTOR_SCREEN, "expected": _DESCRIPTOR_REFUSED,
     "descriptor": "wallet:2of3_p2sh_p2wsh",
     "descriptor_note": ("The nested segwit 2-of-3 of the same three cosigners, not the "
                         "wallet this transaction spends from."),
     "blurb": ("An honest transaction from your native segwit 2-of-3, but the "
               "descriptor below is your nested segwit 2-of-3, with the same three "
               "cosigners at another account path. With the fix the device finds it "
               "does not derive the inputs, and the back button returns to the prompt "
               "to scan another. Before the fix the device checked it against the "
               "change alone and discarded the transaction as \"Address Verification "
               "Failed\", as if the transaction were the problem.")},
    {"kind": "receive_branch_slot", "script_type": "P2WSH",
     "family": "Multisig (2-of-3)",
     "label": "Cosigner key moved to the receive branch", "outcome": "descriptor",
     "screen": _UNSUPPORTED_DESCRIPTOR_SCREEN, "expected": _DESCRIPTOR_REFUSED,
     "descriptor": "receive_branch_slot",
     "descriptor_note": ("Forged: one cosigner's slot holds that cosigner's "
                         "receive-branch xpub, ranged with /*."),
     "blurb": ("The change output holds your wallet's real keys at address index 0, "
               "but one cosigner's key is on the receive branch, m/48'/0'/0'/2'/0/0, "
               "while yours and the third are on the change branch. " + _PR1087_RANSOM
               + "The psbt has no global xpubs. The descriptor below is forged to "
               "match: that cosigner's slot holds the cosigner's receive-branch xpub "
               "written as a ranged key, /*. With the fix the device refuses any key "
               "not ranged on /<0;1>/*. Before the fix it showed \"Address "
               "verified!\".")},
    {"kind": "branch_pair_0_2", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Cosigner key moved to branch 2", "outcome": "descriptor",
     "screen": _UNSUPPORTED_DESCRIPTOR_SCREEN, "expected": _DESCRIPTOR_REFUSED,
     "descriptor": "branch_pair_0_2",
     "descriptor_note": "Forged: one cosigner's key ranges over branches 0 and 2.",
     "blurb": ("The change output holds your wallet's real keys at address index 0, "
               "but one cosigner's key is on branch 2, m/48'/0'/0'/2'/2/0, while yours "
               "and the third are on the change branch. " + _PR1087_RANSOM + "The psbt "
               "has no global xpubs. The descriptor below is forged to match: that "
               "cosigner's key ranges over branches 0 and 2, /<0;2>/*, so it still "
               "derives your receive addresses. With the fix the device refuses any key "
               "not ranged on /<0;1>/*. Before the fix it showed \"Address "
               "verified!\".")},
    {"kind": "multi_descriptor", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "multi() descriptor of your real keys", "outcome": "descriptor",
     "screen": _UNSUPPORTED_DESCRIPTOR_SCREEN, "expected": _DESCRIPTOR_REFUSED,
     "num_inputs": 1, "descriptor": "multi", "descriptor_note": _PR1087_MULTI_NOTE,
     "blurb": ("An honest one-input transaction from your sortedmulti() wallet. The "
               "descriptor below lists your wallet's real xpubs in multi(), in the "
               "fixed order that derives the input, so its fingerprints and 2-of-3 "
               "match your real descriptor's. At most other addresses that order is not "
               "the sorted order, and change built in it is change your wallet never "
               "finds. With the fix the device accepts only sortedmulti(). Before the "
               "fix it checked the change, which this order derives differently, and "
               "discarded the transaction as \"Address Verification Failed\".")},

    # --- refused or reclassified before any descriptor ----------------------
    {"kind": "multi_forgery", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change in a multi() forgery's key order", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "num_inputs": 1, "descriptor": "multi", "descriptor_step": True,
     "descriptor_note": (_PR1087_MULTI_NOTE + " For a build without the fix: a fixed "
                         "build refuses the transaction and never asks for it."),
     "blurb": ("The change output holds your wallet's real keys at m/48'/0'/0'/2'/1/0, "
               "listed in a fixed order that is not BIP-67 sorted. " + _PR1087_RANSOM +
               "With the fix the device "
               "refuses any multisig output to your key whose keys are not sorted. The "
               "descriptor below is for a build without the fix: a multi() forgery "
               "listing your real xpubs in the order that derives this transaction's "
               "one input, which derives this change too, so that build showed "
               "\"Address verified!\".")},
    {"kind": "unsorted_change", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change keys in reverse order", "outcome": "refuse",
     "screen": _PROBLEM_SCREEN, "expected": _MALFORMED,
     "blurb": ("The change output holds your wallet's real keys at its own change "
               "path, m/48'/0'/0'/2'/1/0, but in reverse BIP-67 order, so your wallet "
               "never derives that address. The psbt carries global xpubs, so every key "
               "traces to your wallet's. With the fix the device refuses any multisig "
               "output to your key whose keys are not sorted. Before the fix it showed "
               "the output as your change, and only your loaded descriptor caught it, "
               "as \"Address Verification Failed\".")},
    {"kind": "mixed_path_change_xpubs", "script_type": "P2WSH",
     "family": "Multisig (2-of-3)",
     "label": "Cosigner key moved, global xpubs present", "outcome": "spend",
     "screen": _SPEND_RESULT, "expected": _SPEND,
     "blurb": ("The change output holds your wallet's real keys at address index 0, "
               "but one cosigner's key is on the receive branch, m/48'/0'/0'/2'/0/0. "
               "The psbt carries global xpubs, so every key traces to your wallet's. "
               "With the fix the device counts an output as change only when all its "
               "keys share one branch and address index, so it warns \"Full Spend!\" "
               "and shows this one as a payment out. Before the fix it showed it as "
               "your change, though your wallet never derives that address, and only "
               "your loaded descriptor caught it, as \"Address Verification "
               "Failed\".")},
]


# PR #1088: whether a multisig change screen marks the change unverified, which turns on
# whether the psbt's global xpubs resolve the inputs' cosigners. Nothing is forged: each
# psbt is the honest 2-of-3 native segwit wallet's, with all, some, or none of its
# global xpubs.
_PR1088_SCREEN = "Unverified Change"
_PR1088_BACK = ("BACK from the Caution screen returns to the change screen, where you "
                "can still scan your descriptor. After Proceed anyway, BACK from the Sign "
                "Transaction screen also returns to the change screen, not to the Caution "
                "screen.")
_PR1088_OP_RETURN_BACK = ("After Proceed anyway, BACK from the OP_RETURN screen returns "
                          "to the change screen, not to the Caution screen.")
_PR1088_NO_CAUTION = ("Skip verification should go straight on to signing, with no "
                      "Caution screen.")
_PR1088_BUTTONS = ("The self-transfer screen's verify button should read \"Verify "
                   "multisig addr\" and the change screen's \"Verify multisig change\". "
                   "Before the fix both read \"Verify multisig addr\".")
_PR1088_DESCRIPTOR = ("Your wallet's real descriptor. Scan it from the change screen and "
                      "every change screen shows \"Address verified!\".")
_PR1088_DESCRIPTOR_BOTH = ("Your wallet's real descriptor. Scan it from the "
                           "self-transfer screen and both screens show \"Address "
                           "verified!\".")
_PR1088_DESCRIPTOR_OPTIONAL = ("Your wallet's real descriptor. Optional here; scan it "
                               "and every change screen shows \"Address verified!\".")

_PR1088_DEFS = [
    {"kind": "change_no_xpubs", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change, no global xpubs", "outcome": "unverified",
     "screen": _PR1088_SCREEN, "expected": _PR1088_BACK,
     "descriptor": "wallet", "descriptor_note": _PR1088_DESCRIPTOR,
     "blurb": ("Honest change back to your 2-of-3 wallet, but the psbt leaves out the "
               "optional global xpubs, so the device can confirm only your own key in "
               "the change output. The other two keys could belong to anyone until you "
               "scan your descriptor. With the fix the change screen is titled "
               "Unverified Change, with \"(?)\" after the address index, and Skip "
               "verification brings up a Caution screen; Proceed anyway goes on to "
               "signing. Before the fix the screen read Your Change, the same as with "
               "global xpubs, and Skip verification went straight on.")},
    {"kind": "change_xpubs", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change, global xpubs present", "outcome": "display",
     "screen": "Your Change", "expected": _PR1088_NO_CAUTION,
     "descriptor": "wallet", "descriptor_note": _PR1088_DESCRIPTOR_OPTIONAL,
     "blurb": ("Honest change back to your 2-of-3 wallet, and the psbt lists every "
               "cosigner's global xpub. Every key in the inputs traces back to one of "
               "them, so the device has already checked that the change goes back to "
               "the wallet the inputs come from. With the fix this change screen is "
               "unchanged: titled Your Change, and Skip verification goes on to "
               "signing with no Caution screen. Scanning your descriptor is still "
               "offered, as a good habit.")},
    {"kind": "partial_xpubs", "script_type": "P2WSH", "family": "Multisig (2-of-3)",
     "label": "Change, two of three global xpubs", "outcome": "unverified",
     "screen": _PR1088_SCREEN, "expected": _PR1088_UNVERIFIED,
     "descriptor": "wallet", "descriptor_note": _PR1088_DESCRIPTOR,
     "blurb": ("Honest change back to your 2-of-3 wallet, but the psbt lists only two "
               "of the three global xpubs: yours and one other cosigner's. The third "
               "cosigner's keys trace back to neither, so the device cannot resolve "
               "the cosigners and can confirm only your own key in the change output. "
               "With the fix the change is marked unverified, just as with no global "
               "xpubs: listing some of them is not enough. Before the fix the screen "
               "read Your Change.")},
    {"kind": "self_transfer_no_xpubs", "script_type": "P2WSH",
     "family": "Multisig (2-of-3)", "output_shape": "self_transfer",
     "label": "Self-transfer and change, no global xpubs", "outcome": "unverified",
     "screen": "Unverified Self-Transfer", "expected": _PR1088_BUTTONS,
     "descriptor": "wallet", "descriptor_note": _PR1088_DESCRIPTOR_BOTH,
     "blurb": ("Pays part of the funds to one of your wallet's receive addresses (a "
               "self-transfer) and the rest back as change, with no global xpubs. With "
               "the fix both are unverified: first an Unverified Self-Transfer screen, "
               "then Unverified Change, and skipping verification on either brings up "
               "a Caution screen. Before the fix they read Self-Transfer and Your "
               "Change.")},
    {"kind": "change_op_return_no_xpubs", "script_type": "P2WSH",
     "family": "Multisig (2-of-3)",
     "label": "Change and OP_RETURN, no global xpubs", "outcome": "unverified",
     "screen": _PR1088_SCREEN, "expected": _PR1088_OP_RETURN_BACK,
     "descriptor": "wallet", "descriptor_note": _PR1088_DESCRIPTOR,
     "blurb": ("Honest change back to your 2-of-3 wallet, plus an OP_RETURN output "
               "carrying 40 bytes of text. The psbt leaves out the global xpubs, so the "
               "device can confirm only your own key in the change output. With the fix "
               "the change screen is titled Unverified Change, and Skip verification "
               "brings up a Caution screen whose Proceed anyway goes on to the OP_RETURN "
               "screen. Before the fix the screen read Your Change, and Skip "
               "verification went straight to the OP_RETURN screen.")},
]


# Not tied to a PR. The unsupported-script-type abort sat under #1032 while having
# nothing to do with change ownership, so it belongs here. Its inputs carry their
# previous transactions so that #995's input-amount check passes and the psbt reaches
# the script-type abort; with a witness UTXO alone, that check refuses it first.
_DEV_DEFS = [
    {"kind": "unsupported_script_type", "script_type": "P2WPKH", "family": "bare p2pk",
     "label": "Unsupported script type", "outcome": "error",
     "screen": _ERROR_SCREEN, "expected": _ERROR,
     "blurb": ("The inputs and change use bare pay-to-pubkey, which the device does not "
               "support. Each input carries its previous transaction as a non-witness "
               "UTXO, so its amount can be proven and the device gets as far as the "
               "script type. There it aborts rather than guess, on the System Error "
               "screen, since there is no dedicated screen for this yet.")},
]


def _make_pr_test(pr, d):
    info = script_types.get(d["script_type"])
    base_wallet = WALLET_FOR_SCRIPT_TYPE[d["script_type"]]
    slug = d["kind"].replace("_", "-")
    return Scenario(
        id=f"test-{pr}-{slug}", wallet=base_wallet, script_type=d["script_type"],
        num_inputs=d.get("num_inputs", DEFAULT_NUM_INPUTS),
        output_shape=d.get("output_shape", "change"),
        network="main",
        title=f"{_ICON[d['outcome']]} {d['label']} ({d['family']})",
        blurb=d["blurb"], is_default=False,
        tags=["test", d["label"], info.label],
        pr=pr, attack=d["kind"], load_seed=d.get("load_seed", TEST_VICTIM_SEED),
        expected=d["expected"], expected_screen=d["screen"], outcome=d["outcome"],
        summary_note=d.get("summary_note"),
        descriptor=d.get("descriptor"), descriptor_note=d.get("descriptor_note"),
        descriptor_step=d.get("descriptor_step"),
    )


def test_scenarios() -> list:
    """Adversarial / malformed transactions for exercising the hardening PRs on device."""
    out = []
    # PR #1013: both forgeries across the three families, plus one wrong-seed case
    # (not script-type-sensitive, so native segwit stands in for it).
    for attack in ("fake_change", "bad_input"):
        for script_type, family in TEST_SCRIPT_FAMILIES:
            out.append(_make_test(attack, script_type, family))
    out.append(_make_test("wrong_seed", "P2WPKH", "Native SegWit"))
    # PR #1032: output-ownership contradictions and malformed derivation data.
    out.extend(_make_pr_test("1032", d) for d in _PR1032_DEFS)
    # PR #1044: a decoy claim of ours in every placement on a multisig output.
    out.extend(_make_pr_test("1044", d) for d in _PR1044_DEFS)
    # PR #1040: the two fingerprint records for a key must agree.
    out.extend(_make_pr_test("1040", d) for d in _PR1040_DEFS)
    # PR #1046: nested single sig change that leaves out its redeem script.
    out.extend(_make_pr_test("1046", d) for d in _PR1046_DEFS)
    # PR #1047: an input must supply exactly the scripts it commits to. The script
    # type and the family label come from PR1047_CASES so they cannot drift from the
    # psbt each builder produces.
    for d in _PR1047_DEFS:
        script_type = PR1047_CASES[d["kind"]][0]
        out.append(_make_pr_test("1047", dict(
            d, script_type=script_type,
            family=script_types.get(script_type).label)))
    # PR #995: prove each input's amount before any of them is summed.
    out.extend(_make_pr_test("995", d) for d in _PR995_DEFS)
    # PR #1041: outputs may not exceed inputs. One case; the check does not vary by type.
    out.extend(_make_pr_test("1041", d) for d in _PR1041_DEFS)
    # PR #1060: each claim of ours on an input held to the input's script.
    out.extend(_make_pr_test("1060", d) for d in _PR1060_DEFS)
    # PR #1073: change has to come back to a path the inputs' wallet scans.
    out.extend(_make_pr_test("1073", d) for d in _PR1073_DEFS)
    # PR #1042: an OP_RETURN payload read correctly however it is pushed.
    out.extend(_make_pr_test("1042", d) for d in _PR1042_DEFS)
    # PR #1043: what the device does with an OP_RETURN once it has parsed it.
    out.extend(_make_pr_test("1043", d) for d in _PR1043_DEFS)
    # PR #1087: a scanned descriptor checked against the inputs, and multisig change
    # whose keys are not BIP-67 sorted.
    out.extend(_make_pr_test("1087", d) for d in _PR1087_DEFS)
    # PR #1088: multisig change marked unverified when the global xpubs don't resolve.
    out.extend(_make_pr_test("1088", d) for d in _PR1088_DEFS)
    # Not a PR: what the current dev build does.
    out.extend(_make_pr_test("dev", d) for d in _DEV_DEFS)
    return out
