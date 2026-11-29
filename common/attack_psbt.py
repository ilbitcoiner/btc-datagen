"""Adversarial and malformed PSBTs that exercise SeedSigner's psbt validation.

These reproduce the three conditions SeedSigner PR #1013 ("scan seed ownership")
was written to catch. Each one is a structurally valid PSBT, a coordinator or an
attacker really could hand it to a signer, whose *derivation metadata lies*. The
device only finds out by re-deriving keys from the loaded seed and comparing the
actual key material, which is exactly what the PR added.

    fake_change  A change output carries a derivation entry naming THIS seed's
                 fingerprint on a key the seed cannot derive. Single-sig and
                 taproot also repoint the scriptPubKey at the attacker, so the
                 funds leave; multisig keeps the wallet's real change script, so
                 the funds return and only the ownership claim is false. Either
                 way -> PSBTOutputOwnershipClaimError -> "Likely an Attack!"

    bad_input    An input does the same false claim. It gains an attacker nothing
                 (embit refuses to sign it either), so it reads as malformed data
                 rather than an attack. -> PSBTInputOwnershipClaimError ->
                 "Transaction Problem".

    wrong_seed   A perfectly valid PSBT that the loaded seed simply has no key in.
                 The PSBT itself is honest, the mismatch is the operator loading
                 the wrong seed. -> PSBTSeedCannotSignError -> "Seed Can't Sign".
                 There is nothing to forge here: the generator ships an ordinary
                 PSBT and the *scenario* pairs it with a decoy seed (see
                 common/scenarios.py). This module only covers the two forgeries.

The forgery is always the same shape: find the derivation entry that claims the
victim seed's fingerprint and swap its key for one the seed does not own, leaving
the fingerprint and the derivation path untouched. That is the entire trick the
ownership scan defeats, the fingerprint is metadata the file's author chose, so
it can say anything, and only re-derivation settles ownership.

Throwaway keys only; none of this is signable into a broadcastable transaction.
"""
import hashlib
from copy import deepcopy
from dataclasses import dataclass
from functools import partial

from embit import bip32, bip39, script
from embit.networks import NETWORKS
from embit.psbt import DerivationPath, InputScope, OutputScope
from embit.transaction import TransactionOutput, Witness

from common import script_types
from common.keys import make_cosigner
from common.op_return_psbt import OP_RETURN_CASES, build_op_return_psbt
from common.psbt import (build_psbt, _funding_tx, _path_ints, _ScriptContext,
                         CHANGE_BRANCH, RECEIVE_BRANCH)

# A key nobody in the fixtures owns. Deterministic so builds are reproducible;
# domain-separated so it can never collide with a real fixture seed.
_ATTACKER_ENTROPY = hashlib.sha256(b"btc-datagen-attacker-not-your-key").digest()


def _attacker_pubkey(network: str, branch: int, index: int):
    """An embit PublicKey the fixture seeds provably do not derive."""
    root = bip32.HDKey.from_seed(_ATTACKER_ENTROPY, version=NETWORKS[network]["xprv"])
    return root.derive([branch, index]).to_public().key


def _forged_path(victim, branch: int, index: int) -> list:
    """The derivation path the lie claims: the victim's own account path plus
    branch/index, so it looks exactly like a key this wallet would own."""
    return _path_ints(victim.derivation) + [branch, index]


def _forge_scope_claim(scope, forged_fp: bytes, forged_path: list,
                       attacker_key, is_taproot: bool):
    """Replace whatever entry in `scope` claims `forged_fp` with a lie: the same
    fingerprint and path, but the attacker's key. Single-sig scopes carry exactly
    one entry; a multisig scope carries one per cosigner, and only the victim's is
    rewritten so the others still verify."""
    if is_taproot:
        for pk, (_leaves, dp) in list(scope.taproot_bip32_derivations.items()):
            if dp.fingerprint == forged_fp:
                del scope.taproot_bip32_derivations[pk]
        scope.taproot_bip32_derivations[attacker_key] = (
            [], DerivationPath(forged_fp, forged_path))
        scope.taproot_internal_key = attacker_key
    else:
        for pk, dp in list(scope.bip32_derivations.items()):
            if dp.fingerprint == forged_fp:
                del scope.bip32_derivations[pk]
        scope.bip32_derivations[attacker_key] = DerivationPath(forged_fp, forged_path)


def _change_output_index(psbt) -> int:
    for i, out in enumerate(psbt.outputs):
        if out.bip32_derivations:
            _, dp = next(iter(out.bip32_derivations.items()))
            if dp.derivation[-2] == CHANGE_BRANCH:
                return i
        if out.taproot_bip32_derivations:
            _, (_, dp) = next(iter(out.taproot_bip32_derivations.items()))
            if dp.derivation[-2] == CHANGE_BRANCH:
                return i
    raise ValueError("no change output to forge; build with output_shape='change'")


def forge_fake_change(signers: list, script_type: str, network: str = "main",
                      num_inputs: int = 3, threshold: int = None):
    """Fake-change attack: dress an attacker's output as this wallet's change.

    Single-sig: the whole change output is replaced, its scriptPubKey pays the
    attacker and its lone derivation entry carries the victim's fingerprint, so a
    naive signer shows the amount as change while it is really leaving. Multisig:
    the p2wsh change script is left intact (so the summary still reads as a change
    address) and only the victim cosigner's derivation entry is swapped, which is
    all the ownership scan needs to reject it.
    """
    info = script_types.get(script_type)
    psbt = build_psbt(signers, script_type, num_inputs, "change", threshold=threshold)
    victim = signers[0]
    forged_fp = bytes.fromhex(victim.fingerprint)
    forged_path = _forged_path(victim, CHANGE_BRANCH, 0)

    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    attacker_key = _attacker_pubkey(network, CHANGE_BRANCH, 0)

    # The committed scriptPubKey lives on the output scope; embit's psbt.tx is a
    # property that reassembles the tx from the scopes, so a psbt.tx.vout edit is
    # discarded. The ownership scan keys on the derivation entry either way, but
    # repointing the real scriptPubKey is what makes the funds actually leave.
    if info.is_multisig:
        # Deliberately NOT symmetric with the single-key branches below: keep the
        # wallet's real p2wsh change script and poison only our derivation entry.
        # The funds still come home to the real 2-of-3; what is false is the claim
        # about which key in that script is ours. Isolating the false claim from
        # any fund movement is the whole point of this vector, and it is the case
        # 0.8.7 misses entirely (its descriptor.owns() check tests the script, not
        # the claimed derivation path). Do not "fix" this to repoint the script.
        _forge_scope_claim(out, forged_fp, forged_path, attacker_key, is_taproot=False)
    elif script_type == "P2TR":
        _forge_scope_claim(out, forged_fp, forged_path, attacker_key, is_taproot=True)
        out.script_pubkey = script.p2tr(attacker_key)
    else:
        # P2WPKH / P2SH-P2WPKH / P2PKH: attacker gets a plain p2wpkh output.
        _forge_scope_claim(out, forged_fp, forged_path, attacker_key, is_taproot=False)
        out.script_pubkey = script.p2wpkh(attacker_key)

    return psbt


def forge_bad_input(signers: list, script_type: str, network: str = "main",
                    num_inputs: int = 3, threshold: int = None):
    """Malformed input ownership: the first input claims the victim's fingerprint
    on a key the seed does not derive. The scriptPubKey (in witness_utxo) is left
    as the wallet's real input so nothing upstream chokes; only the derivation
    lies. Outputs are honest, so the scan clears them and rejects on the input."""
    info = script_types.get(script_type)
    psbt = build_psbt(signers, script_type, num_inputs, "change", threshold=threshold)
    victim = signers[0]
    forged_fp = bytes.fromhex(victim.fingerprint)
    forged_path = _forged_path(victim, RECEIVE_BRANCH, 0)

    inp = psbt.inputs[0]
    attacker_key = _attacker_pubkey(network, RECEIVE_BRANCH, 0)
    _forge_scope_claim(inp, forged_fp, forged_path, attacker_key,
                       is_taproot=(script_type == "P2TR"))
    return psbt


def build_attack_psbt(kind: str, signers: list, script_type: str,
                      network: str = "main", num_inputs: int = 3,
                      threshold: int = None):
    if kind == "fake_change":
        return forge_fake_change(signers, script_type, network, num_inputs, threshold)
    if kind == "bad_input":
        return forge_bad_input(signers, script_type, network, num_inputs, threshold)
    raise ValueError(f"unknown attack kind: {kind!r}")


# --- D5 / PR #1032: "verify that change outputs actually pay this seed" -------
#
# Stage C (#1013, above) re-derives every derivation entry that claims our
# fingerprint and rejects a key that does not derive from the seed. It does not
# check that the output's committed scriptPubKey actually pays that key, nor that
# the derivation-path bookkeeping is well formed. D5 closes both gaps: an output
# counts as change only when the script rebuilt from the seed matches the
# scriptPubKey the output commits to, and a psbt whose claims contradict that (or
# whose derivation entries are malformed) is refused. The three refusals map to
# three device screens:
#
#   PSBTOutputOwnershipContradictionError -> PSBTOutputOwnershipContradictionView
#       The psbt's account of who an output pays contradicts the key(s) the output
#       actually commits to. Either it claims our seed on an output that pays
#       someone else, or it pays our seed while claiming someone else (or nobody).
#
#   PSBTSurplusDerivationPathsError -> PSBTSurplusDerivationPathsView
#       An output lists more derivation entries than its script can use: two paths
#       on a single-key output, two internal-key claims on a taproot output, or
#       more paths than a multisig script has keys.
#
#   PSBTMixedDerivationPathTypesError -> PSBTMixedDerivationPathTypesView
#       One scope declares entries in both the ecdsa and the taproot derivation
#       maps; no script type can use both.
#
# These build on a genuine change output from common.psbt and then edit only the
# change output, so the inputs stay honestly this seed's (the signability gate
# passes) and the refusal comes from the output alone. Throwaway keys only.


def _victim_key(victim, branch: int, index: int):
    """The victim seed's own public key at branch/index (a key it really owns)."""
    return victim.account.derive([branch, index]).key


def _attacker_root(network: str):
    return bip32.HDKey.from_seed(_ATTACKER_ENTROPY, version=NETWORKS[network]["xprv"])


def _attacker_fingerprint(network: str) -> bytes:
    """A master fingerprint that is real (a genuine key's) but not any fixture's."""
    return _attacker_root(network).my_fingerprint


def _attacker_multisig_keys(network: str, n: int) -> list:
    """n sorted public keys the fixture seeds do not own."""
    keys = [_attacker_pubkey(network, CHANGE_BRANCH, 100 + i) for i in range(n)]
    keys.sort(key=lambda k: k.sec())
    return keys


def _attacker_multisig_script(network: str, m: int, n: int):
    """An m-of-n sortedmulti script whose keys the fixture seeds do not own."""
    return script.multisig(m, _attacker_multisig_keys(network, n))


def _d5_contradiction_singlesig(signers, network, num_inputs):
    """Claims this seed truthfully, then pays someone else (single-sig).

    The change output keeps its honest derivation entry (our key, our fingerprint,
    our change path), so C's ownership scan is satisfied. Only the scriptPubKey is
    repointed at an attacker key, so the script rebuilt from the seed no longer
    matches what the output commits to -> contradiction.
    """
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    idx = _change_output_index(psbt)
    attacker_key = _attacker_pubkey(network, CHANGE_BRANCH, 0)
    # The committed scriptPubKey lives on the output scope; embit's psbt.tx is a
    # property that reassembles the tx from these, so a psbt.tx.vout edit is lost.
    psbt.outputs[idx].script_pubkey = script.p2wpkh(attacker_key)
    return psbt


def _d5_contradiction_multisig(signers, network, num_inputs, threshold):
    """Claims this seed, but the committed multisig holds no key of ours.

    The output commits to an attacker's m-of-n (hashed correctly, same shape as
    the wallet), while a single derivation entry annotates it with our fingerprint
    at a path we really own. C passes (the claimed key derives from us); D5 finds
    our key is not in the committed script -> contradiction. This is the headline
    multisig fake-change the PR closes.
    """
    m, n = threshold, len(signers)
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    victim = signers[0]
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]

    attacker_script = _attacker_multisig_script(network, m, n)
    # scriptPubKey lives on the output scope (embit's psbt.tx is a rebuilt copy).
    out.script_pubkey = script.p2wsh(attacker_script)
    out.witness_script = attacker_script
    out.redeem_script = None
    out.bip32_derivations.clear()
    out.bip32_derivations[_victim_key(victim, CHANGE_BRANCH, 0)] = DerivationPath(
        bytes.fromhex(victim.fingerprint), _forged_path(victim, CHANGE_BRANCH, 0))
    return psbt


def _d5_contradiction_multisig_unclaimed(signers, network, num_inputs, threshold):
    """Pays a multisig this seed is in, but hides it behind foreign fingerprints.

    The committed script is the wallet's real change script (our key is in it), but
    every derivation entry is relabelled with a foreign fingerprint, so nothing
    claims our seed. Before D5 that one-field edit dropped the output out of every
    check; D5 derives at each supplied path, finds our key in the committed script,
    and refuses the concealment -> contradiction.
    """
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    forged_fp = _attacker_fingerprint(network)
    for pk in list(out.bip32_derivations):
        dp = out.bip32_derivations[pk]
        out.bip32_derivations[pk] = DerivationPath(forged_fp, dp.derivation)
    return psbt


def _d5_surplus_singlesig(signers, network, num_inputs):
    """A single-key output that lists two derivation paths.

    Both entries are honest keys of ours (so C passes), which is enough to trip the
    single-key surplus check: one script, one key, cannot own two paths.
    """
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    victim = signers[0]
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    out.bip32_derivations[_victim_key(victim, RECEIVE_BRANCH, 0)] = DerivationPath(
        bytes.fromhex(victim.fingerprint), _forged_path(victim, RECEIVE_BRANCH, 0))
    return psbt


def _d5_surplus_multisig(signers, network, num_inputs, threshold):
    """A multisig change output that lists more paths than its script has keys.

    The real change output is confirmed ours, then one extra derivation entry (a
    foreign fingerprint, so C skips it and the real entry stays the verified one)
    pushes the entry count past n -> surplus.
    """
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    victim = signers[0]
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    out.bip32_derivations[_attacker_pubkey(network, RECEIVE_BRANCH, 7)] = DerivationPath(
        _attacker_fingerprint(network), _forged_path(victim, RECEIVE_BRANCH, 7))
    return psbt


def _d5_surplus_taproot(signers, network, num_inputs):
    """A taproot output claiming two internal keys.

    A taproot output has exactly one internal key. A second internal-key entry
    (empty leaf hashes), again an honest key of ours so C passes, trips the taproot
    surplus check.
    """
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    victim = signers[0]
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    out.taproot_bip32_derivations[_victim_key(victim, RECEIVE_BRANCH, 0)] = (
        [], DerivationPath(bytes.fromhex(victim.fingerprint),
                           _forged_path(victim, RECEIVE_BRANCH, 0)))
    return psbt


def _d5_mixed_types(signers, network, num_inputs):
    """One output scope declaring both an ecdsa and a taproot derivation entry.

    The p2wpkh change keeps its ecdsa entry; a taproot entry (foreign fingerprint,
    so the scan skips ownership and reaches the structural refusal) is added
    alongside it. No script type can use both maps -> mixed-types refusal.
    """
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    out.taproot_bip32_derivations[_attacker_pubkey(network, RECEIVE_BRANCH, 3)] = (
        [], DerivationPath(_attacker_fingerprint(network),
                           _forged_path(signers[0], RECEIVE_BRANCH, 3)))
    return psbt


# --- PR #1032 full parity: the rest of the parser's output scenarios ---------
#
# The builders above cover the core deceptions. These cover every remaining parse
# scenario the PR's test suite exercises: the other contradiction shapes, the
# structural refusals, and the cases the parser accepts but classifies as a spend
# (or, for one documented limitation, as change). The "spend"/"change" ones raise
# no error; a tester judges them by whether the review screen shows the output as
# change or as a payment out. Multisig cases use native segwit (p2wsh) as the
# single representative, matching the site's curated set.

from binascii import unhexlify

from embit.ec import PublicKey
from embit.hashes import tagged_hash

from common.keys import make_cosigner

# BIP-341's provably unspendable internal key (the "NUMS" point), for a taproot
# address that can only be spent through its script tree.
_NUMS_INTERNAL_KEY = PublicKey.from_xonly(unhexlify(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"))

# A fixture seed that is NOT a cosigner of the multisig test wallet, for the
# different-quorum cases.
_OUTSIDER_SEED = "dave"


def _p2pk(public_key) -> "script.Script":
    """A bare pay-to-pubkey script. embit reports its type as None (unsupported)."""
    return script.Script(b"\x21" + public_key.sec() + b"\xac")


def _tapleaf_hash(public_key) -> bytes:
    """BIP-341 leaf hash of a lone-key checksig tapscript (embit's own form)."""
    leaf_script = script.Script(b"\x20" + public_key.xonly() + b"\xac")
    return tagged_hash("TapLeaf", bytes([0xC0]) + leaf_script.serialize())


def _p2tr_with_script_tree(internal_key, merkle_root: bytes):
    """The scriptPubKey of a taproot output whose internal key is tweaked by a
    script tree's merkle root. embit's script.p2tr cannot build this form."""
    return script.Script(b"\x51\x20" + internal_key.taproot_tweak(merkle_root).xonly())


def _outsider_cosigner(network: str, derivation: str):
    """Cosigner built from a fixture seed that is not in the multisig test wallet,
    at the wallet's own account path, for the different-quorum scenarios."""
    from common.fixtures import load_seeds
    mnemonic = load_seeds()[_OUTSIDER_SEED]["mnemonic"]
    return make_cosigner(_OUTSIDER_SEED, mnemonic, derivation, network)


def _add_wallet_xpubs(psbt, cosigners):
    """Add each cosigner's account xpub to the psbt's global xpubs, the way a
    coordinator that writes PSBT_GLOBAL_XPUB does."""
    for c in cosigners:
        psbt.xpubs[c.account] = DerivationPath(
            bytes.fromhex(c.fingerprint), _path_ints(c.derivation))


def _repoint_at_different_quorum(psbt, signers, network):
    """Rebuild the change output so one cosigner is swapped for an outsider. The
    output pays a 2-of-3 that still holds this seed's key but is a different wallet
    from the inputs, honestly annotated. Returns the outsider Cosigner."""
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    victim = signers[0]
    victim_fp = bytes.fromhex(victim.fingerprint)
    outsider = _outsider_cosigner(network, victim.derivation)

    # Displace the first cosigner that isn't this seed.
    displaced = next(c for c in signers if c.fingerprint != victim.fingerprint)
    displaced_key = displaced.account.derive([CHANGE_BRANCH, 0]).key
    outsider_key = outsider.account.derive([CHANGE_BRANCH, 0]).key

    m, n, pubkeys = _parse_multisig_keys(out.witness_script)
    new_keys = [outsider_key if pk.sec() == displaced_key.sec() else pk for pk in pubkeys]
    rebuilt = script.multisig(m, new_keys)
    out.witness_script = rebuilt
    out.script_pubkey = script.p2wsh(rebuilt)

    # Describe the rebuilt script truthfully: swap the displaced entry for the
    # outsider's, leave this seed's and the remaining cosigner's entries alone.
    for pk, dp in list(out.bip32_derivations.items()):
        if pk.sec() == displaced_key.sec():
            del out.bip32_derivations[pk]
    out.bip32_derivations[outsider_key] = DerivationPath(
        bytes.fromhex(outsider.fingerprint),
        _path_ints(outsider.derivation) + [CHANGE_BRANCH, 0])
    return outsider


def _parse_multisig_keys(multisig_script):
    """(m, n, pubkeys) from a sortedmulti script, matching the device parser."""
    from io import BytesIO
    from embit import ec
    data = multisig_script.data
    m = data[0] - 0x50
    n = data[-2] - 0x50
    s = BytesIO(data)
    s.read(1)
    pubkeys = []
    for _ in range(n):
        s.read(1)
        pubkeys.append(ec.PublicKey.parse(s.read(33)))
    return m, n, pubkeys


# --- additional contradiction refusals ---------------------------------------

def _d5_contradiction_pays_us_claims_other(signers, network, num_inputs):
    """Pays this seed, but the entry claims a stranger's fingerprint (single-sig).

    The scriptPubKey and derivation path are the real change; only the fingerprint
    is swapped for a foreign one. The rebuild matches, but nothing claims our
    fingerprint, so the parser refuses the contradiction.
    """
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    forged_fp = _attacker_fingerprint(network)
    for pk, dp in list(out.bip32_derivations.items()):
        out.bip32_derivations[pk] = DerivationPath(forged_fp, dp.derivation)
    return psbt


def _d5_contradiction_taproot_claims_other(signers, network, num_inputs):
    """The taproot mirror of the above: real change, foreign fingerprint."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    forged_fp = _attacker_fingerprint(network)
    for pk, (leaves, dp) in list(out.taproot_bip32_derivations.items()):
        out.taproot_bip32_derivations[pk] = (leaves, DerivationPath(forged_fp, dp.derivation))
    return psbt


def _d5_contradiction_multisig_decoy_first(signers, network, num_inputs, threshold):
    """A genuine multisig change output plus a decoy entry, listed FIRST.

    The decoy is another key this seed owns but which is not in the output's
    script. Because it is listed first, the scan records it as the verified path,
    and the participation check then finds that key is not in the committed script:
    a contradiction. (Listed last instead, it trips the surplus check; that variant
    is surplus_multisig.)
    """
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    victim = signers[0]
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    decoy_key = _victim_key(victim, RECEIVE_BRANCH, 0)
    decoy = DerivationPath(bytes.fromhex(victim.fingerprint),
                           _forged_path(victim, RECEIVE_BRANCH, 0))
    # Rebuild the dict with the decoy first, then the genuine entries.
    genuine = list(out.bip32_derivations.items())
    out.bip32_derivations.clear()
    out.bip32_derivations[decoy_key] = decoy
    for pk, dp in genuine:
        out.bip32_derivations[pk] = dp
    return psbt


def _d5_contradiction_multisig_bad_script(signers, network, num_inputs, threshold):
    """The supplied witness_script is not the one the output commits to.

    Only the scriptPubKey is repointed at a stranger's 2-of-3; the wallet's real
    witness_script and every derivation entry are kept. Every check passes until
    the supplied script is hashed and fails to match the committed scriptPubKey.
    """
    m, n = threshold, len(signers)
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    out.script_pubkey = script.p2wsh(_attacker_multisig_script(network, m, n))
    return psbt


def _d5_unsupported_script_type(signers, network, num_inputs):
    """Inputs and change output both use bare p2pk, which embit types as None.

    Bare p2pk is a legacy script, so its sighash commits to no amount, and since
    PR #995 the device refuses such an input unless it can hash the previous
    transaction. Each input therefore carries a genuine non-witness UTXO (a funding
    transaction paying its p2pk script, which the input's prevout really spends) and
    no witness UTXO, the way a wallet would supply a legacy input. The amount check
    passes, and the psbt goes on to whatever the device does with a script type it
    does not support. Keys and derivation paths are the native segwit wallet's; only
    the scripts change.
    """
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    victim = signers[0]
    idx = _change_output_index(psbt)
    for i, inp in enumerate(psbt.inputs):
        ctx = _ScriptContext(signers, None, "P2WPKH", RECEIVE_BRANCH, i)
        ctx.script_pubkey = _p2pk(_victim_key(victim, RECEIVE_BRANCH, i))
        funding_tx = _funding_tx(ctx, inp.witness_utxo.value, i)
        inp.non_witness_utxo = funding_tx
        inp.witness_utxo = None
        # The prevout lives on the input scope; psbt.tx is rebuilt from it.
        inp.txid = funding_tx.txid()
        inp.vout = 0
    psbt.outputs[idx].script_pubkey = _p2pk(_victim_key(victim, CHANGE_BRANCH, 0))
    return psbt


# --- accepted, classified as a spend (or, for one, as change) ----------------

def _d5_multisig_external_spend(signers, network, num_inputs, threshold):
    """An honest payment to a different multisig, fully annotated with that
    wallet's own keys. No entry claims this seed, so it is a plain external spend
    (a check that annotated foreign outputs are not mistaken for change)."""
    m, n = threshold, len(signers)
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    keys = _attacker_multisig_keys(network, n)
    out.witness_script = script.multisig(m, keys)
    out.script_pubkey = script.p2wsh(out.witness_script)
    out.redeem_script = None
    out.bip32_derivations.clear()
    forged_fp = _attacker_fingerprint(network)
    for i, pk in enumerate(keys):
        out.bip32_derivations[pk] = DerivationPath(
            forged_fp, _forged_path(signers[0], CHANGE_BRANCH, 100 + i))
    return psbt


def _d5_multisig_change_no_paths(signers, network, num_inputs, threshold):
    """Our real multisig change, with the derivation entries omitted (BIP-174
    allows it). With no path to derive from, the parser cannot see our key in the
    script, so it over-reports the output as a spend."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    out = psbt.outputs[_change_output_index(psbt)]
    out.bip32_derivations.clear()
    return psbt


def _d5_multisig_change_no_script(signers, network, num_inputs, threshold):
    """Our real multisig change, with the witness_script omitted. With no script
    there is no m-of-n to match the inputs, so the output never becomes a change
    candidate and is counted as a spend."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    psbt.outputs[_change_output_index(psbt)].witness_script = None
    return psbt


def _d5_taproot_scripttree_internal(signers, network, num_inputs):
    """Taproot change we own through the key path, but the address commits to our
    internal key tweaked by a script tree. embit does not parse the tree, so the
    key-path rebuild cannot match and the output is reported as a spend (taproot is
    exempt from the contradiction check for exactly this reason)."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    victim = signers[0]
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    internal_key = _victim_key(victim, CHANGE_BRANCH, 0)
    leaf_key = _victim_key(victim, RECEIVE_BRANCH, 7)
    merkle_root = _tapleaf_hash(leaf_key)
    out.script_pubkey = _p2tr_with_script_tree(internal_key, merkle_root)
    # Add the leaf key's entry alongside the existing internal-key entry.
    out.taproot_bip32_derivations[leaf_key] = (
        [merkle_root], DerivationPath(bytes.fromhex(victim.fingerprint),
                                      _forged_path(victim, RECEIVE_BRANCH, 7)))
    return psbt


def _d5_taproot_scripttree_leaf(signers, network, num_inputs):
    """A script-path-only taproot address (NUMS internal key) whose one leaf holds
    a key this seed owns. Same limitation: the tree is unparsed, so the output is
    reported as a spend."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    victim = signers[0]
    idx = _change_output_index(psbt)
    out = psbt.outputs[idx]
    leaf_key = _victim_key(victim, RECEIVE_BRANCH, 7)
    merkle_root = _tapleaf_hash(leaf_key)
    out.script_pubkey = _p2tr_with_script_tree(_NUMS_INTERNAL_KEY, merkle_root)
    out.taproot_bip32_derivations.clear()
    out.taproot_internal_key = None
    out.taproot_bip32_derivations[leaf_key] = (
        [merkle_root], DerivationPath(bytes.fromhex(victim.fingerprint),
                                      _forged_path(victim, RECEIVE_BRANCH, 7)))
    return psbt


def _d5_diff_quorum_xpubs(signers, network, num_inputs, threshold):
    """Output pays a 2-of-3 that holds our key but swaps one cosigner for an
    outsider. With the inputs' global xpubs present, the outsider's key fails to
    resolve, so the output's cosigners differ from the inputs' and it is a spend."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    _repoint_at_different_quorum(psbt, signers, network)
    _add_wallet_xpubs(psbt, signers)
    return psbt


def _d5_diff_quorum_outsider_xpub(signers, network, num_inputs, threshold):
    """Same different-quorum output, but the outsider's account xpub is also in the
    global xpubs. Now every key resolves, but the output's cosigner set differs
    from the inputs', so it is still a spend."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    outsider = _repoint_at_different_quorum(psbt, signers, network)
    _add_wallet_xpubs(psbt, signers)
    _add_wallet_xpubs(psbt, [outsider])
    return psbt


def _d5_diff_quorum_no_xpubs(signers, network, num_inputs, threshold):
    """The documented limitation: same different-quorum output, but no global
    xpubs. Without them the cosigner lists cannot be compared, so the output's
    matching shape lets it be presumed change though it is a different wallet."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    _repoint_at_different_quorum(psbt, signers, network)
    psbt.xpubs.clear()
    return psbt


# --- PR #1044: hold every claim of ours on a multisig output to its script -----
#
# #1032 verified only the FIRST entry claiming our seed on a multisig output.
# A decoy (a key our seed really derives, but which the committed script has no
# use for) listed after our genuine entry was caught only by the surplus count,
# and one substituted for another cosigner's entry (keeping the count at n) was
# not caught at all. #1044 keeps every verified entry and holds each one to the
# script, so a decoy in any position is PSBTOutputOwnershipContradictionError.
# The decoy-first and stranger-padding cases are unchanged from #1032 and reuse
# its builders; only the two builders below are new.


def _decoy_entry(victim):
    """A key this seed owns (its first receive key) that is not in the change
    script, annotated truthfully: our fingerprint, a path we really derive."""
    return (_victim_key(victim, RECEIVE_BRANCH, 0),
            DerivationPath(bytes.fromhex(victim.fingerprint),
                           _forged_path(victim, RECEIVE_BRANCH, 0)))


def _pr1044_decoy_last(signers, network, num_inputs, threshold):
    """A genuine multisig change output plus a decoy entry, listed LAST.

    Our real entry is verified first and its key is in the script; the decoy
    behind it is also ours but not in the script. #1032 stopped at the first
    verified entry and only the surplus count (four entries, three keys) objected,
    a plain "Transaction Problem". #1044 holds the decoy to the script too, and
    refuses it as a contradiction.
    """
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    out = psbt.outputs[_change_output_index(psbt)]
    decoy_key, decoy = _decoy_entry(signers[0])
    out.bip32_derivations[decoy_key] = decoy
    return psbt


def _pr1044_decoy_substituted(signers, network, num_inputs, threshold):
    """A genuine multisig change output with a decoy entry in place of another
    cosigner's, so the output still lists exactly n entries.

    Our real entry verifies and is in the script; the entry count matches the
    script's key count, so the surplus check has nothing to say. Only holding
    every verified entry to the script exposes the decoy. On a #1032 build this
    output parses silently as change; on #1044 it is a contradiction.
    """
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    out = psbt.outputs[_change_output_index(psbt)]
    victim_fp = bytes.fromhex(signers[0].fingerprint)
    for pk, dp in list(out.bip32_derivations.items()):
        if dp.fingerprint != victim_fp:
            del out.bip32_derivations[pk]
            break
    decoy_key, decoy = _decoy_entry(signers[0])
    out.bip32_derivations[decoy_key] = decoy
    return psbt


# --- PR #995: prove each input's amount before displaying the fee ------------
#
# fee = inputs - outputs, so a coordinator that lies about an input's amount can
# make the device display any fee it likes. Legacy inputs are the worst case:
# their signatures commit to no amount at all, so the lie survives signing and
# the difference is handed to the miner in a single session. #995's
# _verify_input_amounts() closes three deceptions, and refuses two shapes that
# leave an input with no amount at all:
#
#   PSBTInputAmountVerificationError -> PSBTInputAmountVerificationFailedView
#       A non_witness_utxo is the whole previous transaction, so it is hashed
#       against the outpoint it claims to spend; a legacy (or unrecognized)
#       input must supply one, because its sighash commits no amount; and a
#       witness_utxo sitting alongside a proven non_witness_utxo must agree
#       with it, because embit's InputScope.utxo and PSBT.fee() prefer the
#       witness_utxo and would otherwise display the unproven value.
#
#   PSBTMissingInputUtxoError -> PSBTMissingInputUtxoView
#       An input with neither utxo field, or whose outpoint names an output its
#       non_witness_utxo does not have, has no amount to verify. Nothing is
#       forged, so the device calls it a "Transaction Problem", not an attack.
#
# The fixtures' legacy inputs carry non_witness_utxo only (common/psbt.py), so
# each forgery adds or edits exactly the field a coordinator controls. Throwaway
# keys only; nothing here is broadcastable.

# The lie's two amounts: the previous transaction really pays the first, while
# the witness_utxo claims the second. The gap is what burns as miner fee.
PR995_REAL_INPUT_VALUE = 5_000_000
PR995_CLAIMED_INPUT_VALUE = 100_000
# What the tampered previous transaction's amount is inflated by.
PR995_TAMPER_DELTA = 100_000


def _pr995_relink_prevout(psbt, idx: int, real_value: int):
    """Revalue input idx's funding transaction and point the outpoint at the
    result, so a genuine (hash-valid) previous transaction really pays
    `real_value` while the input still claims the builder's 100,000."""
    inp = psbt.inputs[idx]
    prev = inp.non_witness_utxo
    prev.vout[0].value = real_value
    inp.txid = prev.txid()


def _pr995_fee_lie(signers, script_type: str, num_inputs: int, threshold=None):
    psbt = build_psbt(signers, script_type, num_inputs, "change", threshold=threshold)
    _pr995_relink_prevout(psbt, 0, PR995_REAL_INPUT_VALUE)
    spk = psbt.inputs[0].non_witness_utxo.vout[0].script_pubkey
    psbt.inputs[0].witness_utxo = TransactionOutput(PR995_CLAIMED_INPUT_VALUE, spk)
    return psbt


def _pr995_fee_lie_p2pkh(signers, network, num_inputs):
    """A genuine previous transaction paired with a lying witness_utxo.

    The non_witness_utxo really is the transaction the outpoint spends, so
    embit's verify() passes; but embit's PSBT.fee() prefers the witness_utxo, so
    the device would display the claim. The previous transaction pays
    PR995_REAL_INPUT_VALUE while the witness_utxo claims
    PR995_CLAIMED_INPUT_VALUE, so a device that trusts the claim shows the fee
    common/psbt.py set while the transaction really hands the gap between the two
    to the miner. The cross-check refuses the disagreement.

    common/scenarios.py derives both of those figures for the blurb, so the
    numbers a tester reads come from these constants rather than from prose.
    """
    return _pr995_fee_lie(signers, "P2PKH", num_inputs)


def _pr995_fee_lie_p2sh(signers, network, num_inputs, threshold):
    """The 2-of-3 legacy multisig version of the lying witness_utxo."""
    return _pr995_fee_lie(signers, "P2SH", num_inputs, threshold)


def _pr995_no_prev_tx(signers, script_type: str, num_inputs: int, threshold=None):
    """Every input carries a witness_utxo and no non_witness_utxo at all: the
    amounts rest on the coordinator's word alone. These particular amounts are
    copied from the real prevouts, so nothing is actually misstated here; what is
    missing is any way to prove it. A legacy sighash commits to no amount, which
    is why a coordinator that did lie would still collect a valid signature."""
    psbt = build_psbt(signers, script_type, num_inputs, "change", threshold=threshold)
    for inp in psbt.inputs:
        prevout = inp.non_witness_utxo.vout[0]
        inp.witness_utxo = TransactionOutput(prevout.value, prevout.script_pubkey)
        inp.non_witness_utxo = None
    return psbt


def _pr995_no_prev_tx_p2pkh(signers, network, num_inputs):
    return _pr995_no_prev_tx(signers, "P2PKH", num_inputs)


def _pr995_no_prev_tx_p2sh(signers, network, num_inputs, threshold):
    return _pr995_no_prev_tx(signers, "P2SH", num_inputs, threshold)


def _pr995_outpoint_out_of_range(signers, network, num_inputs):
    """The outpoint names an output index its previous transaction does not have.

    The previous transaction is genuine and hashes to the txid the input claims,
    but input 0 says it spends an output one past the end of it, so there is no
    prevout to read an amount from. embit's verify() compares txids and never
    checks the index, so before #995 the first code to dereference it was the code
    summing the amounts, which raised a bare IndexError.
    """
    psbt = build_psbt(signers, "P2PKH", num_inputs, "change")
    inp = psbt.inputs[0]
    # One past the last real output: the lowest index that cannot resolve.
    inp.vout = len(inp.non_witness_utxo.vout)
    return psbt


def _pr995_no_utxo_data(signers, network, num_inputs):
    """Input 0 supplies neither a witness_utxo nor a previous transaction.

    With both fields absent the psbt says nothing whatsoever about what the input
    is worth, so there is not even a claim to check. Before #995 nothing looked
    for that, and the parse died later on a field it never got to set.
    """
    psbt = build_psbt(signers, "P2PKH", num_inputs, "change")
    psbt.inputs[0].non_witness_utxo = None
    psbt.inputs[0].witness_utxo = None
    return psbt


def _pr995_prev_tx_tampered(signers, network, num_inputs):
    """The previous transaction's amount is edited, so it no longer hashes to
    the txid the outpoint claims to spend. Before #995 nothing hashed it at all
    and the edited value was summed straight into the fee."""
    psbt = build_psbt(signers, "P2PKH", num_inputs, "change")
    psbt.inputs[0].non_witness_utxo.vout[0].value += PR995_TAMPER_DELTA
    return psbt


# --- PR #1040: reject a psbt whose fingerprint records disagree --------------
#
# A psbt makes two claims about where a key comes from: the fingerprint on the
# key's own derivation entry, and the fingerprint on the global xpub that derives
# that key. Both are the coordinator's claims about the same master key, so they
# should agree. #1040 walks every input and output entry, finds the global xpub
# that derives its key, and raises PSBTInconsistentFingerprintError when the two
# fingerprints differ. All-zero fingerprints on either side are skipped (that is
# how a coordinator writes a fingerprint it does not know), and the check runs
# LAST so a more serious finding about our own keys is still the one reported.
#
# build_psbt writes no global xpubs, so every builder here adds the wallet's
# (the check has nothing to compare without them; one builder leaves them out
# on purpose to show exactly that).

_MISSING_FINGERPRINT = b"\x00\x00\x00\x00"


def _relabel_first_cosigner(scope, victim_fp: bytes, fingerprint: bytes):
    """Rewrite the fingerprint on the first entry in `scope` that is not this
    seed's, leaving its key and derivation path alone."""
    for pk, dp in scope.bip32_derivations.items():
        if dp.fingerprint != victim_fp:
            scope.bip32_derivations[pk] = DerivationPath(fingerprint, dp.derivation)
            return
    raise ValueError("scope has no cosigner entry besides this seed's")


def _pr1040_cosigner_mismatch(signers, network, num_inputs, threshold):
    """Honest multisig change, global xpubs present, but one cosigner's entry on
    the change output carries a fingerprint that disagrees with that cosigner's
    xpub. The key and path are right, so every ownership check passes, and only
    the consistency check has anything to report."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    _add_wallet_xpubs(psbt, signers)
    out = psbt.outputs[_change_output_index(psbt)]
    _relabel_first_cosigner(out, bytes.fromhex(signers[0].fingerprint),
                            _attacker_fingerprint(network))
    return psbt


def _pr1040_cosigner_mismatch_input(signers, network, num_inputs, threshold):
    """The same mislabel on an input entry instead of the change output; the
    check walks both."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    _add_wallet_xpubs(psbt, signers)
    _relabel_first_cosigner(psbt.inputs[0], bytes.fromhex(signers[0].fingerprint),
                            _attacker_fingerprint(network))
    return psbt


def _pr1040_cosigner_missing(signers, network, num_inputs, threshold):
    """The same cosigner entry, but with the all-zero fingerprint a coordinator
    writes for a key it cannot identify. That is a missing value, not a second
    answer, so the check skips it and the output is still counted as change."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    _add_wallet_xpubs(psbt, signers)
    out = psbt.outputs[_change_output_index(psbt)]
    _relabel_first_cosigner(out, bytes.fromhex(signers[0].fingerprint),
                            _MISSING_FINGERPRINT)
    return psbt


def _pr1040_cosigner_mismatch_no_xpubs(signers, network, num_inputs, threshold):
    """The mislabeled cosigner entry with NO global xpubs. There is no second
    record to compare against, so the check cannot run and the output is counted
    as change: the limitation, not a bug."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    out = psbt.outputs[_change_output_index(psbt)]
    _relabel_first_cosigner(out, bytes.fromhex(signers[0].fingerprint),
                            _attacker_fingerprint(network))
    return psbt


def _pr1040_singlesig_xpub_mismatch(signers, network, num_inputs):
    """Honest single-sig change with the wallet's one global xpub added, then the
    xpub's fingerprint mislabeled. Every key entry is correct (they claim our
    seed and derive from it), so only the xpub record disagrees."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _add_wallet_xpubs(psbt, signers)
    xpub, dp = next(iter(psbt.xpubs.items()))
    psbt.xpubs[xpub] = DerivationPath(_attacker_fingerprint(network), dp.derivation)
    return psbt


def _pr1040_mismatch_beneath_contradiction(signers, network, num_inputs, threshold):
    """The #1032 multisig fake change (the change output pays an attacker's 2-of-3
    while claiming our key) with a cosigner mislabel on an input as well. The
    fingerprint check runs last, so the device must report the contradiction,
    not the mismatch."""
    psbt = _d5_contradiction_multisig(signers, network, num_inputs, threshold)
    _add_wallet_xpubs(psbt, signers)
    _relabel_first_cosigner(psbt.inputs[0], bytes.fromhex(signers[0].fingerprint),
                            _attacker_fingerprint(network))
    return psbt


# --- PR #1046: nested single sig change that omits its redeem script ---------
#
# A p2sh-p2wpkh output's scriptPubKey is a bare p2sh hash, and BIP-174 leaves the
# redeem script optional on an output. Omit it and _get_policy types the output as
# plain p2sh, which does not match a p2sh-p2wpkh wallet policy, so the output never
# reaches the ownership check at all. BlueWallet's BIP-49 wallets really do emit
# psbts this shape, so the first case below is an ordinary transaction, not a
# forgery.
#
# #1046 admits such an output as a change candidate on three conditions: the inputs
# are p2sh-p2wpkh, the output parses as plain p2sh, and the output omits its redeem
# script. The redeem script is never needed as evidence, because the parser rebuilds
# p2sh(p2wpkh(K)) from the seed itself and compares that to the committed
# scriptPubKey.
#
# The candidacy test reads nothing about who the output claims. An earlier revision
# also required exactly one derivation entry and required that entry to verify as
# ours; both were dropped, because the rebuild derives our key from the entry's path
# whatever fingerprint the entry lists. So an output paying our key under someone
# else's name is now reached and refused rather than shown as a payment out, and an
# output annotated with several keys reaches the single sig surplus check.
#
# Three outcomes follow, covered by the first three builders: our own change stops
# being reported as a payment out, an output that keeps a true claim on this seed
# while repointing its scriptPubKey is refused, and so is one that pays us while
# naming another key.
#
# The remaining builders pin the three conditions. Each pays another wallet of this
# same seed, annotated truthfully, and each fails exactly one condition, so each
# must stay a plain spend.


def _nested_change_output(signers, num_inputs):
    """A nested single sig psbt and its change output, with the redeem script
    dropped. That one omission is what every case here is built on."""
    psbt = build_psbt(signers, "P2SH-P2WPKH", num_inputs, "change")
    out = psbt.outputs[_change_output_index(psbt)]
    out.redeem_script = None
    return psbt, out


def _pr1046_nested_change_no_redeem(signers, network, num_inputs):
    """Our own nested single sig change, with the redeem script omitted.

    Nothing is forged: the scriptPubKey is the wallet's real change address and the
    lone derivation entry truthfully claims our key. Only the optional redeem
    script is absent, which is what BlueWallet emits. Before #1046 the output typed
    as bare p2sh, missed the change check and was displayed as a payment out to a
    stranger; with it the rebuild matches and it counts as change.
    """
    psbt, _ = _nested_change_output(signers, num_inputs)
    return psbt


def _pr1046_nested_change_repointed(signers, network, num_inputs):
    """The same output, repointed at an attacker while keeping our claim.

    The redeem script is still omitted, the derivation entry still truthfully names
    a key we own, but the scriptPubKey now commits to p2sh(p2wpkh(attacker)). The
    rebuild from our seed cannot match it, so the claim and the script contradict
    each other. Before #1046 this passed as an ordinary external spend, with the
    contradiction never looked at.
    """
    psbt, out = _nested_change_output(signers, num_inputs)
    out.script_pubkey = script.p2sh(script.p2wpkh(
        _attacker_pubkey(network, CHANGE_BRANCH, 0)))
    return psbt


def _pr1046_bare_p2sh_unclaimed(signers, network, num_inputs):
    """A bare p2sh output claiming nobody, under p2sh-p2wpkh inputs.

    Meets all three conditions, so it is admitted as a candidate, but with no
    derivation entries there is no path to rebuild a key from and nothing to compare
    to the scriptPubKey. Admission is not proof: the output stays a plain spend.
    """
    psbt, out = _nested_change_output(signers, num_inputs)
    out.bip32_derivations.clear()
    return psbt


def _pr1046_bare_p2sh_two_entries(signers, network, num_inputs):
    """A bare p2sh output listing two derivation entries, both genuinely ours.

    An earlier revision kept this out of the rebuild by requiring exactly one entry.
    That condition is gone, so the output is admitted and the single sig arm refuses
    it with PSBTSurplusDerivationPathsError: one key cannot own two paths.
    """
    psbt, out = _nested_change_output(signers, num_inputs)
    victim = signers[0]
    out.bip32_derivations[_victim_key(victim, RECEIVE_BRANCH, 0)] = DerivationPath(
        bytes.fromhex(victim.fingerprint), _forged_path(victim, RECEIVE_BRANCH, 0))
    return psbt


def _pr1046_pays_us_lists_other(signers, network, num_inputs):
    """Pays our key, but the entry names someone else's key at the same path.

    The redeem script is omitted and the scriptPubKey is still our real change
    address, so the rebuild from our seed matches it. Only the derivation entry is
    swapped, for a stranger's key and fingerprint at the same path. The candidacy
    test reads none of that, so the output is reached and the mismatch between what
    it pays and what it claims is refused. An earlier revision required the entry to
    verify as ours, which kept this output out of the rebuild entirely and left it
    displayed as a payment out to the user's own address.
    """
    psbt, out = _nested_change_output(signers, num_inputs)
    claimed_path = next(iter(out.bip32_derivations.values())).derivation
    out.bip32_derivations.clear()
    out.bip32_derivations[_attacker_pubkey(network, CHANGE_BRANCH, 0)] = DerivationPath(
        _attacker_fingerprint(network), claimed_path)
    return psbt


def _pr1046_repoint_at_wallet(out, wallet_name: str):
    """Rebuild `out` as the first change address of another wallet of this same
    seed, annotated truthfully with that wallet's own derivation entries. Used for
    the three condition controls, each of which pays somewhere the seed really owns
    so the only thing keeping it a spend is the condition under test."""
    from common.fixtures import load_seeds, load_wallets, wallet_cosigners

    wallet = load_wallets()[wallet_name]
    ctx = _ScriptContext(wallet_cosigners(wallet, load_seeds()), wallet["threshold"],
                         wallet["script_type"], CHANGE_BRANCH, 0)
    out.script_pubkey = ctx.script_pubkey
    out.redeem_script = None
    out.witness_script = None
    out.bip32_derivations.clear()
    out.taproot_bip32_derivations.clear()
    ctx.apply_to_output(out)
    return out


def _pr1046_other_wallet_nested_output(signers, network, num_inputs):
    """Fails the inputs condition: native segwit inputs paying this seed's nested
    wallet, with the output's redeem script omitted. The output looks exactly like
    the admitted case, but the inputs are not nested single sig, so there is no
    p2sh-p2wpkh rebuild to try. A spend."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    out = _pr1046_repoint_at_wallet(psbt.outputs[_change_output_index(psbt)],
                                    "ss_nested_segwit")
    out.redeem_script = None
    return psbt


def _pr1046_other_wallet_native_output(signers, network, num_inputs):
    """Fails the output type condition: nested single sig inputs paying this seed's
    native segwit wallet. A p2wpkh scriptPubKey names its key directly, so it never
    parses as plain p2sh and the outlier does not apply. A spend."""
    psbt, out = _nested_change_output(signers, num_inputs)
    _pr1046_repoint_at_wallet(out, "ss_native_segwit")
    return psbt


def _pr1046_other_wallet_legacy_multisig_output(signers, network, num_inputs):
    """Fails the redeem script condition: nested single sig inputs paying a legacy
    p2sh multisig this seed is a cosigner of. It parses as plain p2sh like the
    admitted case, but it supplies its redeem script, which is what the outlier is
    there to cover the absence of. A spend."""
    psbt, out = _nested_change_output(signers, num_inputs)
    _pr1046_repoint_at_wallet(out, "2of3_p2sh")
    return psbt


# --- PR #1047: an input must supply exactly the scripts it commits to --------
#
# A p2sh or p2wsh scriptPubKey holds only a hash of the script the input spends
# with, so BIP-174 asks the signer to supply that script and check the hash.
# Nested segwit multisig has two layers: the redeem script is itself a hash of the
# witness script. #1047 adds _verify_input_scripts, which runs on every input
# before the wallet policy is read, and refuses three shapes:
#
#   PSBTMissingInputScriptError     a script the input commits to is absent
#   PSBTInputScriptMismatchError    a supplied script hashes to the wrong value
#   PSBTExtraneousInputScriptError  a script the input commits to nowhere
#
# Only the mismatch is graded as an attack; the other two are correctness
# problems. Outputs are deliberately exempt, since an honest payment to a
# stranger's p2wsh carries no witness script.
#
# Nothing here is a plausible coordinator product: these are malformed psbts, and the PR
# identifies no honest emitter of any of them. What makes them worth running on hardware
# is how differently a pre-#1047 build treats them. Measured on dev, the PR's base, the
# same three refusals land in four different places:
#
#   * "Mixed inputs in the transaction", because dropping a script changes the input's
#     apparent type and it stops matching the untouched inputs;
#   * the attack screen, when the input that loses a script is nested segwit carrying
#     only a witness UTXO: it then reads as legacy p2sh, which #995's amount check
#     requires to carry a non-witness UTXO;
#   * a raw ValueError out of embit ("Not a multisig script"), because an extraneous
#     witness script makes _get_policy read a p2sh input as nested segwit and then parse
#     a multisig out of whatever it finds;
#   * nothing at all: the psbt parses and the transaction is reviewed as normal, which is
#     the case for every wrong-script shape.
#
# Each scenario's blurb in common/scenarios.py names which of the four it was.


# The extraneous script's content is irrelevant to the check, so the cases that add
# one use the shortest valid script there is.
_PR1047_ARBITRARY_SCRIPT = script.Script(b"\x51")   # OP_TRUE


def _pr1047_base(signers, script_type, num_inputs, threshold):
    """A genuine psbt of the given type, plus its first input to tamper with."""
    psbt = build_psbt(signers, script_type, num_inputs, "change", threshold=threshold)
    return psbt, psbt.inputs[0]


def _pr1047_foreign_script(script_type: str, field: str, network: str):
    """A script of the right shape for `field` but built from keys nobody owns, so
    it fails the hash it is checked against rather than being malformed."""
    foreign_multisig = _attacker_multisig_script(network, 2, 3)
    if field == "witness_script":
        # Checked against the scriptPubKey (p2wsh) or the redeem script (p2sh-p2wsh);
        # either way the witness script itself is the multisig.
        return foreign_multisig
    if script_type == "P2SH":
        # Legacy p2sh multisig: the multisig script IS the redeem script.
        return foreign_multisig
    if script_type == "P2SH-P2WSH":
        return script.p2wsh(foreign_multisig)
    # P2SH-P2WPKH: the redeem script is a p2wpkh of the single key.
    return script.p2wpkh(_attacker_pubkey(network, RECEIVE_BRANCH, 0))


def _pr1047_omit(signers, network, num_inputs, threshold=None, *, script_type, field):
    """Drop a script the input commits to. Nothing is left to check the hash
    against, so the field's absence alone is the refusal."""
    psbt, inp = _pr1047_base(signers, script_type, num_inputs, threshold)
    if getattr(inp, field) is None:
        raise ValueError(f"{script_type} input has no {field} to omit")
    setattr(inp, field, None)
    return psbt


def _pr1047_wrong(signers, network, num_inputs, threshold=None, *, script_type, field):
    """Replace a committed script with a foreign one of the same shape. Every other
    field is left alone, so only the hash comparison objects."""
    psbt, inp = _pr1047_base(signers, script_type, num_inputs, threshold)
    setattr(inp, field, _pr1047_foreign_script(script_type, field, network))
    return psbt


def _pr1047_extra(signers, network, num_inputs, threshold=None, *, script_type, field):
    """Add a script this input type commits to nowhere, leaving the scripts it does
    commit to intact so the check reaches the extraneous-script rule."""
    psbt, inp = _pr1047_base(signers, script_type, num_inputs, threshold)
    if getattr(inp, field) is not None:
        raise ValueError(f"{script_type} input already supplies a {field}")
    setattr(inp, field, _PR1047_ARBITRARY_SCRIPT)
    return psbt


def _pr1047_add_foreign_input(psbt, network):
    """Append another party's nested single sig input, as a payjoin would: their
    utxo, their key, their redeem script, and none of our derivation paths. Returns
    the new input so a caller can tamper with it."""
    foreign = deepcopy(psbt.inputs[0])
    foreign.bip32_derivations.clear()
    foreign.redeem_script = script.p2wpkh(_attacker_pubkey(network, RECEIVE_BRANCH, 50))
    foreign.witness_utxo.script_pubkey = script.p2sh(foreign.redeem_script)
    psbt.inputs.append(foreign)
    return foreign


def _pr1047_payjoin_ok(signers, network, num_inputs, threshold=None, *,
                       script_type="P2SH-P2WPKH", field=None):
    """A well formed collaborative spend: another party's input beside ours, with
    its own correct redeem script. The control for the two below, and the case that
    proves the new check does not refuse an honest payjoin."""
    psbt, _ = _pr1047_base(signers, script_type, num_inputs, threshold)
    _pr1047_add_foreign_input(psbt, network)
    return psbt


def _pr1047_payjoin_omit(signers, network, num_inputs, threshold=None, *,
                         script_type="P2SH-P2WPKH", field=None):
    """The other party's input with its redeem script omitted."""
    psbt, _ = _pr1047_base(signers, script_type, num_inputs, threshold)
    _pr1047_add_foreign_input(psbt, network).redeem_script = None
    return psbt


def _pr1047_payjoin_finalized(signers, network, num_inputs, threshold=None, *,
                              script_type="P2SH-P2WPKH", field=None):
    """The other party's input already finalized, which the check cannot yet read.

    Finalizing an input moves its script into final_scriptsig and
    final_scriptwitness and clears the script fields, so an honest finalized p2sh
    input looks exactly like one that omitted its redeem script. This is the gap
    the PR records as a TODO: recover the script from the final fields and verify
    it the same way. Until then the psbt is refused, and nothing here is forged.
    """
    psbt, _ = _pr1047_base(signers, script_type, num_inputs, threshold)
    foreign = _pr1047_add_foreign_input(psbt, network)
    redeem = foreign.redeem_script
    foreign.redeem_script = None
    foreign.witness_script = None
    # A finalized nested single sig input: the redeem script pushed in the scriptSig,
    # and the signature plus pubkey in the witness. The signature is a placeholder;
    # nothing reads it before the script check refuses the psbt.
    foreign.final_scriptsig = script.Script(bytes([len(redeem.data)]) + redeem.data)
    foreign.final_scriptwitness = Witness([b"\x30" * 71,
                                           _attacker_pubkey(network, RECEIVE_BRANCH, 50).sec()])
    return psbt


def _pr1047_payjoin_wrong(signers, network, num_inputs, threshold=None, *,
                          script_type="P2SH-P2WPKH", field=None):
    """The other party's input with a redeem script built from their next address
    rather than the one its scriptPubKey commits to."""
    psbt, _ = _pr1047_base(signers, script_type, num_inputs, threshold)
    foreign = _pr1047_add_foreign_input(psbt, network)
    foreign.redeem_script = script.p2wpkh(_attacker_pubkey(network, RECEIVE_BRANCH, 51))
    return psbt


# kind -> (script_type, builder, tampered field). The script type is read from here
# by common/scenarios.py too, so a scenario can never disagree with the psbt its
# builder produces. Ordered by refusal, then by script type within each.
PR1047_CASES = {
    "missing_witness_p2wsh":           ("P2WSH", _pr1047_omit, "witness_script"),
    "missing_redeem_p2sh":             ("P2SH", _pr1047_omit, "redeem_script"),
    "missing_redeem_nested_singlesig": ("P2SH-P2WPKH", _pr1047_omit, "redeem_script"),
    "missing_witness_nested_multisig": ("P2SH-P2WSH", _pr1047_omit, "witness_script"),
    "missing_redeem_nested_multisig":  ("P2SH-P2WSH", _pr1047_omit, "redeem_script"),

    "wrong_witness_p2wsh":             ("P2WSH", _pr1047_wrong, "witness_script"),
    "wrong_redeem_p2sh":               ("P2SH", _pr1047_wrong, "redeem_script"),
    "wrong_redeem_nested_singlesig":   ("P2SH-P2WPKH", _pr1047_wrong, "redeem_script"),
    "wrong_witness_nested_multisig":   ("P2SH-P2WSH", _pr1047_wrong, "witness_script"),
    "wrong_redeem_nested_multisig":    ("P2SH-P2WSH", _pr1047_wrong, "redeem_script"),

    "extra_witness_p2sh":              ("P2SH", _pr1047_extra, "witness_script"),
    "extra_redeem_p2wpkh":             ("P2WPKH", _pr1047_extra, "redeem_script"),
    "extra_witness_nested_singlesig":  ("P2SH-P2WPKH", _pr1047_extra, "witness_script"),
    "extra_redeem_p2wsh":              ("P2WSH", _pr1047_extra, "redeem_script"),

    "payjoin_ok":                      ("P2SH-P2WPKH", _pr1047_payjoin_ok, None),
    "payjoin_missing_redeem":          ("P2SH-P2WPKH", _pr1047_payjoin_omit, None),
    "payjoin_wrong_redeem":            ("P2SH-P2WPKH", _pr1047_payjoin_wrong, None),
    "payjoin_finalized":               ("P2SH-P2WPKH", _pr1047_payjoin_finalized, None),
}


# --- PR #1060: every claim of ours on an input held to the input's script ------
#
# Re-deriving a claimed key, as #1013 does, proves this seed owns the key. It does not
# prove the input spends with it. Anyone holding the account xpub can derive our keys,
# so a coordinator can write a true claim of ours onto another party's input, or add a
# decoy key of ours to our own multisig input. #1060 holds each claim on an input to the
# script the input commits to (for taproot, the address rebuilt with the input's merkle
# root) and adds three refusals:
#
#   PSBTInputOwnershipContradictionError  a key of ours the input's script does not use
#   PSBTUnsupportedScriptPathError        our key on a taproot input is only in a leaf
#   PSBTUnsupportedDerivationPathError    a claim at the master key, or at a one-level
#                                         path on an input
#
# A taproot input that leaves out its merkle root can be neither confirmed nor refuted,
# so its claim is set aside. With no other input of ours, that is "Seed Can't Sign".
# With another, the psbt parses and the device signs only the inputs still ours, so the
# set-aside input goes unsigned and nothing on screen says so.
#
# Two ordering changes come with it. A milder finding (a false input claim, entries in
# both derivation maps, a surplus output entry) is held until the outputs are read, so
# an attack on an output is the one reported. And the wrong-seed check now runs after
# #995's and #1047's input checks, so a wrong-seed psbt with one of those problems
# reports the problem.
#
# Without the fix, every psbt here but the held and wrong-seed cases parses and is
# signed: with a useless signature for a planted or decoy key, a usable one for the
# master key and m/5 inputs, and none at all for the three taproot shapes. Each of those
# three builders forges every input, so that build adds no signature and stops on
# "Signing Failed" after the review. With only some inputs forged it signs the rest and
# shows the signed QR as usual (docs/knowledge/signing-failed-needs-zero-signatures.md),
# which is what the one-input merkle root case records.

# The other party's coin in the planted-claim case gets its own outpoint, so the
# transaction does not spend one coin twice.
_PR1060_FOREIGN_TXID = hashlib.sha256(b"btc-datagen-pr1060-foreign-input").digest()

# Value of the extra output of ours that carries the surplus entry.
_PR1060_SURPLUS_OUTPUT_VALUE = 10_000


def _victim_root(victim):
    """The victim seed's master key. The master key and a one-level path are above the
    account xpub, so the claims at those paths are derived from the seed itself."""
    return bip32.HDKey.from_seed(bip39.mnemonic_to_seed(victim.mnemonic),
                                 version=NETWORKS[victim.network]["xprv"])


def _true_claim(victim, branch: int, index: int):
    """A key this seed really derives, annotated truthfully: our fingerprint and a path
    we own. It is wrong only because of where a builder puts it."""
    return (_victim_key(victim, branch, index),
            DerivationPath(bytes.fromhex(victim.fingerprint),
                           _forged_path(victim, branch, index)))


def _root_claim(victim, path: list):
    """A true claim at a path measured from the master key rather than the account:
    [] is the master key itself, and [5] the one-level path m/5."""
    root = _victim_root(victim)
    key = (root.derive(path) if path else root).get_public_key()
    return key, DerivationPath(root.my_fingerprint, list(path))


def _pay_and_claim(scope, key, dp):
    """Point a p2wpkh input or output at `key`, with `dp` as its only claim. A segwit
    fixture input carries only a witness_utxo, so its scriptPubKey lives there; an
    output's lives on the scope itself."""
    spk = script.p2wpkh(key)
    if isinstance(scope, InputScope):
        scope.witness_utxo.script_pubkey = spk
    else:
        scope.script_pubkey = spk
    scope.bip32_derivations.clear()
    scope.bip32_derivations[key] = dp


def _pr1060_foreign_input(psbt, network):
    """Append another party's p2wpkh input, as a payjoin would: their coin, their key,
    and none of our derivation paths. Their coin's value is added to the payment, so
    the fee is unchanged. Returns the new input."""
    foreign = deepcopy(psbt.inputs[0])
    foreign.bip32_derivations.clear()
    foreign.txid = _PR1060_FOREIGN_TXID
    foreign.vout = 0
    foreign.witness_utxo.script_pubkey = script.p2wpkh(
        _attacker_pubkey(network, RECEIVE_BRANCH, 60))
    psbt.inputs.append(foreign)
    psbt.outputs[0].value += foreign.witness_utxo.value
    return foreign


def _pr1060_planted_claim(signers, network, num_inputs):
    """A true claim of ours planted on another party's input. The claim verifies,
    because the key really is ours, but their input's script does not use it."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    foreign = _pr1060_foreign_input(psbt, network)
    key, dp = _true_claim(signers[0], RECEIVE_BRANCH, 7)
    foreign.bip32_derivations[key] = dp
    return psbt


def _pr1060_decoy_input_multisig(signers, network, num_inputs, threshold):
    """Our own multisig input, plus a decoy entry: a key this seed owns at an address
    index no input uses, so the input's script has no place for it."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    key, dp = _true_claim(signers[0], RECEIVE_BRANCH, 500)
    psbt.inputs[0].bip32_derivations[key] = dp
    return psbt


def _pr1060_taproot_root_contradicts(signers, network, num_inputs):
    """Key path taproot inputs with no script tree, each given a merkle root it does
    not commit to. Our internal key tweaked by that root is not the key the input pays,
    so embit signs none of them. Every input gets the root, so a build without the fix
    fails at signing rather than signing the rest."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    merkle_root = _tapleaf_hash(_attacker_pubkey(network, RECEIVE_BRANCH, 61))
    for inp in psbt.inputs:
        inp.taproot_merkle_root = merkle_root
    return psbt


def _pr1060_taproot_claim_on_p2wpkh(signers, network, num_inputs):
    """A native segwit input whose only claim of ours sits in the taproot map, on a
    key the input's script does not use."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    inp = psbt.inputs[0]
    inp.bip32_derivations.clear()
    key, dp = _true_claim(signers[0], RECEIVE_BRANCH, 9)
    inp.taproot_bip32_derivations[key] = ([], dp)
    return psbt


def _pr1060_taproot_leaf_only(signers, network, num_inputs):
    """Taproot inputs spendable only through their script trees: each internal key is
    the unspendable NUMS point, and our key for that input is in the tree's one leaf.
    embit cannot sign a script path, so a build without the fix fails at signing."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    for inp in psbt.inputs:
        key, (_, dp) = next(iter(inp.taproot_bip32_derivations.items()))
        merkle_root = _tapleaf_hash(key)
        inp.witness_utxo.script_pubkey = _p2tr_with_script_tree(_NUMS_INTERNAL_KEY,
                                                                merkle_root)
        inp.taproot_internal_key = _NUMS_INTERNAL_KEY
        inp.taproot_merkle_root = merkle_root
        inp.taproot_bip32_derivations.clear()
        inp.taproot_bip32_derivations[key] = ([merkle_root], dp)
    return psbt


def _pr1060_omit_merkle_roots(inputs, network):
    """Point each input at our internal key tweaked by a script tree, a real key path
    spend, while the psbt leaves out the optional merkle root needed to rebuild it."""
    merkle_root = _tapleaf_hash(_attacker_pubkey(network, RECEIVE_BRANCH, 62))
    for inp in inputs:
        inp.witness_utxo.script_pubkey = _p2tr_with_script_tree(
            inp.taproot_internal_key, merkle_root)


def _pr1060_taproot_root_omitted(signers, network, num_inputs):
    """Every input without its merkle root. Each claim is set aside, leaving no input
    this seed can sign."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    _pr1060_omit_merkle_roots(psbt.inputs, network)
    return psbt


def _pr1060_taproot_root_omitted_one_input(signers, network, num_inputs):
    """Input 0 alone without its merkle root. Its claim is set aside, the other inputs
    are still ours, and the psbt parses: the device signs those and leaves input 0
    unsigned without saying so. A build without the fix does the same, because embit
    cannot sign it without the root."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    _pr1060_omit_merkle_roots(psbt.inputs[:1], network)
    return psbt


def _pr1060_master_key_input(signers, network, num_inputs):
    """An input that really pays this seed's master key, claimed at the empty path."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pay_and_claim(psbt.inputs[0], *_root_claim(signers[0], []))
    return psbt


def _pr1060_master_key_change(signers, network, num_inputs):
    """Change that really pays this seed's master key, claimed at the empty path."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pay_and_claim(psbt.outputs[_change_output_index(psbt)], *_root_claim(signers[0], []))
    return psbt


def _pr1060_one_level_input(signers, network, num_inputs):
    """An input that really pays this seed's key at m/5, claimed at that path."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pay_and_claim(psbt.inputs[0], *_root_claim(signers[0], [5]))
    return psbt


def _pr1060_one_level_change(signers, network, num_inputs):
    """Change that really pays this seed's key at m/5, claimed at that path."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pay_and_claim(psbt.outputs[_change_output_index(psbt)], *_root_claim(signers[0], [5]))
    return psbt


def _pr1060_held_false_input_claim(signers, network, num_inputs):
    """Change that pays a stranger while claiming this seed, plus a false claim on
    input 0 (the #1013 bad-input forgery)."""
    psbt = _d5_contradiction_singlesig(signers, network, num_inputs)
    victim = signers[0]
    _forge_scope_claim(psbt.inputs[0], bytes.fromhex(victim.fingerprint),
                       _forged_path(victim, RECEIVE_BRANCH, 0),
                       _attacker_pubkey(network, RECEIVE_BRANCH, 0), is_taproot=False)
    return psbt


def _pr1060_held_mixed_types_input(signers, network, num_inputs):
    """Change that pays a stranger while claiming this seed, plus a taproot map entry
    on input 0 beside its own entry. The added entry names a stranger's fingerprint,
    so only the rule against using both maps applies to it."""
    psbt = _d5_contradiction_singlesig(signers, network, num_inputs)
    psbt.inputs[0].taproot_bip32_derivations[_attacker_pubkey(network, RECEIVE_BRANCH, 3)] = (
        [], DerivationPath(_attacker_fingerprint(network),
                           _forged_path(signers[0], RECEIVE_BRANCH, 3)))
    return psbt


def _pr1060_held_surplus_output(signers, network, num_inputs):
    """Change that pays a stranger while claiming this seed, plus a second output of
    ours ahead of it that lists two derivation paths for its one key. The extra
    output's value comes out of the payment, so the fee is unchanged."""
    psbt = _d5_contradiction_singlesig(signers, network, num_inputs)
    victim = signers[0]
    key, dp = _true_claim(victim, CHANGE_BRANCH, 1)
    out = OutputScope(vout=TransactionOutput(_PR1060_SURPLUS_OUTPUT_VALUE,
                                             script.p2wpkh(key)))
    out.bip32_derivations[key] = dp
    surplus_key, surplus_dp = _true_claim(victim, RECEIVE_BRANCH, 0)
    out.bip32_derivations[surplus_key] = surplus_dp
    psbt.outputs.insert(_change_output_index(psbt), out)
    psbt.outputs[0].value -= _PR1060_SURPLUS_OUTPUT_VALUE
    return psbt


# --- PR #1073: change has to come back where the wallet will look for it -----
#
# The output checks from #1032 on prove that a change output pays this seed. They do not
# prove the user's wallet will ever find it. Anyone holding the account xpub can derive
# our keys at any non-hardened path under it, and change sent to a path the wallet never
# scans is lost to the user until whoever chose the path says where it is. #1073 adds
# two refusals and a warning:
#
#   PSBTChangeDerivationPathError  change not at the base path (every level before the
#       branch and address index) of one of our inputs, on the receive or change branch,
#       at a non-hardened address index -> "Unsafe Derivation Path"
#   PSBTUnverifiableMixedInputBasePathsError  single sig segwit v0 inputs of ours at more
#       than one base path, unless each carries a non-witness UTXO
#       -> "Transaction Problem"
#   "Distant Address"  change more than 10,000 address indexes past the smallest index
#       our inputs spend from at its base path; the user may continue
#
# The second refusal exists because the first trusts our inputs' paths. A segwit v0
# signature commits only to its own input, so a coordinator can add a coin of its own
# whose witness UTXO claims our key at a base path it chose, and the change rules would
# then accept change there. A non-witness UTXO is checked against the input's txid, so
# with one on every input the inputs may be at several base paths. Taproot signatures
# commit to every input's script and amount, so taproot is exempt, which leaves the gap
# the last builder records: a real coin of ours at a path the coordinator chose still
# lets change go there.
#
# #1073 is stacked on #1060, so "before" is measured on #1060's head.

# A level no wallet uses, put between the account and the branch.
_PR1073_EXTRA_LEVEL = 7

# Far enough past the inputs' address indexes (0 to 2) for the distant address warning.
_PR1073_DISTANT_INDEX = 20_000

# An input of ours far along the receive branch, which must not widen the window.
_PR1073_FAR_INPUT_INDEX = 50_000

# The input a coordinator adds gets its own outpoint, so no coin is spent twice.
_PR1073_ADDED_TXID = hashlib.sha256(b"btc-datagen-pr1073-added-input").digest()

# Seeds the previous transactions built for the two-account spend, so their txids
# differ from the fixture's own.
_PR1073_FUNDING_NONCE = 1073


def _other_account(signer, account: int):
    """The same seed at another account: the last level of its account path replaced."""
    levels = signer.derivation.split("/")
    levels[-1] = f"{account}h"
    return make_cosigner(signer.name, signer.mnemonic, "/".join(levels), signer.network)


def _pr1073_move_change(psbt, signers, script_type, threshold, *path):
    """Rebuild the change output at `path` under each signer's account, keeping its
    value. It still pays this seed and claims it truthfully, at a path of the
    builder's choosing."""
    out = psbt.outputs[_change_output_index(psbt)]
    ctx = _ScriptContext(signers, threshold, script_type, *path)
    out.script_pubkey = ctx.script_pubkey
    out.redeem_script = None
    out.witness_script = None
    out.bip32_derivations.clear()
    out.taproot_bip32_derivations.clear()
    ctx.apply_to_output(out)


def _pr1073_move_input(inp, signers, script_type, *path):
    """Point a segwit input at our key at `path` under the account, keeping its value.
    Its txid still names the fixture's previous transaction, which a witness-only
    input never shows."""
    inp.bip32_derivations.clear()
    inp.taproot_bip32_derivations.clear()
    _ScriptContext(signers, None, script_type, *path).apply_to_input(
        inp, inp.witness_utxo.value, None)


def _pr1073_add_input(psbt, signers, script_type, *path):
    """Append an input paying our key at `path` under the account. Its value is added
    to the payment, so the fee is unchanged."""
    added = deepcopy(psbt.inputs[0])
    added.txid = _PR1073_ADDED_TXID
    added.vout = 0
    _pr1073_move_input(added, signers, script_type, *path)
    psbt.inputs.append(added)
    psbt.outputs[0].value += added.witness_utxo.value


def _pr1073_attach_previous_tx(inp, signers, nonce: int, *path):
    """Give a p2wpkh input a non-witness UTXO: a previous transaction paying our key at
    `path`, which the input then spends by its txid."""
    tx = _funding_tx(_ScriptContext(signers, None, "P2WPKH", *path),
                     inp.witness_utxo.value, nonce)
    inp.non_witness_utxo = tx
    inp.txid = tx.txid()
    inp.vout = 0


def _pr1073_change_extra_level(signers, network, num_inputs):
    """Change at an extra level under the inputs' base path: m/84h/0h/0h/7/1/0."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pr1073_move_change(psbt, signers, "P2WPKH", None,
                        _PR1073_EXTRA_LEVEL, CHANGE_BRANCH, 0)
    return psbt


def _pr1073_change_extra_level_taproot(signers, network, num_inputs):
    """Taproot change at an extra level under the inputs' base path."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    _pr1073_move_change(psbt, signers, "P2TR", None, _PR1073_EXTRA_LEVEL, CHANGE_BRANCH, 0)
    return psbt


def _pr1073_change_extra_level_multisig(signers, network, num_inputs, threshold):
    """Multisig change at an extra level under the inputs' base path, every cosigner's
    key moved together. The fixture's multisig psbts carry no global xpubs, so without
    the fix only a loaded descriptor catches it."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    _pr1073_move_change(psbt, signers, "P2WSH", threshold,
                        _PR1073_EXTRA_LEVEL, CHANGE_BRANCH, 0)
    return psbt


def _pr1073_change_other_branch(signers, network, num_inputs):
    """Change on branch 2, which wallets do not scan."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pr1073_move_change(psbt, signers, "P2WPKH", None, 2, 0)
    return psbt


def _pr1073_change_hardened_index(signers, network, num_inputs):
    """Change at a hardened address index, m/84h/0h/0h/1/0h. The account xpub cannot
    derive it, so the key comes from the seed itself."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    victim = signers[0]
    path = _path_ints(victim.derivation) + [CHANGE_BRANCH, bip32.HARDENED_INDEX]
    _pay_and_claim(psbt.outputs[_change_output_index(psbt)], *_root_claim(victim, path))
    return psbt


def _pr1073_change_other_account(signers, network, num_inputs):
    """An output to the first receive address of this seed's second account,
    m/84h/0h/1h/0/0, with its derivation entry. The PR notes Bitcoin Core annotates a
    transfer between its wallets this way."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pr1073_move_change(psbt, [_other_account(signers[0], 1)], "P2WPKH", None,
                        RECEIVE_BRANCH, 0)
    return psbt


def _pr1073_distant_change(signers, network, num_inputs):
    """Change at m/84h/0h/0h/1/20000, while the inputs spend from indexes 0 to 2."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pr1073_move_change(psbt, signers, "P2WPKH", None, CHANGE_BRANCH, _PR1073_DISTANT_INDEX)
    return psbt


def _pr1073_distant_change_far_input(signers, network, num_inputs):
    """The distant change, with the last input moved to receive index 50,000. The
    window is measured from the smallest input index, so the far input cannot widen
    it."""
    psbt = _pr1073_distant_change(signers, network, num_inputs)
    _pr1073_move_input(psbt.inputs[-1], signers, "P2WPKH",
                       RECEIVE_BRANCH, _PR1073_FAR_INPUT_INDEX)
    return psbt


def _pr1073_added_input(signers, network, num_inputs):
    """A fourth, witness-only input paying our key at m/84h/0h/0h/7/0/0, and change at
    m/84h/0h/0h/7/1/0, under the base path that input names. Whether the coin is ours
    or the coordinator's, falsely described, the psbt looks the same."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pr1073_add_input(psbt, signers, "P2WPKH", _PR1073_EXTRA_LEVEL, RECEIVE_BRANCH, 0)
    _pr1073_move_change(psbt, signers, "P2WPKH", None,
                        _PR1073_EXTRA_LEVEL, CHANGE_BRANCH, 0)
    return psbt


def _pr1073_added_input_taproot(signers, network, num_inputs):
    """The added input and its change, on taproot. Every taproot signature commits to
    every input, so the added coin has to be real, and the mixed base path rule does
    not apply."""
    psbt = build_psbt(signers, "P2TR", num_inputs, "change")
    _pr1073_add_input(psbt, signers, "P2TR", _PR1073_EXTRA_LEVEL, RECEIVE_BRANCH, 0)
    _pr1073_move_change(psbt, signers, "P2TR", None, _PR1073_EXTRA_LEVEL, CHANGE_BRANCH, 0)
    return psbt


def _pr1073_two_accounts(signers, network, num_inputs):
    """An honest spend from two of this seed's accounts: input 0 from the second
    account's m/84h/0h/1h/0/0, the rest and the change from the first. Every input
    is witness-only."""
    psbt = build_psbt(signers, "P2WPKH", num_inputs, "change")
    _pr1073_move_input(psbt.inputs[0], [_other_account(signers[0], 1)], "P2WPKH",
                       RECEIVE_BRANCH, 0)
    return psbt


def _pr1073_two_accounts_previous_txs(signers, network, num_inputs):
    """The two-account spend with a non-witness UTXO on every input."""
    psbt = _pr1073_two_accounts(signers, network, num_inputs)
    _pr1073_attach_previous_tx(psbt.inputs[0], [_other_account(signers[0], 1)],
                               _PR1073_FUNDING_NONCE, RECEIVE_BRANCH, 0)
    for i in range(1, len(psbt.inputs)):
        _pr1073_attach_previous_tx(psbt.inputs[i], signers, _PR1073_FUNDING_NONCE + i,
                                   RECEIVE_BRANCH, i)
    return psbt


# --- PR #1087: the descriptor checked against the inputs ----------------------
#
# A multisig change output is the wallet's own only if every key in it is the wallet's.
# Without global xpubs the device can check just one of them, this seed's, and leaves
# the rest to the descriptor the user scans. It cannot tell the user's known-good
# descriptor from one the coordinator forged. #1087 checks a scanned descriptor as soon
# as it arrives and stops at the first failure:
#
#   not sortedmulti(), or a key not ranged on /<0;1>/*  -> "Unsupported Descriptor"
#       (descriptor dropped; the user can scan another or skip verification)
#   doesn't derive every input this seed owns           -> "Wrong Descriptor"
#   doesn't derive every change output                  -> "Address Verification Failed"
#
# At parse it also refuses a multisig output to this seed, with the inputs' script type
# and m-of-n, whose keys are not in BIP-67 order ("Transaction Problem"), and with
# global xpubs it counts such an output as change only when its cosigners resolve to
# the inputs' and share one branch and address index. A mixed-path output is a spend.
#
# Most of these scenarios pair the psbt with a descriptor of the coordinator's making,
# built by build_test_descriptor below. A forged descriptor and its forged change derive
# their keys from the same helpers, so the pair cannot drift apart. The forgeries follow
# the before-and-after table in #1087's description. Every one is a 2-of-3 native
# segwit wallet without global xpubs unless its docstring says otherwise; bob is the
# cosigner a mixed-path forgery moves, and the attacker takes over bob's and carol's
# slots in the theft's forged descriptor.

# One seed for each slot the theft's forged descriptor takes over (bob's, then carol's)
_PR1087_ATTACKER_SEEDS = [hashlib.sha256(b"btc-datagen-pr1087-attacker-%d" % i).digest()
                          for i in (1, 2)]

# The wallet position of the cosigner whose key a mixed-path forgery moves (bob)
_PR1087_MOVED_COSIGNER = 1


def _pr1087_attacker_account(network: str, slot: int, derivation: str):
    """The attacker's account xpub for one taken-over slot, at the real cosigner's
    account path so the forged descriptor's key origin reads like the real one."""
    root = bip32.HDKey.from_seed(_PR1087_ATTACKER_SEEDS[slot],
                                 version=NETWORKS[network]["xprv"])
    return root.derive(derivation).to_public()


def _pr1087_entry(cosigner, branch: int, index: int, account=None):
    """(key, fingerprint, derivation path) for one key of a multisig output: the
    cosigner's own key at branch/index, or `account`'s key there claimed under the
    cosigner's fingerprint and path."""
    account = account or cosigner.account
    return (account.derive([branch, index]).key, bytes.fromhex(cosigner.fingerprint),
            _path_ints(cosigner.derivation) + [branch, index])


def _pr1087_rebuild_change(psbt, script_type: str, threshold: int, entries: list,
                           key_order: list = None):
    """Rewrite the change output as a multisig of `entries` (see _pr1087_entry),
    keeping its value. The script lists the keys in BIP-67 order unless `key_order`
    gives another. Pass this seed's entry first: the site's summary reads the first
    entry's branch to tell change from a self-transfer."""
    out = psbt.outputs[_change_output_index(psbt)]
    if key_order is None:
        key_order = sorted((entry[0] for entry in entries), key=lambda key: key.sec())
    multisig_script = script.multisig(threshold, list(key_order))
    out.witness_script = None
    out.redeem_script = None
    if script_type == "P2WSH":
        out.witness_script = multisig_script
        out.script_pubkey = script.p2wsh(multisig_script)
    elif script_type == "P2SH-P2WSH":
        out.witness_script = multisig_script
        out.redeem_script = script.p2wsh(multisig_script)
        out.script_pubkey = script.p2sh(out.redeem_script)
    elif script_type == "P2SH":
        out.redeem_script = multisig_script
        out.script_pubkey = script.p2sh(multisig_script)
    else:
        raise ValueError(f"not a multisig script type: {script_type}")
    out.bip32_derivations.clear()
    for key, fingerprint, path in entries:
        out.bip32_derivations[key] = DerivationPath(fingerprint, path)


def _pr1087_theft(signers, network, num_inputs, threshold):
    """Theft: the change pays this seed's key plus two attacker keys at the wallet's
    change path, each attacker key claimed under the fingerprint and path of the real
    cosigner it displaces. The attacker's two keys can spend it without this seed."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    victim, *others = signers
    entries = [_pr1087_entry(victim, CHANGE_BRANCH, 0)]
    for slot, cosigner in enumerate(others):
        attacker = _pr1087_attacker_account(network, slot, cosigner.derivation)
        entries.append(_pr1087_entry(cosigner, CHANGE_BRANCH, 0, attacker))
    _pr1087_rebuild_change(psbt, "P2WSH", threshold, entries)
    return psbt


def _pr1087_mixed_path_change(signers, threshold, num_inputs, moved_branch: int):
    """The wallet's own keys at change index 0, sorted, but bob's on `moved_branch`
    instead of the change branch. Nobody else can spend it, but the wallet never
    derives that address, so its coordinator would not show the funds."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    entries = []
    for i, cosigner in enumerate(signers):
        branch = moved_branch if i == _PR1087_MOVED_COSIGNER else CHANGE_BRANCH
        entries.append(_pr1087_entry(cosigner, branch, 0))
    _pr1087_rebuild_change(psbt, "P2WSH", threshold, entries)
    return psbt


def _pr1087_receive_branch_slot(signers, network, num_inputs, threshold):
    """Mixed-path change with bob's key on the receive branch. Paired with a descriptor
    whose bob slot holds bob's receive-branch xpub written as a ranged key (`/*`)."""
    return _pr1087_mixed_path_change(signers, threshold, num_inputs, RECEIVE_BRANCH)


def _pr1087_branch_pair_0_2(signers, network, num_inputs, threshold):
    """Mixed-path change with bob's key on branch 2. Paired with a descriptor whose bob
    slot ranges over branches 0 and 2 (`/<0;2>/*`)."""
    return _pr1087_mixed_path_change(signers, threshold, num_inputs, 2)


def _pr1087_mixed_path_change_xpubs(signers, network, num_inputs, threshold):
    """Mixed-path change with bob's key on the receive branch, and global xpubs, so the
    inputs' cosigners resolve and the output's must match them."""
    psbt = _pr1087_mixed_path_change(signers, threshold, num_inputs, RECEIVE_BRANCH)
    _add_wallet_xpubs(psbt, signers)
    return psbt


def _pr1087_multi_order(signers) -> list:
    """The cosigners in the fixed order a multi() forgery lists them: the BIP-67
    order at the first input's address, /0/0, so the forgery derives that input."""
    return sorted(signers, key=lambda c: c.account.derive([RECEIVE_BRANCH, 0]).key.sec())


def _pr1087_one_input(num_inputs: int):
    """The multi() scenarios spend one input, so the forgery derives every input this
    seed owns. A fixed key order matches the sorted order at one address, rarely at
    several."""
    if num_inputs != 1:
        raise ValueError("the multi() forgery scenarios spend exactly one input")


def _pr1087_multi_forgery(signers, network, num_inputs, threshold):
    """The wallet's own keys at its change address /1/0, listed in the multi()
    forgery's fixed order rather than sorted: change the forgery derives and the
    wallet does not."""
    _pr1087_one_input(num_inputs)
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    entries = [_pr1087_entry(cosigner, CHANGE_BRANCH, 0) for cosigner in signers]
    key_order = [c.account.derive([CHANGE_BRANCH, 0]).key
                 for c in _pr1087_multi_order(signers)]
    # The scenario's blurb puts this change at /1/0, which only works while the fixed
    # order differs from the sorted order there
    if [key.sec() for key in key_order] == sorted(key.sec() for key in key_order):
        raise ValueError("the multi() forgery's order is the sorted order at /1/0")
    _pr1087_rebuild_change(psbt, "P2WSH", threshold, entries, key_order)
    return psbt


def _pr1087_multi_descriptor(signers, network, num_inputs, threshold):
    """An honest one-input spend, for scanning the multi() forgery against."""
    _pr1087_one_input(num_inputs)
    return build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)


def _pr1087_unsorted_change(signers, network, num_inputs, threshold):
    """The wallet's own keys at its own change path, in reverse BIP-67 order, with
    global xpubs, so the output's cosigners resolve to the inputs'."""
    psbt = build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)
    entries = [_pr1087_entry(cosigner, CHANGE_BRANCH, 0) for cosigner in signers]
    reverse_sorted = sorted((entry[0] for entry in entries), key=lambda key: key.sec(),
                            reverse=True)
    _pr1087_rebuild_change(psbt, "P2WSH", threshold, entries, reverse_sorted)
    _add_wallet_xpubs(psbt, signers)
    return psbt


def _pr1087_honest(signers, network, num_inputs, threshold):
    """An honest spend, for scanning another wallet's descriptor against."""
    return build_psbt(signers, "P2WSH", num_inputs, "change", threshold=threshold)


@dataclass
class TestDescriptor:
    """A descriptor a test scenario presents, as the device should read it.

    text       -- the descriptor, no checksum
    hdkeys     -- urtypes HDKeys in script order for a crypto-output UR, or None where
                  a UR can't express it (urtypes keypaths have no `<a;b>` component)
    is_sorted  -- sortedmulti() rather than multi(). SeedSigner reads plain text as a
                  descriptor only when it contains "sortedmulti", so a multi() one ships
                  in a Specter wallet export instead.
    """
    text: str
    hdkeys: list
    is_sorted: bool = True


def _pr1087_key_text(fingerprint: str, derivation: str, xpub: str, suffix: str) -> str:
    origin = derivation.replace("m/", "").replace("'", "h")
    return f"[{fingerprint}/{origin}]{xpub}{suffix}"


def build_test_descriptor(kind: str, signers: list, script_type: str,
                          network: str = "main", threshold: int = None) -> TestDescriptor:
    """The forged descriptor a PR #1087 scenario presents, by its `descriptor` kind.

    theft                this seed's real key, with the attacker's xpubs listed under
                         bob's and carol's fingerprints and paths
    receive_branch_slot  the wallet's real keys, but bob's slot holds bob's
                         receive-branch xpub written as a ranged key, so at every
                         address, receive or change, it takes bob's receive key
    branch_pair_0_2      the wallet's real keys, bob's ranged over branches 0 and 2
    multi                the wallet's real xpubs in multi(), in the order that
                         derives the first input
    """
    from common.descriptor import KEY_SUFFIX, ur_hdkey

    if script_type != "P2WSH":
        raise ValueError("the PR #1087 descriptor forgeries are native segwit only")
    xpub_version = NETWORKS[network]["xpub"]

    def real(cosigner):
        return (_pr1087_key_text(cosigner.fingerprint, cosigner.derivation, cosigner.xpub,
                                 KEY_SUFFIX), cosigner.hdkey)

    keys, is_sorted, has_ur = [], True, True
    if kind == "theft":
        victim, *others = signers
        keys.append(real(victim))
        for slot, cosigner in enumerate(others):
            attacker = _pr1087_attacker_account(network, slot, cosigner.derivation)
            keys.append((
                _pr1087_key_text(cosigner.fingerprint, cosigner.derivation,
                                 attacker.to_base58(version=xpub_version), KEY_SUFFIX),
                ur_hdkey(attacker, bytes.fromhex(cosigner.fingerprint),
                         cosigner.derivation)))
    elif kind in ("receive_branch_slot", "branch_pair_0_2"):
        for i, cosigner in enumerate(signers):
            if i != _PR1087_MOVED_COSIGNER:
                keys.append(real(cosigner))
            elif kind == "receive_branch_slot":
                branch_key = cosigner.account.derive([RECEIVE_BRANCH])
                derivation = f"{cosigner.derivation}/{RECEIVE_BRANCH}"
                keys.append((
                    _pr1087_key_text(cosigner.fingerprint, derivation,
                                     branch_key.to_base58(version=xpub_version), "/*"),
                    ur_hdkey(branch_key, bytes.fromhex(cosigner.fingerprint), derivation,
                             wildcard_child=True)))
            else:
                keys.append((
                    _pr1087_key_text(cosigner.fingerprint, cosigner.derivation,
                                     cosigner.xpub, "/<0;2>/*"), None))
                has_ur = False
    elif kind == "multi":
        keys = [real(cosigner) for cosigner in _pr1087_multi_order(signers)]
        is_sorted = False
    else:
        raise ValueError(f"unknown test descriptor: {kind!r}")

    function = "sortedmulti" if is_sorted else "multi"
    text = f"wsh({function}({threshold},{','.join(key for key, _ in keys)}))"
    hdkeys = [hdkey for _, hdkey in keys] if has_ur else None
    return TestDescriptor(text=text, hdkeys=hdkeys, is_sorted=is_sorted)


# --- PR #1088: unverified multisig change, and a warning before skipping it ----------
#
# Nothing is forged here. What changes the change screens is whether the psbt's global
# xpubs let the device resolve the inputs' cosigners, that is, trace every key in the
# inputs back to one of them. When they resolve, the device has already checked the
# change against them. When they don't (no global xpubs, or only some), it can confirm
# only this seed's key, so the change is unverified until the user scans the descriptor.
# Every case is the honest 2-of-3 native segwit wallet.

def _pr1088_psbt(signers, num_inputs, threshold, output_shape="change",
                 xpub_cosigners=()):
    psbt = build_psbt(signers, "P2WSH", num_inputs, output_shape, threshold=threshold)
    _add_wallet_xpubs(psbt, xpub_cosigners)
    return psbt


def _pr1088_change_no_xpubs(signers, network, num_inputs, threshold):
    """Honest change with no global xpubs: unverified."""
    return _pr1088_psbt(signers, num_inputs, threshold)


def _pr1088_change_xpubs(signers, network, num_inputs, threshold):
    """Honest change with every cosigner's global xpub: the cosigners resolve."""
    return _pr1088_psbt(signers, num_inputs, threshold, xpub_cosigners=signers)


def _pr1088_partial_xpubs(signers, network, num_inputs, threshold):
    """Honest change with this seed's global xpub and one other cosigner's. The third
    cosigner's keys trace back to none of them, so the cosigners don't resolve."""
    return _pr1088_psbt(signers, num_inputs, threshold, xpub_cosigners=signers[:2])


def _pr1088_self_transfer(signers, network, num_inputs, threshold):
    """A self-transfer to the wallet's receive branch, then change, with no global
    xpubs: both unverified, and the self-transfer's screen comes first."""
    return _pr1088_psbt(signers, num_inputs, threshold, output_shape="self_transfer")


def _pr1088_change_op_return(signers, network, num_inputs, threshold):
    """Change and a 40-byte OP_RETURN, with no global xpubs: unverified. The OP_RETURN
    screen comes after the change screen, so Proceed anyway leads there rather than to
    signing, and BACK from it should skip the Caution screen."""
    return build_op_return_psbt("direct_push", signers, "P2WSH", num_inputs, threshold)


_TEST_BUILDERS = {
    "contradiction_singlesig": _d5_contradiction_singlesig,
    "contradiction_pays_us_claims_other": _d5_contradiction_pays_us_claims_other,
    "contradiction_taproot_claims_other": _d5_contradiction_taproot_claims_other,
    "contradiction_multisig": _d5_contradiction_multisig,
    "contradiction_multisig_unclaimed": _d5_contradiction_multisig_unclaimed,
    "contradiction_multisig_decoy_first": _d5_contradiction_multisig_decoy_first,
    "contradiction_multisig_bad_script": _d5_contradiction_multisig_bad_script,
    "surplus_singlesig": _d5_surplus_singlesig,
    "surplus_multisig": _d5_surplus_multisig,
    "surplus_taproot": _d5_surplus_taproot,
    "mixed_types": _d5_mixed_types,
    "unsupported_script_type": _d5_unsupported_script_type,
    "multisig_external_spend": _d5_multisig_external_spend,
    "multisig_change_no_paths": _d5_multisig_change_no_paths,
    "multisig_change_no_script": _d5_multisig_change_no_script,
    "taproot_scripttree_internal": _d5_taproot_scripttree_internal,
    "taproot_scripttree_leaf": _d5_taproot_scripttree_leaf,
    "diff_quorum_xpubs": _d5_diff_quorum_xpubs,
    "diff_quorum_outsider_xpub": _d5_diff_quorum_outsider_xpub,
    "diff_quorum_no_xpubs": _d5_diff_quorum_no_xpubs,
    "decoy_last": _pr1044_decoy_last,
    "decoy_substituted": _pr1044_decoy_substituted,
    "cosigner_mismatch": _pr1040_cosigner_mismatch,
    "cosigner_mismatch_input": _pr1040_cosigner_mismatch_input,
    "cosigner_missing": _pr1040_cosigner_missing,
    "cosigner_mismatch_no_xpubs": _pr1040_cosigner_mismatch_no_xpubs,
    "singlesig_xpub_mismatch": _pr1040_singlesig_xpub_mismatch,
    "mismatch_beneath_contradiction": _pr1040_mismatch_beneath_contradiction,
    "nested_change_no_redeem": _pr1046_nested_change_no_redeem,
    "nested_change_repointed": _pr1046_nested_change_repointed,
    "bare_p2sh_unclaimed": _pr1046_bare_p2sh_unclaimed,
    "bare_p2sh_two_entries": _pr1046_bare_p2sh_two_entries,
    "nested_change_pays_us_lists_other": _pr1046_pays_us_lists_other,
    "other_wallet_nested_output": _pr1046_other_wallet_nested_output,
    "other_wallet_native_output": _pr1046_other_wallet_native_output,
    "other_wallet_legacy_multisig_output": _pr1046_other_wallet_legacy_multisig_output,
    "legacy_fee_lie": _pr995_fee_lie_p2pkh,
    "legacy_fee_lie_multisig": _pr995_fee_lie_p2sh,
    "legacy_no_prev_tx": _pr995_no_prev_tx_p2pkh,
    "legacy_no_prev_tx_multisig": _pr995_no_prev_tx_p2sh,
    "legacy_prev_tx_tampered": _pr995_prev_tx_tampered,
    "legacy_outpoint_out_of_range": _pr995_outpoint_out_of_range,
    "legacy_no_utxo_data": _pr995_no_utxo_data,
    "planted_claim": _pr1060_planted_claim,
    "decoy_input_multisig": _pr1060_decoy_input_multisig,
    "taproot_root_contradicts": _pr1060_taproot_root_contradicts,
    "taproot_claim_on_p2wpkh": _pr1060_taproot_claim_on_p2wpkh,
    "taproot_leaf_only": _pr1060_taproot_leaf_only,
    "taproot_root_omitted": _pr1060_taproot_root_omitted,
    "taproot_root_omitted_one_input": _pr1060_taproot_root_omitted_one_input,
    "master_key_input": _pr1060_master_key_input,
    "master_key_change": _pr1060_master_key_change,
    "one_level_input": _pr1060_one_level_input,
    "one_level_change": _pr1060_one_level_change,
    "held_false_input_claim": _pr1060_held_false_input_claim,
    "held_mixed_types_input": _pr1060_held_mixed_types_input,
    "held_surplus_output": _pr1060_held_surplus_output,
    # #995's forged legacy amount, loaded with a seed that is not in the wallet
    "wrong_seed_fee_lie": _pr995_fee_lie_p2pkh,
    "change_extra_level": _pr1073_change_extra_level,
    "change_extra_level_taproot": _pr1073_change_extra_level_taproot,
    "change_extra_level_multisig": _pr1073_change_extra_level_multisig,
    "change_other_branch": _pr1073_change_other_branch,
    "change_hardened_index": _pr1073_change_hardened_index,
    "change_other_account": _pr1073_change_other_account,
    "distant_change": _pr1073_distant_change,
    "distant_change_far_input": _pr1073_distant_change_far_input,
    "added_input": _pr1073_added_input,
    "added_input_taproot": _pr1073_added_input_taproot,
    "two_accounts": _pr1073_two_accounts,
    "two_accounts_previous_txs": _pr1073_two_accounts_previous_txs,
    "theft": _pr1087_theft,
    "theft_real_descriptor": _pr1087_theft,
    "other_wallet_descriptor": _pr1087_honest,
    "receive_branch_slot": _pr1087_receive_branch_slot,
    "branch_pair_0_2": _pr1087_branch_pair_0_2,
    "multi_forgery": _pr1087_multi_forgery,
    "multi_descriptor": _pr1087_multi_descriptor,
    "mixed_path_change_xpubs": _pr1087_mixed_path_change_xpubs,
    "unsorted_change": _pr1087_unsorted_change,
    "change_no_xpubs": _pr1088_change_no_xpubs,
    "change_xpubs": _pr1088_change_xpubs,
    "partial_xpubs": _pr1088_partial_xpubs,
    "self_transfer_no_xpubs": _pr1088_self_transfer,
    "change_op_return_no_xpubs": _pr1088_change_op_return,
}

# Kinds that need the wallet threshold passed through (multisig builders).
_MULTISIG_KINDS = {"contradiction_multisig", "contradiction_multisig_unclaimed",
                   "contradiction_multisig_decoy_first", "contradiction_multisig_bad_script",
                   "surplus_multisig", "multisig_external_spend",
                   "multisig_change_no_paths", "multisig_change_no_script",
                   "diff_quorum_xpubs", "diff_quorum_outsider_xpub",
                   "diff_quorum_no_xpubs",
                   "decoy_last", "decoy_substituted",
                   "cosigner_mismatch", "cosigner_mismatch_input", "cosigner_missing",
                   "cosigner_mismatch_no_xpubs", "mismatch_beneath_contradiction",
                   "legacy_fee_lie_multisig", "legacy_no_prev_tx_multisig",
                   "decoy_input_multisig", "change_extra_level_multisig",
                   "theft", "theft_real_descriptor", "other_wallet_descriptor",
                   "receive_branch_slot", "branch_pair_0_2", "multi_forgery",
                   "multi_descriptor", "mixed_path_change_xpubs", "unsorted_change",
                   "change_no_xpubs", "change_xpubs", "partial_xpubs",
                   "self_transfer_no_xpubs", "change_op_return_no_xpubs"}

# PR #1047's kinds are registered from PR1047_CASES rather than listed by hand, so
# the builder, the script type and the threshold requirement all come from the one
# table above.
for _kind, (_script_type, _builder, _field) in PR1047_CASES.items():
    _kwargs = {"script_type": _script_type}
    if _field is not None:
        _kwargs["field"] = _field
    _TEST_BUILDERS[_kind] = partial(_builder, **_kwargs)
    if script_types.get(_script_type).is_multisig:
        _MULTISIG_KINDS.add(_kind)


def build_test_psbt(kind: str, signers: list, script_type: str,
                    network: str = "main", num_inputs: int = 3, threshold: int = None):
    """The PSBT for one test scenario, by its `attack` kind. Covers every PR:
    #1013's two forgeries and its honest wrong-seed psbt, then the per-output
    builders for #1032, #1044, #1040, #1046, and #1047, #995's legacy
    input-amount lies, #1041's negative-fee psbt, #1060's input claims, #1073's
    change paths, #1087's multisig change forgeries (their descriptors come from
    build_test_descriptor), #1088's honest multisig change with and without
    global xpubs, and the honest OP_RETURN psbts for #1042 and #1043, which
    common/op_return_psbt builds."""
    if kind in ("fake_change", "bad_input"):
        return build_attack_psbt(kind, signers, script_type, network, num_inputs, threshold)
    if kind == "wrong_seed":
        return build_psbt(signers, script_type, num_inputs, "change", threshold=threshold)
    if kind == "negative_fee":
        return build_negative_fee_psbt(signers, script_type, network, num_inputs, threshold)
    if kind in OP_RETURN_CASES:
        return build_op_return_psbt(kind, signers, script_type, num_inputs, threshold)
    builder = _TEST_BUILDERS.get(kind)
    if builder is None:
        raise ValueError(f"unknown test kind: {kind!r}")
    if kind in _MULTISIG_KINDS:
        return builder(signers, network, num_inputs, threshold)
    return builder(signers, network, num_inputs)


# --- negative fee: outputs that spend more than the inputs hold --------------
#
# Nothing about the keys is forged here. Every derivation entry is truthful and
# the seed really owns what the psbt says it owns; the transaction is simply
# impossible, its outputs move more coin than its inputs bring in, so the fee
# comes out negative. embit computes the fee as inputs minus outputs and never
# looks at the sign, so a signer that does not check it shows the user a
# negative fee and offers to sign.
#
# This is malformed rather than adversarial: no honest coordinator builds one,
# and an attacker gains nothing by sending one because the network would refuse
# to relay the result.

# How far the outputs overrun the inputs, in sats. Large enough that the bogus
# fee is unmistakable on the device's overview and math screens (the scenarios
# spend 3 x 100,000 sats), rather than a one-sat curiosity a tester could miss.
NEGATIVE_FEE_OVERRUN = 100_000


def build_negative_fee_psbt(signers: list, script_type: str, network: str = "main",
                            num_inputs: int = 3, threshold: int = None):
    """An otherwise honest psbt whose change output is inflated past the inputs.

    The change output is the one to grow: it keeps every ownership claim in the
    psbt true (this really is our change, at the real change address), so the
    only thing wrong with the transaction is the arithmetic.
    """
    psbt = build_psbt(signers, script_type, num_inputs, "change", threshold=threshold)
    idx = _change_output_index(psbt)

    input_total = sum(inp.utxo.value for inp in psbt.inputs)
    output_total = sum(out.value for out in psbt.outputs)

    # Add back the fee the builder left, then overrun the inputs by a fixed
    # amount, so the resulting fee is exactly -NEGATIVE_FEE_OVERRUN whatever the
    # input count. Note the value has to be set on the OUTPUT SCOPE: psbt.tx is a
    # property that rebuilds the transaction from the scopes on every access, so
    # an edit to psbt.tx.vout[i] is silently discarded.
    psbt.outputs[idx].value += (input_total - output_total) + NEGATIVE_FEE_OVERRUN

    return psbt
