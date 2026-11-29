# What Sparrow puts in a PSBT it shows a SeedSigner

The random-key check's test transaction (`tools/wasm/mpy/freshkey.py`) has to look
like a real one, field for field and byte for byte, or firmware written to evade the
check can tell the two apart and sign honestly only on the test (see "What a match
proves" in `signature-nonce-check.md`). This is the format it copies, read from the
source of Sparrow 2.5.7 (its drongo library at aa75a9b). File and method names are
given so the next check can start from them. The QR layer (UR type, fragment sizes)
is in `sparrow-qr-formats.md`.

## The transaction

- **Version 2.** `Wallet.createWalletTransaction`.
- **Locktime = the current block height**, for anti-fee-sniping, whenever Sparrow knows
  the height (`createWalletTransaction`).
- **Sequence 0xFFFFFFFD** on every input: RBF is on unless the transaction involves
  silent payments or replaces one that did not signal (`SendController`).
- **Taproot single sig follows BIP326 instead** (`applySequenceAntiFeeSniping`): half
  the time the locktime is the height (one time in ten, up to 99 blocks earlier);
  otherwise the locktime is 0 and one random input's sequence is set to that coin's
  confirmation count (one time in ten, up to 99 lower). The locktime branch is forced
  if any input has more than 65535 confirmations or none.
- **Inputs and outputs are both shuffled**: inputs in `createWalletTransaction`, outputs
  in the `PSBT(WalletTransaction)` constructor, so change can sit anywhere.
- **Fee = floor(fee rate x vsize)**, with vsize the dummy-signed transaction's weight
  divided by 4 and not rounded (`TransactionParameters.getRequiredFeeAmount`), plus one
  satoshi when the rate is exactly a minimum relay rate: Sparrow's default of 1 sat/vB,
  or the server's own (`TransactionParameters.isMinRelayRate`).
- **The fee rate is mempool.space's by default.** Sparrow's default fee source is
  mempool.space's `/api/v1/fees/precise` (`AppServices`, `FeeRatesSource.MEMPOOL_SPACE`):
  five rates in sat/vB with up to three decimals, which can be well under 1 sat/vB. The
  send screen's slider starts at a 4-block target (`SendController.setDefaultFeeRate`),
  and `getThreeTierFeeRates` maps targets under 3 blocks to the fastest rate, under 6 to
  the half-hour rate, and under 12 to the hour rate. So an untouched slider sends at
  the half-hour rate. Longer targets take the server's own estimate.
- **Change goes to the next unused change address.**

## The PSBT

- **Version 0 on export.** drongo builds a PSBT v2, and `PSBT.getForExport` converts it
  to v0 unless silent payments are involved. The conversion clears the version, so no
  PSBT_GLOBAL_VERSION field is written.
- **A global xpub for every keystore, single sig included**, with its key origin. The
  QR path serializes with `serialize(true, ...)`, which keeps them (sparrow
  `HeadersController`). The 78-byte key uses the network's plain header (xpub, tpub),
  never a SLIP-132 one (`ExtendedKey.getExtendedKeyBytes`).
- **PSBT_IN_SIGHASH_TYPE on every input**: ALL, or DEFAULT for taproot (`PSBTInput`
  constructor). A PSBT without it does not look like Sparrow's.
- **Witness UTXO for segwit inputs; the full previous transaction for legacy ones.** A
  segwit input also gets the previous transaction only when some keystore's device
  needs it (`WalletModel.alwaysIncludeNonWitnessUtxo`, false for SeedSigner), and the
  QR then drops it again for a segwit wallet unless there is more than one input and a
  keystore is a Jade or a Krux (`WalletModel.includeNonWitnessUtxoForQR`). So a
  single-sig segwit PSBT for a SeedSigner never carries previous transactions, and a
  segwit multisig one does when a cosigner is a Jade or a Krux.
- **Previous transactions are written without witness data**
  (`nonWitnessUtxo.bitcoinSerialize(false)`). An input of the previous transaction that
  spent a segwit coin shows an empty scriptSig. That is normal, not a sign of a made-up
  transaction. A legacy input of the previous transaction does carry its signature,
  which a device can check offline: the public key is in the scriptSig and the legacy
  sighash needs no amount.
- **Multisig: every keystore's derivation, in keystore order**, on each input and on the
  change, with the witness script and redeem script the script type needs. The keys
  inside the script are sorted (BIP67); the derivation entries are not.
- **Taproot: no plain BIP32 derivation.** Inputs and change carry only the taproot
  key-path derivation and the internal key.

## Field order within each map

drongo writes each map in a fixed order (`PSBT.getGlobalEntries`,
`PSBTInput.getInputEntries`, `PSBTOutput.getOutputEntries`). For the fields above,
embit 0.8.0 writes the same order with one exception:

**A taproot output: drongo writes the taproot derivation (0x07) before the internal key
(0x05); embit writes them the other way round.** A device sees the raw bytes, so a PSBT
written by embit is distinguishable from Sparrow's there. `freshkey.py` reorders each
map into drongo's order after embit serializes it.

## Default account paths

Single sig: BIP44, 49, 84, and 86 at account 0. Multisig (`ScriptType`):
m/48'/0'/0'/2' for native segwit, m/48'/0'/0'/1' for nested, and m/45' for legacy P2SH.
The wallet's descriptor QR is a `ur:crypto-output`, keys in keystore order.
