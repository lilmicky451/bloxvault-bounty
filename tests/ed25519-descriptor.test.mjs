// Focused Ed25519 precompile descriptor tests against the real BloxVault SBF program in LiteSVM.
// These tests vary descriptor offsets/indices while keeping the underlying wallet signature known-good.
// They do not submit transactions to any public cluster.
import { test, before } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { LiteSVM, FailedTransactionMetadata } from 'litesvm'
import {
  generateKeyPairSigner, createTransactionMessage, setTransactionMessageFeePayerSigner, setTransactionMessageLifetimeUsingBlockhash,
  setTransactionMessageConfig, appendTransactionMessageInstructions, signTransactionMessageWithSigners, pipe, lamports,
} from '@solana/kit'
import {
  newKey, walletFromSecret, vaultFor, encodeOrder, signOrder, signWallet, walletMessage, ed25519Ix, createVaultIxs, executeIx,
  readVault, NETWORK, KIND, ORDER_LEN, ERRORS,
} from '../sdk/index.mjs'

/** Which build is under test: `npm test` checks devnet; `BLOXVAULT_NETWORK=mainnet npm test` checks mainnet. */
const NET = NETWORK[process.env.BLOXVAULT_NETWORK ?? 'devnet']
if (NET === undefined) throw new Error(`BLOXVAULT_NETWORK must be devnet or mainnet, got ${process.env.BLOXVAULT_NETWORK}`)
const OTHER_NET = NET === NETWORK.mainnet ? NETWORK.devnet : NETWORK.mainnet

const SO = new URL('../program/target/deploy/bloxvault_v2.so', import.meta.url).pathname
const SOL = 1_000_000_000n
const FEE = 1_000_000n
const ERR = Object.fromEntries(ERRORS.map((name, index) => [name, index]))

let svm, program, payer, executor, wallet, ml, vault

async function send(signer, ixs) {
  const msg = pipe(
    createTransactionMessage({ version: 1 }),
    m => setTransactionMessageFeePayerSigner(signer, m),
    m => setTransactionMessageLifetimeUsingBlockhash({ blockhash: svm.latestBlockhash(), lastValidBlockHeight: 0n }, m),
    m => setTransactionMessageConfig({ computeUnitLimit: 1_400_000, loadedAccountsDataSizeLimit: 2_000_000 }, m),
    m => appendTransactionMessageInstructions(ixs, m),
  )
  const res = svm.sendTransaction(await signTransactionMessageWithSigners(msg))
  svm.expireBlockhash()
  if (res instanceof FailedTransactionMetadata) {
    const logs = res.meta().logs().join('\\n')
    const m = logs.match(/custom program error: 0x([0-9a-f]+)/)
    return { ok: false, code: m ? parseInt(m[1], 16) : null, logs }
  }
  return { ok: true, logs: res.logs().join('\\n') }
}

const balance = a => svm.getBalance(a) ?? 0n
const state = () => readVault(svm.getAccount(vault)?.data)
const now = () => svm.getClock().unixTimestamp
const setU16 = (bytes, descriptorField, value) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).setUint16(2 + 2 * descriptorField, value, true)

before(async () => {
  assert.ok(existsSync(SO), 'build the program first: npm run build')
  svm = new LiteSVM()
  program = (await generateKeyPairSigner()).address
  svm.addProgramFromFile(program, SO)
  payer = await generateKeyPairSigner()
  executor = await generateKeyPairSigner()
  svm.airdrop(payer.address, lamports(20n * SOL))
  svm.airdrop(executor.address, lamports(20n * SOL))
  wallet = walletFromSecret(new Uint8Array(32).fill(91))
  ml = newKey(new Uint8Array(32).fill(92))
  const derived = await vaultFor(program, ml.publicKey, wallet.publicKey)
  vault = derived.vault
  const made = await send(payer, createVaultIxs({
    program, payer, vault, bump: derived.bump, mldsaPublicKey: ml.publicKey, walletPublicKey: wallet.publicKey,
  }))
  assert.ok(made.ok, made.logs)
  svm.airdrop(vault, lamports(SOL))
})

function signedPair(destination, orderNumber = state().next) {
  const order = encodeOrder({
    network: NET, program, vault, number: orderNumber, expires: now() + 600n,
    kind: KIND.send, destination, amount: SOL / 10n, fee: FEE,
  })
  const ed = ed25519Ix({
    walletPublicKey: wallet.publicKey,
    walletSignature: signWallet(order, wallet.secret),
    message: walletMessage(order),
  })
  const execute = executeIx({
    program, executor, vault, destination, order, signature: signOrder(order, ml.secretKey),
  })
  return { order, ed, execute }
}

test('an arbitrary account cannot impersonate the Instructions sysvar', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)
  const fakeSysvar = (await generateKeyPairSigner()).address
  const accounts = execute.accounts.map((account, index) =>
    index === 3 ? { ...account, address: fakeSysvar } : account,
  )
  const result = await send(executor, [ed, { ...execute, accounts }])
  assert.equal(result.ok, false)
  assert.equal(result.code, ERR.NoWalletSignature)
  assert.equal(balance(vault), beforeBalance)
  assert.equal(state().next, beforeNext)
})

test('descriptor index fields cannot be relaxed to explicit instruction index zero', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)
  for (const field of [1, 3, 6]) {
    const changed = new Uint8Array(ed.data)
    setU16(changed, field, 0)
    const result = await send(executor, [{ ...ed, data: changed }, execute])
    assert.equal(result.ok, false, `descriptor field ${field} unexpectedly accepted index zero`)
    assert.equal(balance(vault), beforeBalance)
    assert.equal(state().next, beforeNext)
  }
})

test('signature, key and message offsets must still describe a valid Ed25519 instruction', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)
  for (const [field, offset] of [[0, 0xffff], [2, 0xffff], [4, 0xffff]]) {
    const changed = new Uint8Array(ed.data)
    setU16(changed, field, offset)
    const result = await send(executor, [{ ...ed, data: changed }, execute])
    assert.equal(result.ok, false, `invalid descriptor offset in field ${field} unexpectedly accepted`)
    assert.equal(balance(vault), beforeBalance)
    assert.equal(state().next, beforeNext)
  }
})

test('precompile cannot verify with an attacker key while the parser assumes the owner key is at the canonical offset', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { order, ed, execute } = signedPair(destination)
  const attacker = walletFromSecret(new Uint8Array(32).fill(93))
  // Keep the real owner key at the canonical byte offset (16), but redirect the
  // precompile's public-key descriptor to an attacker-controlled key appended later.
  // A parser that hardcodes bytes 16..48 would trust the wrong signer.
  const malicious = new Uint8Array(ed.data.length + 32)
  malicious.set(ed.data)
  const attackerKeyOffset = ed.data.length
  malicious.set(attacker.publicKey, attackerKeyOffset)
  malicious.set(signWallet(order, attacker.secret), 48)
  setU16(malicious, 2, attackerKeyOffset)
  const result = await send(executor, [{ ...ed, data: malicious }, execute])
  assert.equal(result.ok, false, result.logs)
  assert.equal(result.code, ERR.NoWalletSignature, result.logs)
  assert.equal(balance(vault), beforeBalance)
  assert.equal(state().next, beforeNext)
})

test('signature bytes may be relocated within the same Ed25519 instruction, but both cryptographic checks remain required', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)
  // The canonical SDK layout stores the signature at byte offset 48. Duplicate those exact 64 bytes
  // at the end and point the precompile descriptor there. The program checks key/message fields,
  // while Solana's precompile must still verify the signature at the descriptor's selected offset.
  const signatureOffset = ed.data.length
  const relocated = new Uint8Array(ed.data.length + 64)
  relocated.set(ed.data)
  relocated.set(ed.data.subarray(48, 112), signatureOffset)
  setU16(relocated, 0, signatureOffset)
  const result = await send(executor, [{ ...ed, data: relocated }, execute])
  assert.ok(result.ok, result.logs)
  assert.equal(beforeBalance - balance(vault), SOL / 10n + FEE)
  assert.equal(state().next, beforeNext + 1n)
  assert.equal(balance(destination), SOL / 10n)
})

test('a correct wallet descriptor cannot compensate for a missing ML-DSA signature', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)
  const badExecute = { ...execute, data: new Uint8Array(execute.data) }
  badExecute.data.fill(0, 1 + ORDER_LEN)
  const result = await send(executor, [ed, badExecute])
  assert.equal(result.ok, false)
  assert.equal(result.code, ERR.BadSignature, result.logs)
  assert.equal(balance(vault), beforeBalance)
  assert.equal(state().next, beforeNext)
})

test('signature descriptor cannot be redirected into the header, public key or message bytes', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)
  // These offsets point at descriptor/header bytes, the wallet public key, or the message.
  // None contains the valid Ed25519 signature for the signed order.
  for (const offset of [0, 16, 112, 0xffff]) {
    const changed = new Uint8Array(ed.data)
    setU16(changed, 0, offset)
    const result = await send(executor, [{ ...ed, data: changed }, execute])
    assert.equal(result.ok, false, `signature offset ${offset} unexpectedly accepted`)
    assert.equal(balance(vault), beforeBalance)
    assert.equal(state().next, beforeNext)
  }
})


test('overlapping public-key and message regions cannot satisfy both wallet checks', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)

  // The parser independently compares the selected key and message bytes.
  // Pointing either field at the other region must fail even though the
  // Ed25519 precompile still receives a structurally valid instruction.
  for (const [field, offset] of [[6, 112], [10, 16]]) {
    const changed = new Uint8Array(ed.data)
    setU16(changed, field, offset)
    const result = await send(executor, [{ ...ed, data: changed }, execute])
    // Either the Ed25519 precompile rejects the malformed/overlapping regions,
    // or the wallet parser rejects them. In both cases execution must fail.
    assert.equal(result.ok, false)
    assert.equal(balance(vault), beforeBalance)
    assert.equal(state().next, beforeNext)
  }
})

test('two valid Ed25519 descriptors are not accepted as a substitute for the required single descriptor', async () => {
  const destination = (await generateKeyPairSigner()).address
  const beforeBalance = balance(vault)
  const beforeNext = state().next
  const { ed, execute } = signedPair(destination)

  // Duplicate the valid descriptor and its payload. Both signatures are
  // valid, but BloxVault explicitly requires count == 1.
  const data = new Uint8Array(ed.data.length + 14)
  data[0] = 2
  data[1] = ed.data[1]
  data.set(ed.data.subarray(2, 16), 2)
  data.set(ed.data.subarray(2, 16), 16)
  data.set(ed.data.subarray(16), 30)

  const shifted = new DataView(data.buffer)
  const sigOffset = 48 + 14
  const keyOffset = 16 + 14
  const msgOffset = 112 + 14
  for (const base of [2, 16]) {
    shifted.setUint16(base, sigOffset, true)
    shifted.setUint16(base + 2, 0xffff, true)
    shifted.setUint16(base + 4, keyOffset, true)
    shifted.setUint16(base + 6, 0xffff, true)
    shifted.setUint16(base + 8, msgOffset, true)
    shifted.setUint16(base + 10, ed.data.length - 112, true)
    shifted.setUint16(base + 12, 0xffff, true)
  }

  const result = await send(executor, [{ ...ed, data }, execute])
  assert.equal(result.ok, false)
  assert.equal(balance(vault), beforeBalance)
  assert.equal(state().next, beforeNext)
})
