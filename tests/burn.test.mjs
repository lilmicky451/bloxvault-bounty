// Orders that burn a token from the vault's token account, run against the real program in LiteSVM.
// Build the program first: npm run build
import { test, before } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { LiteSVM, FailedTransactionMetadata } from 'litesvm'
import {
  generateKeyPairSigner, createTransactionMessage, setTransactionMessageFeePayerSigner, setTransactionMessageLifetimeUsingBlockhash,
  setTransactionMessageConfig, appendTransactionMessageInstructions, signTransactionMessageWithSigners, pipe, lamports, getAddressEncoder,
} from '@solana/kit'
import {
  newKey, walletFromSecret, vaultFor, encodeOrder, signOrder, signWallet, walletMessage, ed25519Ix, createVaultIxs, executeIx, executeIxs,
  readVault, NETWORK, KIND, ERRORS, TOKEN_PROGRAM, TOKEN_2022_PROGRAM, ORDER_LEN,
} from '../sdk/index.mjs'

/** Which build is under test: `npm test` checks devnet; `BLOXVAULT_NETWORK=mainnet npm test` checks mainnet. */
const NET = NETWORK[process.env.BLOXVAULT_NETWORK ?? 'devnet']
if (NET === undefined) throw new Error(`BLOXVAULT_NETWORK must be devnet or mainnet, got ${process.env.BLOXVAULT_NETWORK}`)
const OTHER_NET = NET === NETWORK.mainnet ? NETWORK.devnet : NETWORK.mainnet

const SO = new URL('../program/target/deploy/bloxvault_v2.so', import.meta.url).pathname
const SOL = 1_000_000_000n
const UNIT = 1_000_000n // 6 decimals
const ERR = Object.fromEntries(ERRORS.map((n, i) => [n, i]))
const enc = getAddressEncoder()

let svm, program, payer, executor, wallet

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
    const logs = res.meta().logs().join('\n')
    const m = logs.match(/custom program error: 0x([0-9a-f]+)/)
    return { ok: false, code: m ? parseInt(m[1], 16) : null, logs }
  }
  return { ok: true, cu: res.computeUnitsConsumed(), logs: res.logs().join('\n') }
}

const balance = a => svm.getBalance(a) ?? 0n
const now = () => svm.getClock().unixTimestamp
const tokens = a => { const d = svm.getAccount(a)?.data; return d && d.length ? new DataView(d.buffer, d.byteOffset).getBigUint64(64, true) : null }
const supply = m => new DataView(svm.getAccount(m).data.buffer, svm.getAccount(m).data.byteOffset).getBigUint64(36, true)
const nextNumber = v => readVault(svm.getAccount(v)?.data).next

function makeMint(mint, tokenProgram, total) {
  const d = new Uint8Array(82)
  new DataView(d.buffer).setBigUint64(36, total, true)
  d[44] = 6
  d[45] = 1
  svm.setAccount({ address: mint, lamports: lamports(SOL / 100n), data: d, programAddress: tokenProgram, executable: false, space: 82n })
}
function setTokens(account, mint, owner, amount, tokenProgram) {
  const d = new Uint8Array(165)
  d.set(enc.encode(mint), 0)
  d.set(enc.encode(owner), 32)
  new DataView(d.buffer).setBigUint64(64, amount, true)
  d[108] = 1
  svm.setAccount({ address: account, lamports: lamports(2_039_280n), data: d, programAddress: tokenProgram, executable: false, space: 165n })
}

async function setup(tokenProgram, seed, held) {
  const ml = newKey(new Uint8Array(32).fill(seed))
  const { vault, bump } = await vaultFor(program, ml.publicKey, wallet.publicKey)
  const r = await send(payer, createVaultIxs({ program, payer, vault, bump, mldsaPublicKey: ml.publicKey, walletPublicKey: wallet.publicKey }))
  assert.ok(r.ok, r.logs)
  svm.airdrop(vault, lamports(SOL / 2n))
  const mint = (await generateKeyPairSigner()).address
  makeMint(mint, tokenProgram, 1_000_000_000n * UNIT)
  const vaultToken = (await generateKeyPairSigner()).address
  setTokens(vaultToken, mint, vault, held, tokenProgram)
  return { ml, vault, mint, vaultToken, tokenProgram }
}
before(async () => {
  assert.ok(existsSync(SO), 'build the program first: npm run build')
  svm = new LiteSVM()
  program = (await generateKeyPairSigner()).address
  svm.addProgramFromFile(program, SO)
  payer = await generateKeyPairSigner()
  executor = await generateKeyPairSigner()
  wallet = walletFromSecret(new Uint8Array(32).fill(9))
  svm.airdrop(payer.address, lamports(10n * SOL))
  svm.airdrop(executor.address, lamports(10n * SOL))
})

const orderFor = (v, f = {}) => encodeOrder({ network: NET, program, vault: v.vault, number: 0n, expires: now() + 600n, kind: KIND.send, amount: SOL / 10n, fee: 1_000_000n, burnMint: v.mint, burn: 690n * UNIT, ...f })
const accountsOf = (v, extra = {}) => ({ vaultToken: v.vaultToken, tokenProgram: v.tokenProgram, ...extra })
/** Both signatures, as the owner makes them, and the burn accounts the executor adds. */
const run = (v, o, { burnAccounts = accountsOf(v), destinationToken = null } = {}) =>
  send(executor, executeIxs({ program, executor, order: o, mldsaSignature: signOrder(o, v.ml.secretKey), walletPublicKey: wallet.publicKey, walletSignature: signWallet(o, wallet.secret), burnAccounts, destinationToken }))

for (const [name, tp] of [['Token-2022', TOKEN_2022_PROGRAM], ['Token', TOKEN_PROGRAM]]) {
  test(`${name}: a send order burns 690 tokens from the vault and the supply goes down`, async () => {
    const v = await setup(tp, tp === TOKEN_PROGRAM ? 21 : 22, 6900n * UNIT)
    const dest = (await generateKeyPairSigner()).address
    const o = orderFor(v, { destination: dest })
    const before = supply(v.mint)
    const r = await run(v, o)
    assert.ok(r.ok, r.logs)
    console.log(`  # ${name} send with burn: ${r.cu} compute units`)
    assert.equal(tokens(v.vaultToken), 6210n * UNIT)
    assert.equal(supply(v.mint), before - 690n * UNIT)
    assert.equal(balance(dest), SOL / 10n)
    assert.equal(nextNumber(v.vault), 1n)
  })
}

test('an executor that leaves the token accounts out cannot skip the burn', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 23, 6900n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const r = await run(v, orderFor(v, { destination: dest }), { burnAccounts: null })
  assert.equal(r.code, ERR.BadTokenAccounts)
  assert.equal(balance(dest), 0n)
  assert.equal(tokens(v.vaultToken), 6900n * UNIT)
})

test('an executor that lowers or removes the burn is refused (the burn is signed by both keys)', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 24, 6900n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const good = orderFor(v, { destination: dest })
  const sig = signOrder(good, v.ml.secretKey)
  for (const changed of [orderFor(v, { destination: dest, burn: 1n }), orderFor(v, { destination: dest, burn: 0n, burnMint: null })]) {
    // the public wallet key signs the changed order again, the ML-DSA signature is the old one
    const ixs = [
      ed25519Ix({ walletPublicKey: wallet.publicKey, walletSignature: signWallet(changed, wallet.secret), message: walletMessage(changed) }),
      executeIx({ program, executor, vault: v.vault, destination: dest, order: changed, signature: sig, burnAccounts: changed[174] === 0 && changed.subarray(142, 174).every(b => b === 0) ? null : accountsOf(v) }),
    ]
    const r = await send(executor, ixs)
    assert.equal(r.code, ERR.BadSignature)
  }
  assert.equal(balance(dest), 0n)
})

test('the wallet key alone cannot run a burn order: no ML-DSA signature, nothing burns, nothing moves', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 35, 6900n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const o = orderFor(v, { destination: dest })
  const stranger = newKey(new Uint8Array(32).fill(99))
  const r = await send(executor, executeIxs({ program, executor, order: o, mldsaSignature: signOrder(o, stranger.secretKey), walletPublicKey: wallet.publicKey, walletSignature: signWallet(o, wallet.secret), burnAccounts: accountsOf(v) }))
  assert.equal(r.code, ERR.BadSignature)
  assert.equal(tokens(v.vaultToken), 6900n * UNIT)
  assert.equal(balance(dest), 0n)
})

test('another mint, another token account or a fake token program is refused', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 25, 6900n * UNIT)
  const other = await setup(TOKEN_2022_PROGRAM, 26, 6900n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const o = orderFor(v, { destination: dest })
  const fake = (await generateKeyPairSigner()).address
  for (const burnAccounts of [accountsOf(v, { vaultToken: other.vaultToken }), accountsOf(v, { tokenProgram: fake })]) {
    const r = await run(v, o, { burnAccounts })
    assert.ok(!r.ok)
    if (r.code !== null) assert.equal(r.code, ERR.BadTokenAccounts)
  }
  // an order that names another mint than the account holds
  const wrongMint = orderFor(v, { destination: dest, burnMint: other.mint })
  const r = await run(v, wrongMint)
  assert.equal(r.code, ERR.BadTokenAccounts)
  assert.equal(tokens(v.vaultToken), 6900n * UNIT)
  assert.equal(balance(dest), 0n)
})

test('an order is refused when the vault holds fewer tokens than the burn', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 27, 689n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const r = await run(v, orderFor(v, { destination: dest }))
  assert.equal(r.code, ERR.NotEnoughTokens)
  assert.equal(balance(dest), 0n)
  assert.equal(nextNumber(v.vault), 0n)
})

test('a burn amount with no mint, or a mint with no amount, is a bad order', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 28, 6900n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const o = orderFor(v, { destination: dest })
  o.fill(0, 174, 182) // the mint stays, the amount is 0
  const r = await run(v, o)
  assert.equal(r.code, ERR.BadOrder)
})

test('a close burns 690, sends the rest of the tokens to the destination, and the vault token account is gone', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 29, 6900n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const destToken = (await generateKeyPairSigner()).address
  setTokens(destToken, v.mint, dest, 0n, TOKEN_2022_PROGRAM)
  const o = orderFor(v, { destination: dest, kind: KIND.close, amount: 0n })
  const before = supply(v.mint)
  const r = await run(v, o, { destinationToken: destToken })
  assert.ok(r.ok, r.logs)
  console.log(`  # close with burn and token return: ${r.cu} compute units`)
  assert.equal(tokens(destToken), 6210n * UNIT)
  assert.equal(supply(v.mint), before - 690n * UNIT)
  assert.equal(svm.getAccount(v.vaultToken)?.data?.length ?? 0, 0, 'vault token account closed')
  assert.ok(balance(dest) > SOL / 3n, 'the SOL went to the destination')
  assert.equal(svm.getAccount(v.vault).data.length, 16)
})

test('a close with tokens left needs the destination\'s own token account, not anyone else\'s', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 30, 6900n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const thief = (await generateKeyPairSigner()).address
  const thiefToken = (await generateKeyPairSigner()).address
  setTokens(thiefToken, v.mint, thief, 0n, TOKEN_2022_PROGRAM)
  const o = orderFor(v, { destination: dest, kind: KIND.close, amount: 0n })
  const none = await run(v, o)
  assert.equal(none.code, ERR.BadTokenAccounts)
  const stolen = await run(v, o, { destinationToken: thiefToken })
  assert.equal(stolen.code, ERR.BadTokenAccounts)
  assert.equal(tokens(thiefToken), 0n)
  assert.equal(nextNumber(v.vault), 0n)
})

test('a close of a vault holding exactly the burn needs no destination token account', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 31, 690n * UNIT)
  const dest = (await generateKeyPairSigner()).address
  const r = await run(v, orderFor(v, { destination: dest, kind: KIND.close, amount: 0n }))
  assert.ok(r.ok, r.logs)
  assert.equal(svm.getAccount(v.vaultToken)?.data?.length ?? 0, 0)
})

test('an order without a burn runs without any token accounts', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 32, 0n)
  const dest = (await generateKeyPairSigner()).address
  const r = await run(v, orderFor(v, { destination: dest, burn: 0n, burnMint: null }), { burnAccounts: null })
  assert.ok(r.ok, r.logs)
  assert.equal(balance(dest), SOL / 10n)
})

test('app rules: fee 0.001 SOL + 0.1%, burn 69, first deposit 690, warn at 207', async () => {
  const V = await import('../sdk/index.mjs')
  assert.equal(V.appFee(1_000_000_000n), 2_000_000n)
  assert.equal(V.appFee(0n), 1_000_000n)
  assert.equal(V.appBurn(6), 69_000_000n)
  assert.deepEqual(V.appTokenLimits(6), { firstDeposit: 690_000_000n, topUpWarning: 207_000_000n })
})


test('Token-2022 transfer-hook close without hook accounts fails atomically after the burn', async () => {
  const ml = newKey(new Uint8Array(32).fill(41))
  const { vault, bump } = await vaultFor(program, ml.publicKey, wallet.publicKey)
  const made = await send(payer, createVaultIxs({ program, payer, vault, bump, mldsaPublicKey: ml.publicKey, walletPublicKey: wallet.publicKey }))
  assert.ok(made.ok, made.logs)
  svm.airdrop(vault, lamports(SOL / 2n))

  const mint = (await generateKeyPairSigner()).address
  const hookProgram = (await generateKeyPairSigner()).address
  // Token-2022 mint base (82 bytes), account-type/padding region, then TransferHook TLV:
  // extension type 14, length 64, optional authority (None), and the hook program id.
  const mintData = new Uint8Array(234)
  new DataView(mintData.buffer).setBigUint64(36, 1_000_000_000n * UNIT, true)
  mintData[44] = 6
  mintData[45] = 1
  mintData[165] = 1 // AccountType::Mint
  new DataView(mintData.buffer).setUint16(166, 14, true) // ExtensionType::TransferHook
  new DataView(mintData.buffer).setUint16(168, 64, true)
  mintData.set(enc.encode(hookProgram), 202)
  svm.setAccount({ address: mint, lamports: lamports(SOL / 100n), data: mintData, programAddress: TOKEN_2022_PROGRAM, executable: false, space: 234n })

  const makeHookTokenAccount = (address, owner, amount) => {
    // Base token account plus TransferHookAccount TLV (extension type 15, one-byte bool).
    const data = new Uint8Array(171)
    data.set(enc.encode(mint), 0)
    data.set(enc.encode(owner), 32)
    new DataView(data.buffer).setBigUint64(64, amount, true)
    data[108] = 1
    data[165] = 2 // AccountType::Account
    new DataView(data.buffer).setUint16(166, 15, true) // ExtensionType::TransferHookAccount
    new DataView(data.buffer).setUint16(168, 1, true)
    data[170] = 0
    svm.setAccount({ address, lamports: lamports(2_039_280n), data, programAddress: TOKEN_2022_PROGRAM, executable: false, space: 171n })
  }

  const vaultToken = (await generateKeyPairSigner()).address
  const dest = (await generateKeyPairSigner()).address
  const destToken = (await generateKeyPairSigner()).address
  makeHookTokenAccount(vaultToken, vault, 6900n * UNIT)
  makeHookTokenAccount(destToken, dest, 0n)

  const v = { ml, vault, mint, vaultToken, tokenProgram: TOKEN_2022_PROGRAM }
  const order = orderFor(v, { destination: dest, kind: KIND.close, amount: 0n })
  const vaultBefore = balance(vault)
  const supplyBefore = supply(mint)
  const result = await run(v, order, { destinationToken: destToken })

  assert.equal(result.ok, false, 'hook-enabled transfer must fail when its required hook accounts are omitted')
  assert.equal(tokens(vaultToken), 6900n * UNIT, 'the earlier token burn must roll back')
  assert.equal(tokens(destToken), 0n, 'no tokens reach the destination')
  assert.equal(supply(mint), supplyBefore, 'mint supply is unchanged after rollback')
  assert.equal(balance(vault), vaultBefore, 'SOL in the vault is unchanged')
  assert.equal(balance(dest), 0n, 'no SOL reaches the destination')
  assert.equal(nextNumber(vault), 0n, 'the order number rolls back')
})


test('closing with zero burn leaves an empty vault token account open', async () => {
  const v = await setup(TOKEN_2022_PROGRAM, 42, 0n)
  const dest = (await generateKeyPairSigner()).address
  const order = orderFor(v, {
    destination: dest, kind: KIND.close, amount: 0n,
    burn: 0n, burnMint: null,
  })
  const r = await run(v, order, { burnAccounts: null })
  assert.ok(r.ok, r.logs)
  assert.equal(balance(dest) > 0n, true, 'SOL vault closes')
  assert.equal(svm.getAccount(v.vault).data.length, 16, 'vault becomes a closed record')
  assert.equal(tokens(v.vaultToken), 0n, 'token account remains empty')
  assert.equal(svm.getAccount(v.vaultToken)?.data?.length, 165, 'but token account is not closed')
})
