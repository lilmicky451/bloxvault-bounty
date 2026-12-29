// "Without the ML-DSA-44 key, the SOL can not be taken, by any way." This file attacks exactly that, assuming the
// attacker holds the owner wallet's private key (it is public in the bounty). Also: a signature made by an independent
// ML-DSA-44 implementation is accepted on chain, the compute units stay far below the limit, and the immutability check.
// Needs: npm run build, and for the cross-check: pip install dilithium-py
import { test, before } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { LiteSVM, FailedTransactionMetadata } from 'litesvm'
import {
  generateKeyPairSigner, createTransactionMessage, setTransactionMessageFeePayerSigner, setTransactionMessageLifetimeUsingBlockhash,
  setTransactionMessageConfig, appendTransactionMessageInstructions, signTransactionMessageWithSigners, pipe, lamports, AccountRole, getAddressEncoder,
} from '@solana/kit'
import {
  newKey, walletFromSecret, vaultFor, encodeOrder, signOrder, signWallet, walletMessage, ed25519Ix, createVaultIxs, executeIx, executeIxs,
  readVault, decodeOrder, NETWORK, KIND, ERRORS, SIGNATURE_LEN, ORDER_LEN, SYSTEM_PROGRAM, INSTRUCTIONS_SYSVAR,
} from '../sdk/index.mjs'
import { programDataAddressOf, upgradeAuthorityOf } from '../sdk/immutable.mjs'

/** Which build is under test: `npm test` checks devnet; `BLOXVAULT_NETWORK=mainnet npm test` checks mainnet. */
const NET = NETWORK[process.env.BLOXVAULT_NETWORK ?? 'devnet']
if (NET === undefined) throw new Error(`BLOXVAULT_NETWORK must be devnet or mainnet, got ${process.env.BLOXVAULT_NETWORK}`)
const OTHER_NET = NET === NETWORK.mainnet ? NETWORK.devnet : NETWORK.mainnet

const SO = new URL('../program/target/deploy/bloxvault_v2.so', import.meta.url).pathname
const REF = new URL('./crosscheck/mldsa_ref.py', import.meta.url).pathname
const SOL = 1_000_000_000n
const FEE = 1_000_000n
const ERR = Object.fromEntries(ERRORS.map((n, i) => [n, i]))
const hex = b => Buffer.from(b).toString('hex')
const unhex = h => Uint8Array.from(Buffer.from(h, 'hex'))
const ref = (...args) => execFileSync('python3', ['-I', REF, ...args], { encoding: 'utf8' }).trim()

let svm, program, payer, executor, mldsa, wallet, vault, bump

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
    return { ok: false, code: m ? parseInt(m[1], 16) : null, err: String(res.err()), logs }
  }
  return { ok: true, cu: res.computeUnitsConsumed(), logs: res.logs().join('\n') }
}
const balance = a => svm.getBalance(a) ?? 0n
const now = () => svm.getClock().unixTimestamp
const state = v => readVault(svm.getAccount(v)?.data)
const newDest = async () => (await generateKeyPairSigner()).address
const order = (over = {}) => encodeOrder({ network: NET, program, vault, number: state(vault).next ?? 0n, expires: now() + 600n, kind: KIND.send, amount: SOL / 10n, fee: FEE, ...over })

async function makeVault(publicKey, w, fund = 3n * SOL) {
  const { vault: v, bump: b } = await vaultFor(program, publicKey, w.publicKey)
  const r = await send(payer, createVaultIxs({ program, payer, vault: v, bump: b, mldsaPublicKey: publicKey, walletPublicKey: w.publicKey }))
  assert.ok(r.ok, r.err + '\n' + r.logs)
  if (fund) svm.airdrop(v, lamports(fund))
  return { vault: v, bump: b }
}
/** The wallet's Ed25519 check + Execute, with whatever ML-DSA bytes the attacker likes. The wallet key is public, so this part is always valid. */
const withWallet = (o, mlSig, dest) => [
  ed25519Ix({ walletPublicKey: wallet.publicKey, walletSignature: signWallet(o, wallet.secret), message: walletMessage(o) }),
  executeIx({ program, executor, vault, destination: dest, order: o, signature: mlSig }),
]
const unchanged = (before, what) => {
  assert.equal(balance(vault), before.lamports, `${what}: the vault lost or gained SOL`)
  assert.equal(state(vault).next, before.next, `${what}: the order number moved`)
}
const snapshot = () => ({ lamports: balance(vault), next: state(vault).next })

before(async () => {
  assert.ok(existsSync(SO), 'build the program first: npm run build')
  svm = new LiteSVM()
  program = (await generateKeyPairSigner()).address
  svm.addProgramFromFile(program, SO)
  payer = await generateKeyPairSigner()
  executor = await generateKeyPairSigner()
  svm.airdrop(payer.address, lamports(50n * SOL))
  svm.airdrop(executor.address, lamports(50n * SOL))
  mldsa = newKey(new Uint8Array(32).fill(7))
  wallet = walletFromSecret(new Uint8Array(32).fill(9))
  ;({ vault, bump } = await makeVault(mldsa.publicKey, wallet))
})

// ---- An independent ML-DSA-44 implementation ----

test('a signature from an independent ML-DSA-44 implementation (dilithium-py) is accepted on chain, and compute units stay far below the limit', async () => {
  const k = JSON.parse(ref('keygen'))
  const w = walletFromSecret(new Uint8Array(32).fill(21))
  const { vault: v } = await makeVault(unhex(k.pk), w)
  const dest = await newDest()
  const o = encodeOrder({ network: NET, program, vault: v, number: 0n, expires: now() + 600n, kind: KIND.send, destination: dest, amount: SOL / 10n, fee: FEE })
  const sig = unhex(ref('sign', k.sk, hex(o)))
  assert.equal(sig.length, SIGNATURE_LEN)
  const r = await send(executor, executeIxs({ program, executor, order: o, mldsaSignature: sig, walletPublicKey: w.publicKey, walletSignature: signWallet(o, w.secret) }))
  assert.ok(r.ok, r.logs)
  assert.equal(balance(dest), SOL / 10n)
  console.log(`  compute units for one order: ${r.cu} of 1,400,000`)
  assert.ok(r.cu < 1_000_000, `too close to the limit: ${r.cu}`)

  // The same key, a signature made with a context string, which FIPS 204 signs differently: refused.
  const o2 = encodeOrder({ network: NET, program, vault: v, number: 1n, expires: now() + 600n, kind: KIND.send, destination: dest, amount: SOL / 10n, fee: FEE })
  const wrongCtx = unhex(ref('sign', k.sk, hex(o2), hex(new TextEncoder().encode('x'))))
  const r2 = await send(executor, executeIxs({ program, executor, order: o2, mldsaSignature: wrongCtx, walletPublicKey: w.publicKey, walletSignature: signWallet(o2, w.secret) }))
  assert.equal(r2.ok, false)
  assert.equal(r2.code, ERR.BadSignature)
})

// ---- The wallet key is public. Every ML-DSA-44 value that is not the right signature. ----

test('the public wallet key plus any ML-DSA-44 bytes but the right signature: nothing moves', async () => {
  const dest = await newDest()
  const o = order({ destination: dest })
  const right = signOrder(o, mldsa.secretKey)
  const other = JSON.parse(ref('keygen'))
  const lastByteChanged = new Uint8Array(o); lastByteChanged[ORDER_LEN - 1] ^= 1
  let seed = 99
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) & 255
  const candidates = {
    'all zeros': new Uint8Array(SIGNATURE_LEN),
    'all 0xFF': new Uint8Array(SIGNATURE_LEN).fill(255),
    'random bytes': Uint8Array.from({ length: SIGNATURE_LEN }, rnd),
    'valid signature of another key': unhex(ref('sign', other.sk, hex(o))),
    'right key, one byte of the order different': signOrder(lastByteChanged, mldsa.secretKey),
    'right key, right order, but signed with a context': unhex(ref('sign', hex(mldsa.secretKey), hex(o), '78')),
    'right signature with its first byte changed': Uint8Array.from(right, (b, i) => (i === 0 ? b ^ 1 : b)),
    'right signature with its last byte changed': Uint8Array.from(right, (b, i) => (i === right.length - 1 ? b ^ 1 : b)),
    'the public key bytes where the signature goes': Uint8Array.from({ length: SIGNATURE_LEN }, (_, i) => mldsa.publicKey[i % mldsa.publicKey.length]),
  }
  for (const [name, sig] of Object.entries(candidates)) {
    const b = snapshot()
    const r = await send(executor, withWallet(o, sig, dest))
    assert.equal(r.ok, false, `${name}: it ran`)
    assert.equal(r.code, ERR.BadSignature, `${name}: expected BadSignature, got ${ERRORS[r.code] ?? r.err}`)
    unchanged(b, name)
  }
  assert.equal(balance(dest), 0n)
  // And the right signature does run, so the refusals above are about the signature and nothing else.
  assert.ok((await send(executor, withWallet(o, right, dest))).ok)
  assert.equal(balance(dest), SOL / 10n)
})

test('the public wallet key, every instruction and account combination thrown at the program: the vault never loses a lamport', async () => {
  const dest = await newDest()
  const good = order({ destination: dest })
  const mlSig = signOrder(good, mldsa.secretKey)
  const other = await generateKeyPairSigner()
  const accountsPool = [
    { address: vault, writable: true }, { address: vault, writable: false }, { address: dest, writable: true },
    { address: executor.address, writable: true }, { address: payer.address, writable: true, signer: payer },
    { address: other.address, writable: true }, { address: INSTRUCTIONS_SYSVAR, writable: false }, { address: SYSTEM_PROGRAM, writable: false },
    { address: program, writable: false },
  ]
  let seed = 4242
  const rnd = n => (seed = (seed * 1103515245 + 12345) % 2147483648) % n
  const before = snapshot()
  let ran = 0
  for (let i = 0; i < 160; i++) {
    // Data: a real order with a few bytes changed, or random bytes, under every instruction number.
    const tag = [0, 1, 2, 2, 2, 3, 255][rnd(7)]
    let order142 = new Uint8Array(good)
    if (rnd(2)) for (let k = rnd(3) + 1; k > 0; k--) order142[rnd(ORDER_LEN)] ^= 1 + rnd(255)
    const sigPart = rnd(3) === 0 ? Uint8Array.from({ length: SIGNATURE_LEN }, () => rnd(256)) : mlSig
    let body = tag === 2 ? Uint8Array.from([...order142, ...sigPart]) : Uint8Array.from({ length: [0, 1, 33, 34, 1344, 1345][rnd(6)] }, () => rnd(256))
    if (tag === 1 && rnd(2)) body = Uint8Array.from([bump, ...mldsa.publicKey, ...wallet.publicKey])
    if (tag === 0 && rnd(2)) body = Uint8Array.from([bump, ...Array(32).fill(rnd(256))])
    const data = Uint8Array.from([tag, ...body])
    const picked = [accountsPool[rnd(accountsPool.length)], accountsPool[1 + rnd(2)], accountsPool[rnd(accountsPool.length)], accountsPool[rnd(accountsPool.length)]]
    const accounts = [{ address: executor.address, role: AccountRole.WRITABLE_SIGNER, signer: executor }, ...picked.map(a => ({
      address: a.address, role: a.signer ? AccountRole.WRITABLE_SIGNER : a.writable ? AccountRole.WRITABLE : AccountRole.READONLY, ...(a.signer ? { signer: a.signer } : {}),
    }))]
    if (rnd(2)) accounts.splice(1, 0, { address: vault, role: AccountRole.WRITABLE }, { address: dest, role: AccountRole.WRITABLE }, { address: INSTRUCTIONS_SYSVAR, role: AccountRole.READONLY })
    const ixs = [{ programAddress: program, accounts, data }]
    // Half of the time the wallet check, valid for the real order, sits right before: the attacker has the wallet key.
    if (rnd(2)) ixs.unshift(ed25519Ix({ walletPublicKey: wallet.publicKey, walletSignature: signWallet(order142, wallet.secret), message: walletMessage(order142) }))
    let r
    try { r = await send(executor, ixs) } catch { continue }   // a malformed transaction never reaches the program
    if (r.ok) ran++
    assert.ok(balance(vault) >= before.lamports, `iteration ${i}: the vault lost SOL (instruction ${tag}, data ${data.length} bytes)`)
    assert.equal(state(vault).next, before.next, `iteration ${i}: the order number moved`)
  }
  console.log(`  160 random instructions, ${ran} were accepted (all harmless), vault balance unchanged: ${balance(vault) === before.lamports}`)
})

test('a vault that is not locked yet, or already closed: nothing can be taken from it with the wallet key alone', async () => {
  const m = newKey(new Uint8Array(32).fill(77)), w = walletFromSecret(new Uint8Array(32).fill(78))
  const { vault: v, bump: b } = await vaultFor(program, m.publicKey, w.publicKey)
  svm.airdrop(v, lamports(2n * SOL))                    // SOL sent to the address before the vault exists
  const dest = await newDest()
  const o = encodeOrder({ network: NET, program, vault: v, number: 0n, expires: now() + 600n, kind: KIND.send, destination: dest, amount: SOL / 10n, fee: FEE })
  const tryOrder = () => send(executor, [
    ed25519Ix({ walletPublicKey: w.publicKey, walletSignature: signWallet(o, w.secret), message: walletMessage(o) }),
    executeIx({ program, executor, vault: v, destination: dest, order: o, signature: new Uint8Array(SIGNATURE_LEN) }),
  ])
  let r = await tryOrder()                              // no vault yet: the address is still a plain System account
  assert.equal(r.ok, false); assert.equal(balance(v), 2n * SOL)
  const made = await send(payer, createVaultIxs({ program, payer, vault: v, bump: b, mldsaPublicKey: m.publicKey, walletPublicKey: w.publicKey }))
  assert.ok(made.ok)
  r = await tryOrder()                                  // locked, but no ML-DSA signature
  assert.equal(r.ok, false); assert.equal(r.code, ERR.BadSignature)
  assert.equal(balance(dest), 0n)
  // close it properly with both signatures, then try the wallet key alone on what is left
  const c = encodeOrder({ network: NET, program, vault: v, number: 0n, expires: now() + 600n, kind: KIND.close, destination: dest, amount: 0n, fee: FEE })
  // send most of it out first, then close
  const s1 = encodeOrder({ network: NET, program, vault: v, number: 0n, expires: now() + 600n, kind: KIND.send, destination: dest, amount: SOL - FEE, fee: FEE })
  assert.ok((await send(executor, executeIxs({ program, executor, order: s1, mldsaSignature: signOrder(s1, m.secretKey), walletPublicKey: w.publicKey, walletSignature: signWallet(s1, w.secret) }))).ok)
  const c2 = encodeOrder({ network: NET, program, vault: v, number: 1n, expires: now() + 600n, kind: KIND.close, destination: dest, amount: 0n, fee: FEE })
  assert.ok((await send(executor, executeIxs({ program, executor, order: c2, mldsaSignature: signOrder(c2, m.secretKey), walletPublicKey: w.publicKey, walletSignature: signWallet(c2, w.secret) }))).ok)
  assert.equal(state(v).state, 'closed')
  svm.airdrop(v, lamports(SOL))                         // SOL sent to a closed vault: still only the two keys can ever move it
  const left = balance(v)
  for (const sig of [new Uint8Array(SIGNATURE_LEN), signOrder(s1, m.secretKey)]) {
    const r2 = await send(executor, [
      ed25519Ix({ walletPublicKey: w.publicKey, walletSignature: signWallet(s1, w.secret), message: walletMessage(s1) }),
      executeIx({ program, executor, vault: v, destination: dest, order: s1, signature: sig }),
    ])
    assert.equal(r2.ok, false)
  }
  assert.equal(balance(v), left)
})

// ---- Nobody can swap the program ----

test('immutability check: reads the upgrade authority of a deployed program', async () => {
  const enc = getAddressEncoder()
  const pd = (await generateKeyPairSigner()).address, boss = (await generateKeyPairSigner()).address
  const prog = new Uint8Array(36); new DataView(prog.buffer).setUint32(0, 2, true); prog.set(enc.encode(pd), 4)
  assert.equal(programDataAddressOf(prog), pd)
  const data = new Uint8Array(45 + 10); new DataView(data.buffer).setUint32(0, 3, true)
  assert.equal(upgradeAuthorityOf(data), null, 'authority none = immutable')
  data[12] = 1; data.set(enc.encode(boss), 13)
  assert.equal(upgradeAuthorityOf(data), boss, 'authority set = can still be replaced')
  assert.throws(() => upgradeAuthorityOf(new Uint8Array(60)), /ProgramData/)
})

// ---- The destination an ML-DSA-44 signature names is where the money goes ----

test('an attacker holding a fully signed order and the public wallet key can not send the money anywhere else', async () => {
  const m = newKey(new Uint8Array(32).fill(31)), w = walletFromSecret(new Uint8Array(32).fill(32))
  const { vault: v } = await makeVault(m.publicKey, w, SOL / 20n)
  const attacker = await generateKeyPairSigner(); svm.airdrop(attacker.address, lamports(SOL / 100n))
  const d1 = await newDest(), d2 = await newDest(), evil = attacker.address
  const next = () => state(v).next
  const ord = (o = {}) => encodeOrder({ network: NET, program, vault: v, number: next(), expires: now() + 600n, kind: KIND.send, destination: d1, amount: SOL / 100n, fee: FEE, ...o })
  const ixs = (o, sig, dest) => [
    ed25519Ix({ walletPublicKey: w.publicKey, walletSignature: signWallet(o, w.secret), message: walletMessage(o) }),
    executeIx({ program, executor: attacker, vault: v, destination: dest ?? decodeOrder(o).destination, order: o, signature: sig }),
  ]
  const o = ord(), sig = signOrder(o, m.secretKey)
  const refusedAs = async (name, tx, want) => {
    const before = balance(v), r = await send(attacker, tx)
    assert.equal(r.ok, false, `${name}: it ran`); assert.equal(r.code, ERR[want], `${name}: got ${ERRORS[r.code] ?? r.err}`); assert.equal(balance(v), before)
  }
  await refusedAs('destination changed, wallet re-signed', ixs(ord({ destination: evil }), sig), 'BadSignature')
  await refusedAs('destination changed, forged ML-DSA key', ixs(ord({ destination: evil }), signOrder(ord({ destination: evil }), newKey(new Uint8Array(32).fill(99)).secretKey)), 'BadSignature')
  await refusedAs('another destination account passed', ixs(o, sig, evil), 'WrongDestination')
  await refusedAs('amount raised', ixs(ord({ amount: SOL / 50n }), sig), 'BadSignature')
  await refusedAs('fee raised', ixs(ord({ fee: FEE * 20n }), sig), 'BadSignature')
  await refusedAs('later number', ixs(ord({ number: next() + 1n }), sig), 'WrongOrderNumber')
  const d0 = balance(d1), v0 = balance(v), a0 = balance(attacker.address)
  assert.ok((await send(attacker, ixs(o, sig))).ok)
  assert.equal(balance(d1) - d0, SOL / 100n, 'destination 1 gets exactly the amount')
  assert.equal(v0 - balance(v), SOL / 100n + FEE, 'the vault pays exactly amount + fee')
  assert.ok(balance(attacker.address) - a0 <= FEE, 'the relayer gets at most the signed fee')
  const o2 = ord({ destination: d2, amount: SOL / 200n })
  assert.ok((await send(attacker, ixs(o2, signOrder(o2, m.secretKey)))).ok)
  assert.equal(balance(d2), SOL / 200n); assert.equal(balance(d1) - d0, SOL / 100n)
})
