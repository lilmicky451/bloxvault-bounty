// BloxVault v2 against the real program in LiteSVM: the orders that must run, and every way we could think of to
// move SOL without both signatures. The bounty's question is the "wallet key is public" block: someone holding the
// owner wallet's private key, signing whatever they like with it, still can not move a lamport.
// Build the program first: npm run build
import { test, before } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { LiteSVM, FailedTransactionMetadata } from 'litesvm'
import {
  generateKeyPairSigner, createTransactionMessage, setTransactionMessageFeePayerSigner, setTransactionMessageLifetimeUsingBlockhash,
  setTransactionMessageConfig, appendTransactionMessageInstructions, signTransactionMessageWithSigners, pipe, lamports,
} from '@solana/kit'
import {
  newKey, walletFromSecret, vaultFor, encodeOrder, signOrder, signWallet, walletMessage, ed25519Ix, createVaultIxs, executeIx, executeIxs,
  readVault, decodeOrder, NETWORK, KIND, ERRORS, VAULT_LEN, ORDER_LEN,
} from '../sdk/index.mjs'

/** Which build is under test: `npm test` checks devnet; `BLOXVAULT_NETWORK=mainnet npm test` checks mainnet. */
const NET = NETWORK[process.env.BLOXVAULT_NETWORK ?? 'devnet']
if (NET === undefined) throw new Error(`BLOXVAULT_NETWORK must be devnet or mainnet, got ${process.env.BLOXVAULT_NETWORK}`)
const OTHER_NET = NET === NETWORK.mainnet ? NETWORK.devnet : NETWORK.mainnet

const SO = new URL('../program/target/deploy/bloxvault_v2.so', import.meta.url).pathname
const SOL = 1_000_000_000n
const ERR = Object.fromEntries(ERRORS.map((n, i) => [n, i]))
const FEE = 1_000_000n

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
const refused = (r, name) => { assert.equal(r.ok, false, 'should be refused'); assert.equal(r.code, ERR[name], `expected ${name}, got ${ERRORS[r.code] ?? r.err}\n${r.logs}`) }
const balance = a => svm.getBalance(a) ?? 0n
const now = () => svm.getClock().unixTimestamp
const state = v => readVault(svm.getAccount(v)?.data)
const newDest = async () => (await generateKeyPairSigner()).address

function order(over = {}) {
  return encodeOrder({ network: NET, program, vault, number: state(vault).next ?? 0n, expires: now() + 600n, kind: KIND.send, amount: SOL / 10n, fee: FEE, ...over })
}
/** Both signatures, as the owner makes them. */
const both = (o, ml = mldsa, w = wallet) => executeIxs({ program, executor, order: o, mldsaSignature: signOrder(o, ml.secretKey), walletPublicKey: w.publicKey, walletSignature: signWallet(o, w.secret) })

async function makeVault(ml, w, fund = 3n * SOL) {
  const { vault: v, bump: b } = await vaultFor(program, ml.publicKey, w.publicKey)
  const r = await send(payer, createVaultIxs({ program, payer, vault: v, bump: b, mldsaPublicKey: ml.publicKey, walletPublicKey: w.publicKey }))
  assert.ok(r.ok, r.err + '\n' + r.logs)
  if (fund) svm.airdrop(v, lamports(fund))
  return { vault: v, bump: b }
}

before(async () => {
  assert.ok(existsSync(SO), 'build the program first: npm run build')
  svm = new LiteSVM()
  program = (await generateKeyPairSigner()).address
  svm.addProgramFromFile(program, SO)
  payer = await generateKeyPairSigner()
  executor = await generateKeyPairSigner()
  svm.airdrop(payer.address, lamports(20n * SOL))
  svm.airdrop(executor.address, lamports(20n * SOL))
  mldsa = newKey(new Uint8Array(32).fill(7))
  wallet = walletFromSecret(new Uint8Array(32).fill(9))
  ;({ vault, bump } = await makeVault(mldsa, wallet))
})


const ATK=new URL('./attacker/target/deploy/attacker.so', import.meta.url).pathname
let atk, attackerLoaded = false
test('setup attacker', async()=>{
  assert.ok(existsSync(ATK), 'attacker program is missing; run npm run build:attacker')
  atk=(await generateKeyPairSigner()).address
  svm.addProgramFromFile(atk, ATK)
  attackerLoaded = true
})
const wrap=(ixs,mode)=>{
  assert.ok(attackerLoaded, 'attacker program did not load; refusing to run Solana security assertions')
  const e=ixs[ixs.length-1]; const data=new Uint8Array(1+e.data.length); data[0]=mode; data.set(e.data,1)
  return [...ixs.slice(0,-1), {programAddress:atk, accounts:[{address:program,role:0}, ...e.accounts, {address:'11111111111111111111111111111111',role:0}], data}] }
const tryIt=async(ixs)=>{ const b=balance(vault), n=state(vault).next; const r=await send(executor,ixs); return {r, moved:b-balance(vault), n:state(vault).next-n} }
const wrongKey=newKey(new Uint8Array(32).fill(99))
test('CPI, wallet key only: refused', async()=>{ const o=order({destination:await newDest()}); const x=await tryIt(wrap(both(o,wrongKey),0)); refused(x.r,'BadSignature'); assert.equal(x.moved,0n) })
test('CPI, no wallet signature: refused', async()=>{ const o=order({destination:await newDest()}); const x=await tryIt(wrap(both(o).slice(1),0)); refused(x.r,'NoWalletSignature'); assert.equal(x.moved,0n) })
test('CPI, one real order called twice in one instruction: refused as a whole', async()=>{ const o=order({destination:await newDest()}); const x=await tryIt(wrap(both(o),1)); refused(x.r,'WrongOrderNumber'); assert.equal(x.moved,0n) })
test('another program takes lamports from the vault directly: refused by Solana', async()=>{ const o=order({destination:await newDest()}); const x=await tryIt(wrap(both(o),2)); assert.equal(x.r.ok,false); console.log('  ',x.r.err.slice(0,120)); assert.equal(x.moved,0n) })
test('another program rewrites the owner in the vault: refused by Solana', async()=>{ const o=order({destination:await newDest()}); const x=await tryIt(wrap(both(o),3)); assert.equal(x.r.ok,false); console.log('  ',x.r.err.slice(0,120)); assert.equal(state(vault).owner,wallet.address) })
test('CPI with a real order: runs exactly once, exactly as signed', async()=>{ const d=await newDest(); const o=order({destination:d}); const x=await tryIt(wrap(both(o),0)); assert.ok(x.r.ok,x.r.logs); assert.equal(x.moved,SOL/10n+FEE); assert.equal(balance(d),SOL/10n); assert.equal(x.n,1n) })
test('relayer = destination, and executor-paid fee: totals add up', async()=>{ const o=order({destination:executor.address}); const x=await tryIt(both(o)); assert.ok(x.r.ok,x.r.logs); assert.equal(x.moved,SOL/10n+FEE) })
test('amount + fee overflow u64: refused', async()=>{ const o=order({destination:await newDest(),amount:2n**64n-1n,fee:2n}); refused((await tryIt(both(o))).r,'TooBig') })
test('truncated / padded / empty instruction data: refused', async()=>{ const o=order({destination:await newDest()}); const [e,x]=both(o); for (const data of [x.data.slice(0,-1), new Uint8Array([...x.data,0]), x.data.slice(0,1), new Uint8Array(0), new Uint8Array([3]), new Uint8Array([255,1,2])]) { const t=await tryIt([e,{...x,data}]); refused(t.r,'BadInstruction'); assert.equal(t.moved,0n) } })
test('an account of another program posing as a vault: refused', async()=>{ const f=(await generateKeyPairSigner()).address; const real=svm.getAccount(vault); svm.setAccount({...real,address:f,programAddress:atk}); const o=order({vault:f,number:state(vault).next,destination:await newDest()}); refused(await send(executor,both(o)),'NotAVault') })
test('a program-owned account with copied vault bytes but the wrong PDA is refused', { skip: process.env.BLOXVAULT_DEPLOYED_ELF === '1' }, async()=>{ const f=(await generateKeyPairSigner()).address; const real=svm.getAccount(vault); svm.setAccount({...real,address:f}); const o=order({vault:f,number:state(vault).next,destination:await newDest()}); const before=balance(f); const r=await send(executor,both(o)); refused(r,'WrongVaultAddress'); assert.equal(balance(f),before) })
test('half-made vault: Execute refused; Grow/Lock on a live vault refused', async()=>{ const m=newKey(new Uint8Array(32).fill(55)); const {vault:v,bump:b}=await vaultFor(program,m.publicKey,wallet.publicKey); const ixs=createVaultIxs({program,payer,vault:v,bump:b,mldsaPublicKey:m.publicKey,walletPublicKey:wallet.publicKey}); assert.ok((await send(payer,ixs.slice(0,3))).ok); const o=order({vault:v,number:0n,destination:await newDest()}); refused(await send(executor,both(o,m)),'NotAVault'); refused(await send(payer,[ixs[0]]),'VaultExists'); assert.ok((await send(payer,ixs.slice(3))).ok); refused(await send(payer,ixs.slice(3)),'VaultExists') })
test('second vault at another bump: an order for one never runs on the other', async()=>{ const {getProgramDerivedAddress,createAddressWithSeed}=await import('@solana/kit'); const {hash}=(await import('../sdk/index.mjs')).keyHash(mldsa.publicKey,wallet.publicKey); let v2,b2; const {ed25519}=await import('@noble/curves/ed25519.js'); const {sha256}=await import('@noble/hashes/sha2.js'); const {getAddressEncoder,getAddressDecoder}=await import('@solana/kit'); for(let i=bump-1;i>=0;i--){ const h=sha256(new Uint8Array([...new TextEncoder().encode('vault2'),...hash,i,...getAddressEncoder().encode(program),...new TextEncoder().encode('ProgramDerivedAddress')])); let on=true; try{ed25519.Point.fromBytes(h)}catch{on=false} if(!on){v2=getAddressDecoder().decode(h);b2=i;break} }
  const r=await send(payer,createVaultIxs({program,payer,vault:v2,bump:b2,mldsaPublicKey:mldsa.publicKey,walletPublicKey:wallet.publicKey})); assert.ok(r.ok,r.logs); svm.airdrop(v2,lamports(SOL)); const o=order({destination:await newDest(),number:0n}); const ixs=both(o); const e=ixs[1]; e.accounts=e.accounts.map(a=>a.address===vault?{...a,address:v2}:a); refused(await send(executor,ixs),'WrongVault') })
test('300 single-bit flips of a valid ML-DSA-44 signature, on chain: all refused', async()=>{ const o=order({destination:await newDest()}); const [e,x]=both(o); const b=balance(vault); for(let k=0;k<300;k++){ const data=x.data.slice(); const bit=Math.floor(k*2420*8/300)+(k%7); data[1+ORDER_LEN+(bit>>3)]^=1<<(bit&7); refused(await send(executor,[e,{...x,data}]),'BadSignature') } assert.equal(balance(vault),b); assert.ok((await send(executor,[e,x])).ok,'and the untouched one runs') })

test('another program asks the System program to transfer from the vault: refused', async()=>{ const o=order({destination:await newDest()}); const x=await tryIt(wrap(both(o),4)); assert.equal(x.r.ok,false); assert.equal(x.moved,0n) })

test('direct System transfer from the program-owned vault is refused without a vault signature', async()=>{
  const destination = await newDest()
  const data = new Uint8Array(12)
  const view = new DataView(data.buffer)
  view.setUint32(0, 2, true) // SystemInstruction::Transfer
  view.setBigUint64(4, SOL / 10n, true)
  const before = balance(vault)
  const ix = {
    programAddress: '11111111111111111111111111111111',
    accounts: [{ address: vault, role: 3 }, { address: destination, role: 1 }],
    data,
  }
  // The vault PDA has no private key. The transaction builder must refuse to
  // produce a fully signed transaction for a direct System transfer.
  await assert.rejects(send(executor, [ix]), /missing signatures/i)
  assert.equal(balance(vault), before)
})
test('another program asks the System program to take over the vault: refused', async()=>{ const o=order({destination:await newDest()}); const x=await tryIt(wrap(both(o),5)); assert.equal(x.r.ok,false); assert.equal(x.moved,0n); assert.equal(svm.getAccount(vault).programAddress,program) })
test('destination is the vault itself: nothing leaves', async()=>{ const o=order({destination:vault}); const b=balance(vault); const r=await send(executor,both(o)); assert.ok(balance(vault)>=b-FEE,'only the fee may leave') })
test('random mutations of a valid transaction: the vault never loses a lamport it was not signed for', async()=>{
  // Deterministic pseudo-random: flip bytes in any instruction, drop, duplicate or swap instructions, swap accounts.
  let seed=12345; const rnd=n=>{ seed=(seed*1103515245+12345)&0x7fffffff; return seed%n }
  let ran=0, refusedCount=0
  for(let i=0;i<1500;i++){
    const o=order({destination:await newDest()}); let ixs=both(o).map(x=>({...x,data:x.data.slice(),accounts:x.accounts.map(a=>({...a}))}))
    const k=1+rnd(3)
    for(let j=0;j<k;j++){ const m=rnd(6)
      if(m===0){ const x=ixs[rnd(ixs.length)]; if(x.data.length) x.data[rnd(x.data.length)]^=1<<rnd(8) }
      else if(m===1&&ixs.length>1) ixs.splice(rnd(ixs.length),1)
      else if(m===2){ const x=ixs[rnd(ixs.length)]; ixs.splice(rnd(ixs.length+1),0,{...x,data:x.data.slice(),accounts:x.accounts.map(a=>({...a}))}) }
      else if(m===3&&ixs.length>1){ const a=rnd(ixs.length), b=rnd(ixs.length); [ixs[a],ixs[b]]=[ixs[b],ixs[a]] }
      else if(m===4){ const x=ixs[ixs.length-1]; if(x.accounts.length>1){ const a=rnd(x.accounts.length), b=rnd(x.accounts.length); [x.accounts[a],x.accounts[b]]=[x.accounts[b],x.accounts[a]] } }
      else { const x=ixs[ixs.length-1]; const a=x.accounts[rnd(x.accounts.length)]; a.address=(await generateKeyPairSigner()).address }
    }
    const before=balance(vault), n0=state(vault).next
    const same=ixs.length===2&&JSON.stringify(ixs.map(x=>Array.from(x.data)))===JSON.stringify(both(o).map(x=>Array.from(x.data)))
    let r; try{ r=await send(executor,ixs) }catch{ r={ok:false} }
    const lost=before-balance(vault)
    if(r.ok){ ran++; assert.ok(lost<=SOL/10n+FEE,'lost more than the order'); assert.ok(state(vault).next-n0<=1n,'more than one order ran') } else { refusedCount++; assert.equal(lost,0n,'a failed transaction moved SOL') }
    if(lost>0n) assert.ok(lost<=SOL/10n+FEE)
    svm.airdrop(vault,lamports(lost>0n?lost:0n))
  }
  console.log('   ran',ran,'refused',refusedCount)
})
