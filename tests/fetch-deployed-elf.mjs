// Fetch the live ProgramData ELF for the BloxVault mainnet program and replace
// the local test binary so the same LiteSVM suite runs against deployed bytes.
import { writeFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { programDataAddressOf } from '../sdk/immutable.mjs'

const PROGRAM = 'B1CSGUVFDyKT6guzH5MbcDFk8bVv2PLmW8dHxtsxJJVK'
const LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111'
const EXPECTED = '51d3e1dc4fbb812cd85e81e88895027ec0c899ae535c23a8e555ea9f3a3a9ec5'
const RPC = process.env.MAINNET_RPC_URL ?? 'https://api.mainnet-beta.solana.com'

async function account(address) {
  const response = await fetch(RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getAccountInfo', params: [address, { encoding: 'base64', commitment: 'finalized' }] }),
  })
  if (!response.ok) throw new Error(`mainnet RPC HTTP ${response.status}`)
  const json = await response.json()
  if (json.error) throw new Error(`mainnet RPC: ${json.error.message}`)
  if (!json.result?.value) throw new Error(`account not found: ${address}`)
  if (json.result.value.owner !== LOADER) throw new Error(`unexpected account owner for ${address}: ${json.result.value.owner}`)
  return Buffer.from(json.result.value.data[0], 'base64')
}

const programDataAddress = programDataAddressOf(await account(PROGRAM))
const programData = await account(programDataAddress)
if (programData.length <= 45 || programData.readUInt32LE(0) !== 3) throw new Error('invalid UpgradeableLoader ProgramData account')
const elf = programData.subarray(45)
const digest = createHash('sha256').update(elf).digest('hex')
if (digest !== EXPECTED) throw new Error(`deployed ELF hash mismatch: expected ${EXPECTED}, got ${digest}`)
await writeFile(new URL('../program/target/deploy/bloxvault_v2.so', import.meta.url), elf)
console.log(`Fetched deployed mainnet ELF from ${programDataAddress}; ${elf.length} bytes; SHA-256 ${digest}`)
