//! Brainblox open relay v2: a Solana vault that needs two signatures for every order.
//!
//! A vault holds SOL and answers to two keys, locked in when it is made:
//! - an owner wallet (Ed25519), the kind of key every Solana wallet has, and
//! - an ML-DSA-44 key (FIPS 204), a post-quantum signature scheme.
//!
//! The owner signs each order twice: the wallet signs a short text with the order's hash (a wallet's
//! "sign message"), and the ML-DSA-44 key signs the order itself. Anyone (a relayer, the open relay) can bring
//! the order on chain and pay the transaction fee; this program checks both signatures before any lamport
//! moves, and pays whoever brings it the fee written in the order.
//!
//! The wallet's private key alone moves nothing: without the ML-DSA-44 signature every order is refused.
//! And the ML-DSA-44 key alone moves nothing without the wallet.
//!
//! Instructions
//! - 0 GrowVault   accounts: [payer (signer, writable), vault (writable), system program]
//!                 data: 0 | bump u8 | sha256(ML-DSA-44 public key | owner wallet) (32 bytes)
//!   The vault is the PDA ["vault2", sha256(ML-DSA-44 public key | owner wallet)]. A prepared ML-DSA-44 key is
//!   20,544 bytes and a program may grow an account by 10,240 bytes per instruction, so a vault is made in three
//!   GrowVault steps (all in one transaction). Works even if someone already sent SOL to the vault address.
//! - 1 LockVault   accounts: [payer (signer, writable), vault (writable)]
//!                 data: 1 | bump u8 | ML-DSA-44 public key (1,312 bytes) | owner wallet (32 bytes)
//!   Once the vault is full size, prepares the ML-DSA-44 key into it and writes the owner wallet. Only the two
//!   keys whose hash made the address fit, and once locked they can never change.
//! - 2 Execute     accounts: [executor (signer, writable), vault (writable), destination (writable), instructions sysvar]
//!                 data: 2 | order (182 bytes, see ORDER.md) | ML-DSA-44 signature over the order (2,420 bytes)
//!   The instruction just before it in the same transaction must be an Ed25519 signature check (Solana's
//!   built-in Ed25519 program) of the owner wallet over the text "BloxVault v2 order " followed by the order's
//!   sha256 in lowercase hex (83 bytes). Refuses the order unless: it names this program, this network and
//!   this vault; its number is the vault's next order number; it has not expired; the destination is the
//!   one in the order; the owner wallet signed it; and the ML-DSA-44 signature verifies. Then it moves the
//!   amount to the destination and the fee to the executor, and the vault's next order number goes up by one,
//!   so the order can never run again.
//!   An order can also name a token and an amount to burn from the vault's token account (Token or Token-2022),
//!   signed like everything else, so nobody can skip it or change it. Then the accounts after the four are:
//!   [vault token account (writable), mint (writable), token program], and a close that leaves some of the token
//!   adds the destination's token account. A close burns first, sends the rest of the token to the destination,
//!   and closes the vault's token account (its rent goes to the executor).
//!   A close order (kind 2) sends everything to the destination instead and leaves a 16-byte record with the
//!   next order number; making the vault again with the same keys carries that number on.
//!   There is no limit per order: a send takes its amount and fee, a close takes everything the vault holds above the record's rent.

#![no_std]

use pinocchio::{
    account_info::AccountInfo,
    cpi::invoke_signed,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    log::sol_log,
    no_allocator, nostd_panic_handler, program_entrypoint,
    program_error::ProgramError,
    pubkey::{create_program_address, Pubkey},
    sysvars::{clock::Clock, instructions::Instructions, rent::Rent, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, Signature, VerifyingKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};

program_entrypoint!(process, 8);

// Read by explorers and by `solana-verify`.
solana_security_txt::security_txt! {
    name: "Brainblox open relay v2",
    project_url: "https://brainblox.world",
    contacts: "link:https://github.com/anontzi/bloxvault-bounty/issues,twitter:@brainbloxsol",
    policy: "https://github.com/anontzi/bloxvault-bounty/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/anontzi/bloxvault-bounty",
    auditors: "None"
}
no_allocator!();
nostd_panic_handler!();

/// The first bytes of every order.
pub const DOMAIN: &[u8; 12] = b"bloxvault-v2";
/// 1 = devnet, 2 = mainnet. Built in, and part of every signed order.
#[cfg(feature = "mainnet")]
pub const NETWORK: u8 = 2;
#[cfg(not(feature = "mainnet"))]
pub const NETWORK: u8 = 1;

pub const ORDER_LEN: usize = 182;
/// Order kind 1: send `amount` SOL from the vault to the destination.
pub const KIND_SEND: u8 = 1;
/// Order kind 2: close the vault. Everything it holds, its rent included, goes to the destination (minus the fee).
pub const KIND_CLOSE: u8 = 2;
/// What a closed vault keeps: byte 0 = 2 (closed), bytes 8..16 = next order number.
pub const CLOSED_LEN: usize = 16;
const CLOSED: u8 = 2;

/// The text the owner wallet signs: this prefix, then the order's sha256 in lowercase hex.
pub const WALLET_PREFIX: &[u8; 19] = b"BloxVault v2 order ";
pub const WALLET_MESSAGE_LEN: usize = 19 + 64;
const TOKEN_PROGRAM: Pubkey = pinocchio_pubkey::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const TOKEN_2022_PROGRAM: Pubkey = pinocchio_pubkey::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
const ED25519_PROGRAM: Pubkey = pinocchio_pubkey::pubkey!("Ed25519SigVerify111111111111111111111111111");

const PREPARED: usize = PreparedVerifyingKey::<false>::BYTE_LEN;
/// Vault data: prepared ML-DSA-44 key | owner wallet | sha256(ML-DSA-44 key | wallet) | state (1 = ready) | bump
/// | 6 spare bytes | next order number (u64 LE).
pub const VAULT_LEN: usize = PREPARED + 80;
const OWNER: usize = PREPARED;
const HASH: usize = PREPARED + 32;
const STATE: usize = PREPARED + 64;
const BUMP: usize = PREPARED + 65;
const NEXT: usize = PREPARED + 72;

#[repr(u32)]
enum Fail {
    BadInstruction = 1,
    BadAccounts,
    WrongVaultAddress,
    VaultExists,
    NotAVault,
    WrongDomain,
    WrongNetwork,
    WrongProgram,
    WrongVault,
    UnknownKind,
    WrongDestination,
    WrongOrderNumber,
    Expired,
    NoWalletSignature,
    BadSignature,
    NotEnoughFunds,
    BadOrder,
    /// Amount plus fee does not fit in 64 bits. (There is no other limit per order.)
    TooBig,
    BadTokenAccounts,
    NotEnoughTokens,
}
impl From<Fail> for ProgramError {
    fn from(f: Fail) -> Self {
        ProgramError::Custom(f as u32)
    }
}

fn process(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match data.split_first() {
        Some((0, rest)) => grow_vault(program_id, accounts, rest),
        Some((1, rest)) => lock_vault(program_id, accounts, rest),
        Some((2, rest)) => execute(program_id, accounts, rest),
        _ => Err(Fail::BadInstruction.into()),
    }
}

/// The most a program can grow an account in one instruction.
const GROW_STEP: usize = 10_240;

fn grow_vault(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [payer, vault, _system, ..] = accounts else { return Err(Fail::BadAccounts.into()) };
    if data.len() != 1 + 32 || !payer.is_signer() || !vault.is_writable() {
        return Err(Fail::BadInstruction.into());
    }
    let bump = [data[0]];
    let hash = &data[1..33];
    check_address(program_id, vault, hash, bump[0])?;
    let seeds = [Seed::from(b"vault2"), Seed::from(hash), Seed::from(&bump)];
    let signer = [Signer::from(&seeds)];

    let size = if !vault.is_owned_by(program_id) {
        if vault.lamports() == 0 {
            let rent = Rent::get()?.minimum_balance(GROW_STEP);
            CreateAccount { from: payer, to: vault, lamports: rent, space: GROW_STEP as u64, owner: program_id }.invoke_signed(&signer)?;
        } else {
            // Someone sent SOL here before the vault was made: keep it and take the account.
            Allocate { account: vault, space: GROW_STEP as u64 }.invoke_signed(&signer)?;
            Assign { account: vault, owner: program_id }.invoke_signed(&signer)?;
        }
        GROW_STEP
    } else {
        let len = vault.data_len();
        if len >= VAULT_LEN {
            return Err(Fail::VaultExists.into());
        }
        let next = (len + GROW_STEP).min(VAULT_LEN);
        vault.resize(next)?;
        next
    };
    let short = Rent::get()?.minimum_balance(size).saturating_sub(vault.lamports());
    if short > 0 {
        Transfer { from: payer, to: vault, lamports: short }.invoke()?;
    }
    Ok(())
}

fn lock_vault(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [payer, vault, ..] = accounts else { return Err(Fail::BadAccounts.into()) };
    if data.len() != 1 + PUBLIC_KEY_LEN + 32 || !payer.is_signer() || !vault.is_writable() {
        return Err(Fail::BadInstruction.into());
    }
    let keys = &data[1..];
    let mut hash = [0u8; 32];
    sha256(keys, &mut hash);
    check_address(program_id, vault, &hash, data[0])?;
    if !vault.is_owned_by(program_id) || vault.data_len() != VAULT_LEN {
        return Err(Fail::NotAVault.into());
    }
    let mut bytes = vault.try_borrow_mut_data()?;
    if bytes[STATE] == 1 {
        return Err(Fail::VaultExists.into());
    }
    // A vault made again after a close carries on its order numbers.
    let next = if bytes[0] == CLOSED { u64_at(&bytes, 8) } else { 0 };
    let key = VerifyingKey::<false>::ref_from_bytes(&keys[..PUBLIC_KEY_LEN]).map_err(|_| Fail::BadInstruction)?;
    let prepared = PreparedVerifyingKey::<false>::mut_from_bytes(&mut bytes[..PREPARED]).map_err(|_| Fail::NotAVault)?;
    key.prepare_into(prepared);
    bytes[OWNER..OWNER + 32].copy_from_slice(&keys[PUBLIC_KEY_LEN..]);
    bytes[HASH..HASH + 32].copy_from_slice(&hash);
    bytes[STATE] = 1;
    bytes[BUMP] = data[0];
    bytes[NEXT..NEXT + 8].copy_from_slice(&next.to_le_bytes());
    sol_log("bloxvault-v2 | vault ready, wallet and ML-DSA-44 key locked");
    Ok(())
}

fn check_address(program_id: &Pubkey, vault: &AccountInfo, hash: &[u8], bump: u8) -> ProgramResult {
    let address = create_program_address(&[b"vault2", hash, &[bump]], program_id).map_err(|_| Fail::WrongVaultAddress)?;
    if &address != vault.key() {
        return Err(Fail::WrongVaultAddress.into());
    }
    Ok(())
}

fn execute(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [executor, vault, destination, sysvar_ix, rest @ ..] = accounts else { return Err(Fail::BadAccounts.into()) };
    if data.len() != ORDER_LEN + SIGNATURE_LEN {
        return Err(Fail::BadInstruction.into());
    }
    if !executor.is_signer() || !executor.is_writable() || !vault.is_writable() || !destination.is_writable() {
        return Err(Fail::BadAccounts.into());
    }
    let order = &data[..ORDER_LEN];
    let signature = &data[ORDER_LEN..];

    // What the order says (layout in ORDER.md)
    if &order[0..12] != DOMAIN {
        return Err(Fail::WrongDomain.into());
    }
    if order[12] != NETWORK {
        return Err(Fail::WrongNetwork.into());
    }
    if &order[13..45] != program_id.as_ref() {
        return Err(Fail::WrongProgram.into());
    }
    if &order[45..77] != vault.key().as_ref() {
        return Err(Fail::WrongVault.into());
    }
    let number = u64_at(order, 77);
    let expires = i64::from_le_bytes(order[85..93].try_into().unwrap());
    let kind = order[93];
    if kind != KIND_SEND && kind != KIND_CLOSE {
        return Err(Fail::UnknownKind.into());
    }
    if &order[94..126] != destination.key().as_ref() || destination.key() == vault.key() {
        return Err(Fail::WrongDestination.into());
    }
    let amount = u64_at(order, 126);
    let fee = u64_at(order, 134);
    if kind == KIND_CLOSE && amount != 0 {
        return Err(Fail::BadOrder.into());
    }
    // An order may also burn a token from the vault's token account (Token or Token-2022), signed like everything else.
    let burn_mint = &order[142..174];
    let burn = u64_at(order, 174);
    if burn == 0 && burn_mint.iter().any(|&x| x != 0) {
        return Err(Fail::BadOrder.into());
    }

    let len = vault.data_len();
    if !vault.is_owned_by(program_id) || len != VAULT_LEN {
        return Err(Fail::NotAVault.into());
    }
    let mut hash = [0u8; 32];
    let bump;
    {
        let mut bytes = vault.try_borrow_mut_data()?;
        if bytes[STATE] != 1 {
            return Err(Fail::NotAVault.into());
        }
        if number != u64_at(&bytes, NEXT) {
            return Err(Fail::WrongOrderNumber.into());
        }
        if Clock::get()?.unix_timestamp > expires {
            return Err(Fail::Expired.into());
        }
        // Signature 1: the owner wallet, checked by Solana's Ed25519 program in the instruction just before this one.
        wallet_signed(sysvar_ix, &bytes[OWNER..OWNER + 32], order)?;
        // Signature 2: the ML-DSA-44 key, checked here.
        let prepared = PreparedVerifyingKey::<false>::ref_from_bytes(&bytes[..PREPARED]).map_err(|_| Fail::NotAVault)?;
        let signature = Signature::ref_from_bytes(signature).map_err(|_| Fail::BadInstruction)?;
        prepared.verify(order, signature).map_err(|_| Fail::BadSignature)?;
        hash.copy_from_slice(&bytes[HASH..HASH + 32]);
        bump = bytes[BUMP];
        // Revalidate the PDA before deriving signer seeds or moving any assets.
        check_address(program_id, vault, &hash, bump)?;
        // Used up: the same order can never run again.
        let after = number.checked_add(1).ok_or(Fail::BadOrder)?;
        bytes[NEXT..NEXT + 8].copy_from_slice(&after.to_le_bytes());
    }

    // The token burn first (it needs the vault's seeds to sign), then the SOL.
    let bump_b = [bump];
    let seeds = [Seed::from(b"vault2"), Seed::from(&hash), Seed::from(&bump_b)];
    let signer = [Signer::from(&seeds)];
    if burn > 0 {
        let [vault_token, mint, token_program, more @ ..] = rest else { return Err(Fail::BadTokenAccounts.into()) };
        let tp = token_program.key();
        if (*tp != TOKEN_PROGRAM && *tp != TOKEN_2022_PROGRAM) || mint.key().as_ref() != burn_mint {
            return Err(Fail::BadTokenAccounts.into());
        }
        let held = token_account(vault_token, tp, mint.key(), vault.key())?;
        if held < burn {
            return Err(Fail::NotEnoughTokens.into());
        }
        token_burn(token_program, vault_token, mint, vault, burn, &signer)?;
        if kind == KIND_CLOSE {
            // What is left of the token goes to the destination's own token account, then the vault's token account
            // is closed; its rent goes to whoever brings the order.
            let left = held - burn;
            if left > 0 {
                let dest_token = more.first().ok_or(Fail::BadTokenAccounts)?;
                token_account(dest_token, tp, mint.key(), destination.key())?;
                let decimals = mint.try_borrow_data()?.get(44).copied().ok_or(Fail::BadTokenAccounts)?;
                token_transfer(token_program, vault_token, mint, dest_token, vault, left, decimals, &signer)?;
            }
            token_close(token_program, vault_token, executor, vault, &signer)?;
        }
    }

    let rent = Rent::get()?;
    if kind == KIND_SEND {
        let out = amount.checked_add(fee).ok_or(Fail::TooBig)?;
        if vault.lamports().saturating_sub(rent.minimum_balance(len)) < out {
            return Err(Fail::NotEnoughFunds.into());
        }
        *vault.try_borrow_mut_lamports()? -= out;
        *destination.try_borrow_mut_lamports()? += amount;
        *executor.try_borrow_mut_lamports()? += fee;
        sol_log("bloxvault-v2 | order carried out");
        return Ok(());
    }

    // A close: everything out, the vault's own rent deposit included; a 16-byte record stays.
    {
        let mut bytes = vault.try_borrow_mut_data()?;
        bytes[0] = CLOSED;
        bytes[1..8].fill(0);
        bytes[8..16].copy_from_slice(&(number + 1).to_le_bytes());   // number + 1 was checked above
    }
    let out = vault.lamports().saturating_sub(rent.minimum_balance(CLOSED_LEN));
    if out < fee {
        return Err(Fail::NotEnoughFunds.into());
    }
    vault.resize(CLOSED_LEN)?;
    *vault.try_borrow_mut_lamports()? -= out;
    *destination.try_borrow_mut_lamports()? += out - fee;
    *executor.try_borrow_mut_lamports()? += fee;
    sol_log("bloxvault-v2 | vault closed, everything sent");
    Ok(())
}

/// The instruction just before this one must be Solana's Ed25519 program checking exactly one signature, by the
/// owner wallet, over "BloxVault v2 order " + hex(sha256(order)), with signature, key and text all in its own data.
/// The Ed25519 program fails the whole transaction if that signature is wrong, so finding it here means it is good.
fn wallet_signed(sysvar_ix: &AccountInfo, owner: &[u8], order: &[u8]) -> ProgramResult {
    let ixs = Instructions::try_from(sysvar_ix).map_err(|_| Fail::NoWalletSignature)?;
    let current = ixs.load_current_index();
    if current == 0 {
        return Err(Fail::NoWalletSignature.into());
    }
    let ix = ixs.load_instruction_at(current as usize - 1).map_err(|_| Fail::NoWalletSignature)?;
    if ix.get_program_id() != &ED25519_PROGRAM {
        return Err(Fail::NoWalletSignature.into());
    }
    let d = ix.get_instruction_data();
    // [count u8, padding u8, then per signature: signature offset, signature ix, key offset, key ix,
    //  message offset, message size, message ix (u16 LE each)]
    if d.len() < 16 || d[0] != 1 {
        return Err(Fail::NoWalletSignature.into());
    }
    let at = |i: usize| u16::from_le_bytes([d[2 + 2 * i], d[3 + 2 * i]]);
    let (key_at, msg_at, msg_len) = (at(2) as usize, at(4) as usize, at(5) as usize);
    // u16::MAX: the signature, key and text are in this same Ed25519 instruction, not borrowed from another one.
    if at(1) != u16::MAX || at(3) != u16::MAX || at(6) != u16::MAX || msg_len != WALLET_MESSAGE_LEN {
        return Err(Fail::NoWalletSignature.into());
    }
    let key = d.get(key_at..key_at + 32).ok_or(Fail::NoWalletSignature)?;
    let msg = d.get(msg_at..msg_at + WALLET_MESSAGE_LEN).ok_or(Fail::NoWalletSignature)?;
    if key != owner {
        return Err(Fail::NoWalletSignature.into());
    }
    let mut hash = [0u8; 32];
    sha256(order, &mut hash);
    let mut want = [0u8; WALLET_MESSAGE_LEN];
    want[..19].copy_from_slice(WALLET_PREFIX);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in hash.iter().enumerate() {
        want[19 + 2 * i] = HEX[(b >> 4) as usize];
        want[20 + 2 * i] = HEX[(b & 15) as usize];
    }
    if msg != want {
        return Err(Fail::NoWalletSignature.into());
    }
    Ok(())
}

/// Checks a token account (owned by the token program, for this mint and owner) and returns its balance.
fn token_account(acc: &AccountInfo, token_program: &Pubkey, mint: &Pubkey, owner: &Pubkey) -> Result<u64, ProgramError> {
    if !acc.is_owned_by(token_program) || !acc.is_writable() {
        return Err(Fail::BadTokenAccounts.into());
    }
    let d = acc.try_borrow_data()?;
    if d.len() < 165 || &d[0..32] != mint.as_ref() || &d[32..64] != owner.as_ref() {
        return Err(Fail::BadTokenAccounts.into());
    }
    Ok(u64_at(&d, 64))
}

fn token_burn(tp: &AccountInfo, account: &AccountInfo, mint: &AccountInfo, authority: &AccountInfo, amount: u64, signer: &[Signer]) -> ProgramResult {
    let mut data = [0u8; 9];
    data[0] = 8; // Burn
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    let metas = [AccountMeta::writable(account.key()), AccountMeta::writable(mint.key()), AccountMeta::readonly_signer(authority.key())];
    invoke_signed(&Instruction { program_id: tp.key(), data: &data, accounts: &metas }, &[account, mint, authority], signer)
}

#[allow(clippy::too_many_arguments)]
fn token_transfer(tp: &AccountInfo, from: &AccountInfo, mint: &AccountInfo, to: &AccountInfo, authority: &AccountInfo, amount: u64, decimals: u8, signer: &[Signer]) -> ProgramResult {
    let mut data = [0u8; 10];
    data[0] = 12; // TransferChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    let metas = [AccountMeta::writable(from.key()), AccountMeta::readonly(mint.key()), AccountMeta::writable(to.key()), AccountMeta::readonly_signer(authority.key())];
    invoke_signed(&Instruction { program_id: tp.key(), data: &data, accounts: &metas }, &[from, mint, to, authority], signer)
}

fn token_close(tp: &AccountInfo, account: &AccountInfo, to: &AccountInfo, authority: &AccountInfo, signer: &[Signer]) -> ProgramResult {
    let data = [9u8]; // CloseAccount
    let metas = [AccountMeta::writable(account.key()), AccountMeta::writable(to.key()), AccountMeta::readonly_signer(authority.key())];
    invoke_signed(&Instruction { program_id: tp.key(), data: &data, accounts: &metas }, &[account, to, authority], signer)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

#[cfg(target_os = "solana")]
fn sha256(data: &[u8], out: &mut [u8]) {
    let vals: [&[u8]; 1] = [data];
    unsafe { pinocchio::syscalls::sol_sha256(vals.as_ptr() as *const u8, 1, out.as_mut_ptr()) };
}
#[cfg(not(target_os = "solana"))]
fn sha256(_: &[u8], _: &mut [u8]) {
    unimplemented!("only on chain")
}
