// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! ML-DSA slot keys over the `rsk-crypto` signer the FIDO credentials use, on the
//! wire a YubiKey 6 speaks (Yubico's `yubikit` 6.0 beta). The SP 800-73-6 working
//! draft signs an external μ under other algorithm ids, and is not served.

use alloc::boxed::Box;

use rsk_crypto::{Device, MLDSA87_SIG_LEN, MlDsa44, MlDsa65, MlDsa87};
use rsk_fs::{Fs, Storage};
use rsk_sdk::tlv::{find_tag, format_len};
use rsk_sdk::{ResBuf, Rng, Sw};
use rsk_secret::Secret;

use crate::files::*;
use crate::keygen::{GenReq, drop_slot_meta, meta_add_slot, resolved_policies};
use crate::{dyn_auth_resp, push_tlv, seal};

/// The public key, raw, inside `7F49` (GENERATE) and `04` (GET METADATA).
const TAG_PUBLIC: u8 = 0x87;
/// IMPORT's private key: the 32-byte FIPS 204 seed ξ.
const TAG_SEED: u16 = 0x09;
/// FIPS 204 encodes the context length in one byte.
pub(crate) const MAX_CONTEXT: usize = 255;
/// The sealed record, `[algo] ‖ ξ`: no EC curve id shares an ML-DSA `algo`.
const RECORD: usize = 1 + 32;

// The longest answer, ML-DSA-87's `7C 82 LL LL 82 82 LL LL <signature>`.
const _: () =
    assert!(!cfg!(feature = "advertise-pqc") || 8 + MLDSA87_SIG_LEN <= rsk_sdk::applet::RESP_BUILD);

/// Whether this build serves `algo` as an ML-DSA parameter set.
pub(crate) fn supported(algo: u8) -> bool {
    cfg!(feature = "advertise-pqc") && matches!(algo, ALGO_MLDSA44 | ALGO_MLDSA65 | ALGO_MLDSA87)
}

/// An expanded key pair, boxed for the reason `rsk-fido`'s `CredKey` boxes its own:
/// up to 32 KB beside a signing frame overflows the worker stack.
pub(crate) enum Key {
    MlDsa44(Box<MlDsa44>),
    MlDsa65(Box<MlDsa65>),
    MlDsa87(Box<MlDsa87>),
}

impl Key {
    // `inline(never)` here and on `sign`: neither lattice frame may be folded into
    // a caller every PIV command pays for, nor stacked on the other.
    #[inline(never)]
    fn expand(record: &Secret<[u8; RECORD]>) -> Result<Self, Sw> {
        let [algo, xi @ ..] = record.expose();
        Ok(match *algo {
            ALGO_MLDSA44 => {
                let mut key = Box::new(MlDsa44::zeroed());
                key.expand(xi);
                Self::MlDsa44(key)
            }
            ALGO_MLDSA65 => {
                let mut key = Box::new(MlDsa65::zeroed());
                key.expand(xi);
                Self::MlDsa65(key)
            }
            ALGO_MLDSA87 => {
                let mut key = Box::new(MlDsa87::zeroed());
                key.expand(xi);
                Self::MlDsa87(key)
            }
            _ => return Err(Sw::MEMORY_FAILURE),
        })
    }

    /// Unseal and expand the key in `slot`, which must be an `algo` one.
    pub(crate) fn load<S: Storage>(
        dev: &Device,
        fs: &mut Fs<S>,
        slot: u8,
        algo: u8,
    ) -> Result<Self, Sw> {
        let mut record = Secret::<[u8; RECORD]>::zeroed();
        let n = seal::seal_read(dev, fs, key_fid(slot), &mut record)?;
        if n != RECORD || record.expose().first() != Some(&algo) {
            return Err(Sw::MEMORY_FAILURE);
        }
        Self::expand(&record)
    }

    /// Append `outer { 87 { public key } }`.
    #[inline(never)]
    pub(crate) fn push_public(&self, outer: &[u8], res: &mut ResBuf) -> Result<(), Sw> {
        let mut push = |public: &[u8]| {
            // `87 82 LL LL`: every parameter set's key is longer than 255 bytes.
            let len = u16::try_from(4 + public.len()).map_err(|_| Sw::WRONG_LENGTH)?;
            let mut ll = [0u8; 3];
            let n = format_len(len, &mut ll);
            if !res.extend(outer) || !res.extend(ll.get(..n).ok_or(Sw::EXEC_ERROR)?) {
                return Err(Sw::WRONG_LENGTH);
            }
            push_tlv(res, TAG_PUBLIC, public)
        };
        match self {
            Self::MlDsa44(key) => push(&key.public_key()),
            Self::MlDsa65(key) => push(&key.public_key()),
            Self::MlDsa87(key) => push(&key.public_key()),
        }
    }

    /// Answer GENERAL AUTHENTICATE with the hedged pure signature of `msg` under
    /// `ctx`, at most [`MAX_CONTEXT`] bytes.
    #[inline(never)]
    pub(crate) fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn Rng,
        res: &mut ResBuf,
    ) -> Result<(), Sw> {
        let mut rnd = Secret::<[u8; 32]>::zeroed();
        rng.fill(rnd.expose_mut());
        let mut sig = [0u8; MLDSA87_SIG_LEN];
        let n = match self {
            Self::MlDsa44(key) => key.sign_with_context(msg, ctx, rnd.expose(), &mut sig),
            Self::MlDsa65(key) => key.sign_with_context(msg, ctx, rnd.expose(), &mut sig),
            Self::MlDsa87(key) => key.sign_with_context(msg, ctx, rnd.expose(), &mut sig),
        }
        .map_err(|_| Sw::EXEC_ERROR)?;
        dyn_auth_resp(res, TAG_AUTH_RESPONSE, sig.get(..n).ok_or(Sw::EXEC_ERROR)?)
    }
}

/// Seal `record` into `slot`, the old head first for `generate_ec`'s reason.
fn store<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    record: &Secret<[u8; RECORD]>,
) -> Result<(), Sw> {
    drop_slot_meta(fs, slot)?;
    seal::seal_put(dev, fs, rng, key_fid(slot), record.expose())
}

/// The ML-DSA arm of GENERATE; F9 never reaches it (`attestation::supported`).
pub(crate) fn generate<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    req: &GenReq,
    res: &mut ResBuf,
) -> Result<(), Sw> {
    // Before the first write, as in `generate_ec`.
    let [pin, touch] = resolved_policies(slot, req.pin_policy, req.touch_policy)?;
    let mut record = Secret::<[u8; RECORD]>::zeroed();
    let [algo, xi @ ..] = record.expose_mut();
    *algo = req.algo;
    rng.fill(xi);
    let key = Key::expand(&record)?;
    store(dev, fs, rng, slot, &record)?;
    let head = [req.algo, pin, touch, ORIGIN_GENERATED];
    meta_add_slot(fs, key_fid(slot).get(), &head)?;
    key.push_public(&[0x7F, 0x49], res)
}

/// The ML-DSA arm of IMPORT; the caller writes the metadata, as for every algorithm.
pub(crate) fn import<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    algo: u8,
    slot: u8,
    data: &[u8],
) -> Result<(), Sw> {
    let seed = find_tag(data, TAG_SEED).ok_or(Sw::WRONG_DATA)?;
    let mut record = Secret::<[u8; RECORD]>::zeroed();
    let [id, xi @ ..] = record.expose_mut();
    if seed.len() != xi.len() {
        return Err(Sw::WRONG_DATA);
    }
    *id = algo;
    xi.copy_from_slice(seed);
    store(dev, fs, rng, slot, &record)
}
