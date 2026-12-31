// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use rsk_crypto::{
    MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA87_PK_LEN,
    MLDSA87_SIG_LEN, MlDsa44, MlDsa65, MlDsa87,
};

/// `(algorithm id, public-key length, signature length)`, the ids a YubiKey 6 uses.
const SETS: [(u8, usize, usize); 3] = [
    (0xE2, MLDSA44_PK_LEN, MLDSA44_SIG_LEN),
    (0xE3, MLDSA65_PK_LEN, MLDSA65_SIG_LEN),
    (0xE4, MLDSA87_PK_LEN, MLDSA87_SIG_LEN),
];
const SLOT: u8 = SLOT_RETIRED_FIRST;

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut ll = [0u8; 3];
    let n = format_len(value.len() as u16, &mut ll);
    [&[tag], &ll[..n], value].concat()
}

/// `7C { 82 {} [87 { ctx }] 81 { msg } }`, as `yubikit` and yubikey-agent send it.
fn request(ctx: Option<&[u8]>, msg: &[u8]) -> Vec<u8> {
    let mut body = vec![0x82, 0x00];
    if let Some(ctx) = ctx {
        body.extend(tlv(0x87, ctx));
    }
    body.extend(tlv(0x81, msg));
    tlv(0x7C, &body)
}

fn template(algo: u8, pin: u8) -> Vec<u8> {
    vec![0xAC, 9, 0x80, 1, algo, 0xAA, 1, pin, 0xAB, 1, 1]
}

fn verifies(algo: u8, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match algo {
        0xE2 => MlDsa44::verify_with_context(pk, msg, ctx, sig),
        0xE3 => MlDsa65::verify_with_context(pk, msg, ctx, sig),
        _ => MlDsa87::verify_with_context(pk, msg, ctx, sig),
    }
}

/// The signature in a `7C { 82 }` answer that must hold nothing else.
fn signature(answer: &[u8]) -> Vec<u8> {
    let sig = find_tag(find_tag(answer, 0x7C).unwrap(), 0x82).unwrap();
    assert_eq!(answer, tlv(0x7C, &tlv(0x82, sig)));
    sig.to_vec()
}

#[test]
fn a_generated_key_reports_its_public_key_and_signs_under_a_context() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let long = vec![0x5A; 2700];
    for (algo, pk_len, sig_len) in SETS {
        let body = template(algo, PINPOLICY_NEVER);
        let (sw, answer) = run(&mut app, &mut fs, INS_ASYM_KEYGEN, 0, SLOT, &body);
        assert_eq!(sw, Sw::OK);
        let pk = find_tag(find_tag(&answer, 0x7F49).unwrap(), 0x87).unwrap();
        assert_eq!(pk.len(), pk_len);
        let public = tlv(0x87, pk);
        assert_eq!(answer, [&[0x7F][..], &tlv(0x49, &public)].concat());

        let head = [
            1,
            1,
            algo,
            2,
            2,
            PINPOLICY_NEVER,
            TOUCHPOLICY_NEVER,
            3,
            1,
            1,
        ];
        assert_eq!(
            run(&mut app, &mut fs, INS_GET_METADATA, 0, SLOT, &[]),
            (Sw::OK, [&head[..], &tlv(0x04, &public)].concat())
        );

        for (ctx, msg) in [
            (None, &b"hello"[..]),
            (None, &[][..]),
            (Some(&b"a context"[..]), &long[..]),
            (Some(&[0xC7; 255][..]), b"hello"),
        ] {
            let body = request(ctx, msg);
            let (sw, answer) = run(&mut app, &mut fs, INS_AUTHENTICATE, algo, SLOT, &body);
            assert_eq!(sw, Sw::OK);
            let sig = signature(&answer);
            assert_eq!(sig.len(), sig_len);
            let ctx = ctx.unwrap_or_default();
            assert!(verifies(algo, pk, msg, ctx, &sig));
            assert!(!verifies(algo, pk, msg, b"another", &sig));
            // Hedged: the same request never answers the same signature.
            let (_, again) = run(&mut app, &mut fs, INS_AUTHENTICATE, algo, SLOT, &body);
            assert_ne!(signature(&again), sig);
        }
    }
}

/// The longest answer leaves over short APDUs, a chained command in and `61xx` out.
#[test]
fn an_ml_dsa_87_signature_chains_whole_through_the_dispatcher() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let body = template(ALGO_MLDSA87, PINPOLICY_NEVER);
    let (_, made) = run(&mut app, &mut fs, INS_ASYM_KEYGEN, 0, SLOT, &body);
    let pk = find_tag(find_tag(&made, 0x7F49).unwrap(), 0x87).unwrap();

    let mut applets: [&mut dyn Applet<Fs<RamStorage>>; 1] = [&mut app];
    let mut disp = rsk_sdk::Dispatcher::new();
    let mut out = [0u8; rsk_sdk::applet::RESP_BUILD];
    let mut res = ResBuf::new(&mut out);
    let choose = [&[0, 0xA4, 4, 0, PIV_AID.len() as u8], PIV_AID].concat();
    assert_eq!(
        disp.process(&choose, &mut applets, &mut fs, &mut res),
        Sw::OK
    );
    let msg = [0x5A; 600];
    let body = request(Some(b"ctx"), &msg);
    let segments: Vec<&[u8]> = body.chunks(255).collect();
    let (last, first) = segments.split_last().unwrap();
    let segment = |cla: u8, data: &[u8]| {
        let head = [cla, INS_AUTHENTICATE, ALGO_MLDSA87, SLOT, data.len() as u8];
        [&head[..], data].concat()
    };
    for data in first {
        assert_eq!(
            disp.process(&segment(0x10, data), &mut applets, &mut fs, &mut res),
            Sw::OK
        );
    }
    let mut sw = disp.process(&segment(0, last), &mut applets, &mut fs, &mut res);
    let mut whole = res.as_slice().to_vec();
    while sw.to_bytes()[0] == 0x61 {
        assert_eq!(res.len(), 256);
        sw = disp.process(&[0, 0xC0, 0, 0, 0], &mut applets, &mut fs, &mut res);
        whole.extend_from_slice(res.as_slice());
    }
    assert_eq!(sw, Sw::OK);
    assert_eq!(whole.len(), rsk_sdk::applet::RESP_BUILD);
    assert!(verifies(ALGO_MLDSA87, pk, &msg, b"ctx", &signature(&whole)));
}

#[test]
fn an_always_key_spends_the_pin_on_a_signature_and_not_on_a_refusal() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let body = template(ALGO_MLDSA44, PINPOLICY_ALWAYS);
    assert_eq!(
        run(&mut app, &mut fs, INS_ASYM_KEYGEN, 0, SLOT, &body).0,
        Sw::OK
    );
    let mut ask = |app: &mut PivApplet, algo: u8, body: &[u8]| {
        run(app, &mut fs, INS_AUTHENTICATE, algo, SLOT, body).0
    };
    let good = request(None, b"hello");
    let locked = Sw::SECURITY_STATUS_NOT_SATISFIED;
    assert_eq!(ask(&mut app, ALGO_MLDSA44, &good), locked);
    app.sess.set_pin(true);
    for (algo, body) in [
        (ALGO_MLDSA44, request(Some(&[0; 256]), b"hello")),
        (ALGO_MLDSA65, good.clone()),
        (ALGO_ECCP256, good.clone()),
        // ECDH and Yubico's external μ (`88`): neither is an operation it has.
        (ALGO_MLDSA44, tlv(0x7C, &[0x82, 0, 0x85, 1, 4])),
        (ALGO_MLDSA44, tlv(0x7C, &tlv(0x88, &[0; 64]))),
    ] {
        assert_eq!(ask(&mut app, algo, &body), Sw::WRONG_DATA);
        assert!(app.sess.pin_fresh);
    }
    assert_eq!(ask(&mut app, ALGO_MLDSA44, &good), Sw::OK);
    assert_eq!(ask(&mut app, ALGO_MLDSA44, &good), locked);
    assert!(app.sess.has_pin);
}

#[test]
fn a_seed_imports_moves_and_refuses_what_it_cannot_be() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let xi = [0x42; 32];
    for (algo, pk) in [
        (ALGO_MLDSA44, MlDsa44::from_seed(&xi).public_key().to_vec()),
        (ALGO_MLDSA65, MlDsa65::from_seed(&xi).public_key().to_vec()),
        (ALGO_MLDSA87, MlDsa87::from_seed(&xi).public_key().to_vec()),
    ] {
        let import = |app: &mut PivApplet, fs: &mut Fs<RamStorage>, slot, data: &[u8]| {
            run(app, fs, INS_IMPORT_ASYM, algo, slot, data)
        };
        let ok = (Sw::OK, vec![]);
        assert_eq!(import(&mut app, &mut fs, SLOT, &tlv(0x09, &xi)), ok);
        for bad in [
            tlv(0x09, &xi[..31]),
            tlv(0x09, &[0x42; 33]),
            tlv(0x07, &xi),
            [tlv(0x09, &[1; 32]), vec![0xAA, 1, 0]].concat(),
        ] {
            assert_eq!(import(&mut app, &mut fs, SLOT, &bad).0, Sw::WRONG_DATA);
        }
        let f9 = import(&mut app, &mut fs, SLOT_ATTESTATION, &tlv(0x09, &xi));
        assert_eq!(f9.0, Sw::WRONG_DATA);
        let f9 = run(
            &mut app,
            &mut fs,
            INS_ASYM_KEYGEN,
            0,
            SLOT_ATTESTATION,
            &gen_template(algo),
        );
        assert_eq!(f9.0, Sw::WRONG_DATA);

        // The refusals kept the key, and it answers the same from another slot.
        let to = SLOT + 1;
        assert_eq!(run(&mut app, &mut fs, INS_MOVE_KEY, to, SLOT, &[]), ok);
        let head = [1, 1, algo, 2, 2, PINPOLICY_ONCE, TOUCHPOLICY_NEVER, 3, 1, 2];
        assert_eq!(
            run(&mut app, &mut fs, INS_GET_METADATA, 0, to, &[]),
            (Sw::OK, [&head[..], &tlv(0x04, &tlv(0x87, &pk))].concat())
        );
        assert_eq!(run(&mut app, &mut fs, INS_MOVE_KEY, 0xFF, to, &[]), ok);
    }
}

/// F9's statement has no ML-DSA subject key yet: refused, never a wrong certificate.
#[test]
fn attesting_an_ml_dsa_key_is_refused() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let body = gen_template(ALGO_MLDSA44);
    assert_eq!(
        run(&mut app, &mut fs, INS_ASYM_KEYGEN, 0, SLOT, &body).0,
        Sw::OK
    );
    assert_eq!(
        run(&mut app, &mut fs, INS_ATTESTATION, SLOT, 0, &[]),
        (Sw::WRONG_DATA, vec![])
    );
}
