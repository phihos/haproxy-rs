use super::super::testing::hex;
use super::*;

/// A key of OpenSSL's, the other side's public value, and what
/// `openssl pkeyutl -derive` made of the two.
#[test]
fn known_answer() {
    let mut lines = include_str!("ffdhe2048.txt").lines().map(hex);
    let (private, peer, shared) = (lines.next(), lines.next(), lines.next());
    let (private, peer) = (private.expect("a key"), peer.expect("a value"));
    let dh = KNOWN[0].1;
    let private = number(&private, 2048).expect("a number");
    let montgomery = dh.montgomery.as_ref().expect("usable");
    assert_eq!(bits(dh.p), 2048);
    // The exponent of the case may be longer than those we make.
    let out = BoxedMontyForm::new(number(&peer, 2048).expect("a number"), montgomery)
        .pow_bounded_exp(&private, private.bits_precision())
        .retrieve();
    assert_eq!(Some(padded(&out, 256)), shared);
}

#[test]
fn two_sides_agree() {
    for &(name, dh) in KNOWN.iter().take(2) {
        let (a, a_public) = dh.generate().expect("a key");
        let (b, b_public) = dh.generate().expect("a key");
        assert_eq!(a_public.len(), dh.p.len(), "{name:?}");
        assert_eq!(a.bit_width_vartime(), dh.exponent_bits);
        let shared = dh.agree(&a, &b_public).expect("a secret");
        assert_eq!(Some(shared), dh.agree(&b, &a_public));
    }
}

#[test]
fn values_out_of_range() {
    let dh = KNOWN[0].1;
    let (private, _) = dh.generate().expect("a key");
    let mut last = dh.p.to_vec();
    *last.last_mut().expect("a prime") -= 1;
    let long = [1; 257];
    for peer in [&[][..], &[0], &[1], &[0, 0, 1], &last, dh.p, &long] {
        assert_eq!(dh.agree(&private, peer), None, "{peer:?}");
    }
    last[255] -= 1;
    assert!(dh.agree(&private, &last).is_some());
    assert!(dh.agree(&private, &[2]).is_some());
}

fn parameters(p: &[u8], g: &[u8]) -> DhParameters {
    DhParameters {
        p: p.to_vec(),
        g: g.to_vec(),
        length: 0,
    }
}

#[test]
fn parameters_no_key_is_made_with() {
    // Even, tiny, a generator of 0 or not below the prime.
    for (p, g) in [
        (&[24][..], &[2][..]),
        (&[3], &[2]),
        (&[23], &[]),
        (&[23], &[23]),
    ] {
        assert!(
            Dh::new(&parameters(p, g)).generate().is_err(),
            "{p:?} {g:?}"
        );
    }
    let small = Dh::new(&parameters(&[23], &[5]));
    let (private, public) = small.generate().expect("a key");
    assert_eq!(public.len(), 1);
    assert!(private.bit_width_vartime() == 4);
}

#[test]
fn what_levels_take() {
    let of = |bytes: usize| Dh::new(&parameters(&vec![0xff; bytes], &[2]));
    for (bytes, level, taken) in [
        (64, 0, false),
        (128, 0, true),
        (128, 1, true),
        (128, 2, false),
        (192, 2, false),
        (256, 2, true),
        (256, 3, false),
        (384, 3, true),
        (512, 4, false),
        (960, 4, true),
        (1024, 5, false),
    ] {
        assert_eq!(of(bytes).allowed(level), taken, "{bytes} at {level}");
    }
}

#[test]
fn the_prime_of_1024_bits() {
    let p = hex(PRIME_1024);
    assert_eq!(bits(&p), 1024);
    assert_eq!(&p[..4], [0xfa, 0xf9, 0x2a, 0x22]);
    assert_eq!(&p[124..], [0xf1, 0x95, 0x33, 0x8b]);
}
