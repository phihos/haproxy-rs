use super::*;

/// Draws numbers below `n`.
fn draw(seed: &mut u64, n: usize) -> usize {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*seed >> 33) as usize % n
}

#[test]
fn edits_are_those_of_a_vector() {
    let mut seed = 1;
    for _ in 0..3000 {
        let head: Vec<u8> = (0..200).map(|_| b'A' + draw(&mut seed, 26) as u8).collect();
        let parts: Vec<_> = (0..4)
            .map(|_| {
                let start = draw(&mut seed, 120);
                start..start + draw(&mut seed, 80)
            })
            .collect();
        let names = draw(&mut seed, 2);
        let kept = Kept::new(&head, parts.iter().take(names).cloned());
        let mut copy = head.clone();
        parts
            .iter()
            .take(names)
            .for_each(|part| copy[part.clone()].make_ascii_lowercase());
        let mut texts: Vec<_> = parts.iter().map(|p| kept.text(p.clone())).collect();
        let mut want: Vec<_> = parts.iter().map(|p| copy[p.clone()].to_vec()).collect();
        assert_eq!(texts, want);
        for _ in 0..6 {
            let at = draw(&mut seed, 4);
            let (text, vec) = (&mut texts[at], &mut want[at]);
            let from = draw(&mut seed, vec.len() + 1);
            let to = from + draw(&mut seed, vec.len() - from + 1);
            match draw(&mut seed, 6) {
                0 => {
                    let new = vec![b'x'; draw(&mut seed, 50)];
                    text.splice(from..to, &new);
                    vec.splice(from..to, new);
                }
                1 => {
                    text.remove(from..to);
                    vec.drain(from..to);
                }
                2 => {
                    text.truncate(from);
                    vec.truncate(from);
                }
                3 => {
                    text.push(b'y');
                    vec.push(b'y');
                }
                4 => {
                    text.make_ascii_lowercase();
                    vec.make_ascii_lowercase();
                }
                _ => {
                    let copy = text.clone();
                    *text = copy;
                }
            }
            assert_eq!(texts, want);
        }
    }
}

#[test]
fn no_larger_than_a_vector_and_a_word() {
    assert_eq!(size_of::<Text>(), 32);
}
