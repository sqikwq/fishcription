//! Envelope splitting and reassembly behaviour.

use fishcryption::crypto::{envelope_len, parse, reassemble, Envelope, Parsed};

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| ((index * 31 + 7) % 256) as u8)
        .collect()
}

#[test]
fn ten_kilobytes_split_into_bounded_parts() {
    let original = payload(10 * 1024);
    let envelope = Envelope::single(&original, 2000).expect("encode");

    let Envelope::Multi { parts, .. } = &envelope else {
        panic!("expected a split envelope");
    };
    assert!(parts.len() > 1);
    for part in parts {
        assert!(
            part.len() <= 2000,
            "part exceeds the limit: {} characters",
            part.len()
        );
    }

    let parsed: Vec<Parsed> = parts
        .iter()
        .map(|part| parse(part).expect("parse"))
        .collect();
    assert_eq!(reassemble(&parsed).expect("reassemble"), original);
    assert_eq!(
        envelope_len(&parsed),
        parts.iter().map(String::len).sum::<usize>()
    );
}

#[test]
fn parsing_tolerates_surrounding_chat_text() {
    let original = payload(200);
    let envelope = Envelope::single(&original, 2000).expect("encode");
    let token = envelope.tokens()[0];
    let pasted = format!("look at this: {token} 🙂 done!");

    match parse(&pasted).expect("parse") {
        Parsed::Single { ciphertext } => assert_eq!(ciphertext, original),
        other => panic!("expected single, got {other:?}"),
    }
}

#[test]
fn incomplete_or_duplicated_parts_are_rejected() {
    let original = payload(12_000);
    let Envelope::Multi { parts, .. } = Envelope::single(&original, 1000).expect("encode") else {
        panic!("expected a split envelope");
    };

    let mut parsed: Vec<Parsed> = parts
        .iter()
        .map(|part| parse(part).expect("parse"))
        .collect();

    let mut duplicated = parsed.clone();
    duplicated.push(parsed[0].clone());
    assert!(reassemble(&duplicated).is_err());

    parsed.remove(parsed.len() / 2);
    assert!(reassemble(&parsed).is_err());
}
