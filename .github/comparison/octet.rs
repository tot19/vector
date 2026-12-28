#[test]
fn compare_octets() {
    use State::{Discarding, DiscardingToEol, NotDiscarding};
    let alphabet = b" \n012x\xff";
    let mut calls = 0;
    for len in 0..=6 {
        for mut index in 0..alphabet.len().pow(len) {
            let mut input = BytesMut::new();
            for _ in 0..len {
                input.extend_from_slice(&[alphabet[index % alphabet.len()]]);
                index /= alphabet.len();
            }
            for max in 0..=7 {
                for state in [NotDiscarding, DiscardingToEol, Discarding(1), Discarding(7)] {
                    let decode = |head| {
                        let mut decoder = OctetCountingDecoder::new_with_max_length(max);
                        decoder.octet_decoding = Some(state);
                        let mut buf = input.clone();
                        let result = if head {
                            decoder.octet_decode(state, &mut buf)
                        } else {
                            decoder.baseline(state, &mut buf)
                        };
                        (
                            result.map_err(|e| format!("{e:?}")),
                            buf,
                            decoder.octet_decoding,
                        )
                    };
                    assert_eq!(decode(false), decode(true), "{input:?} {max} {state:?}");
                    calls += 1;
                }
            }
        }
    }
    assert_eq!(calls, 4_392_224);

    for frames in [1, 16, 64] {
        let batch = format!("118 {}", "x".repeat(118)).repeat(frames);
        let mut decoder = OctetCountingDecoder::new();
        compare(&format!("{frames} frames"), 65_536, |head| {
            let f = if head {
                OctetCountingDecoder::octet_decode
            } else {
                OctetCountingDecoder::baseline
            };
            for _ in 0..65_536 / frames {
                let mut buf = BytesMut::from(black_box(batch.as_bytes()));
                for _ in 0..frames {
                    let payload = f(&mut decoder, NotDiscarding, &mut buf).unwrap().unwrap();
                    assert_eq!(black_box(payload).len(), 118);
                }
                assert!(buf.is_empty());
            }
        });
    }
}
