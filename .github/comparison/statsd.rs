#[test]
fn compare_statsd() {
    for c in char::MIN..=char::MAX {
        let key = format!("a {c}\tb");
        for enabled in [true, false] {
            assert_eq!(
                baseline(&key, enabled),
                sanitize_key(&key, enabled),
                "{c:?}"
            );
        }
    }

    for (case, key, enabled) in [
        ("clean", "requests.api-v1.ok", true),
        (
            "route",
            "requests.GET /api/v1/stores/{store_id}/orders/{order_id}/status 200",
            true,
        ),
        ("disabled", "requests.GET /api/v1", false),
    ] {
        assert_eq!(baseline(key, enabled), sanitize_key(key, enabled));
        compare(case, 200_000, |head| {
            let f = if head { sanitize_key } else { baseline };
            for _ in 0..200_000 {
                black_box(f(black_box(key), black_box(enabled)));
            }
        });
    }
}
