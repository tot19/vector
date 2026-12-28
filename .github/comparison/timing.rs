use std::{hint::black_box, time::Instant};

// Compare both methods in one binary. Alternate order and print every pair
// so the reader can distinguish a consistent difference from run-to-run noise.
fn compare(case: &str, operations: usize, mut run: impl FnMut(bool)) {
    run(false);
    run(true);
    let mut ratios = Vec::new();
    for pair in 0..16 {
        let mut ns = [0.0; 2];
        for head in [pair % 2 == 1, pair % 2 == 0] {
            let start = Instant::now();
            run(head);
            ns[usize::from(head)] = start.elapsed().as_nanos() as f64 / operations as f64;
        }
        println!("{case} | base {:.2} ns | head {:.2} ns", ns[0], ns[1]);
        ratios.push(ns[0] / ns[1]);
    }
    ratios.sort_by(f64::total_cmp);
    println!(
        "{case} | median paired ratio {:.3}",
        (ratios[7] + ratios[8]) / 2.0
    );
}
