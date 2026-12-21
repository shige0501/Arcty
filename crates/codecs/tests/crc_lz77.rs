use arcty_codecs::crc32::{crc32, Crc32};
use arcty_codecs::lz77::{copy_match, HistoryWindow, MatchError, WINDOW_SIZE};

#[test]
fn crc32_known_vector_and_incremental_updates() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
    for split in 0..=9 {
        let mut state = Crc32::new();
        state.update(&b"123456789"[..split]);
        state.update(&b"123456789"[split..]);
        assert_eq!(state.finalize(), 0xCBF4_3926);
    }
}

#[test]
fn crc32_bytewise_equals_oneshot_for_varied_lengths() {
    let data: Vec<u8> = (0..1024u32)
        .map(|i| (i.wrapping_mul(73) ^ (i >> 2)) as u8)
        .collect();
    for len in [0, 1, 2, 7, 31, 255, 256, 511, 1024] {
        let mut state = Crc32::new();
        for byte in &data[..len] {
            state.update(std::slice::from_ref(byte));
        }
        assert_eq!(state.finalize(), crc32(&data[..len]), "len={len}");
    }
}

#[test]
fn rfc1951_overlap_copies_newly_written_bytes() {
    let mut history = HistoryWindow::from_bytes(b"XY");
    let mut out = b"XY".to_vec();
    assert_eq!(copy_match(&mut history, &mut out, 2, 5, 7), Ok(()));
    assert_eq!(out, b"XYXYXYX");
    assert_eq!(history.to_vec(), b"XYXYXYX");
    assert_eq!(history.total_output(), 7);
}

#[test]
fn rejected_match_leaves_history_and_output_unchanged() {
    let cases = [
        (3usize, 5usize, 7u64, "distance"),
        (0, 5, 7, "distance"),
        (2, 2, 7, "length"),
        (2, 259, 1024, "length"),
        (2, 5, 6, "limit"),
        (2, 5, 1, "limit"),
    ];
    for (distance, length, max_total, label) in cases {
        let mut history = HistoryWindow::from_bytes(b"XY");
        let mut out = b"XY".to_vec();
        let result = copy_match(&mut history, &mut out, distance, length, max_total);
        assert!(result.is_err(), "{label}: {distance}/{length}/{max_total}");
        assert_eq!(out, b"XY", "{label}");
        assert_eq!(history.to_vec(), b"XY", "{label}");
        assert_eq!(history.total_output(), 2, "{label}");
    }
}

#[test]
fn rejected_match_reports_specific_cause() {
    let mut history = HistoryWindow::from_bytes(b"XY");
    let mut out = b"XY".to_vec();
    assert!(matches!(
        copy_match(&mut history, &mut out, 3, 5, 7),
        Err(MatchError::InvalidDistance {
            distance: 3,
            available: 2
        })
    ));
    assert!(matches!(
        copy_match(&mut history, &mut out, 2, 259, 1024),
        Err(MatchError::InvalidLength(259))
    ));
    assert!(matches!(
        copy_match(&mut history, &mut out, 2, 5, 6),
        Err(MatchError::LimitExceeded {
            produced: 2,
            requested: 5,
            limit: 6
        })
    ));
}

#[test]
fn maximum_distance_and_boundary_history() {
    let mut bytes = vec![0u8; WINDOW_SIZE];
    bytes[0] = 99;
    let mut history = HistoryWindow::from_bytes(&bytes);
    let mut out = bytes.clone();
    assert_eq!(history.len(), WINDOW_SIZE);
    assert_eq!(history.byte_at_distance(32_768), Some(99));
    assert_eq!(history.byte_at_distance(0), None);
    assert_eq!(history.byte_at_distance(32_769), None);
    assert_eq!(
        copy_match(&mut history, &mut out, 32_769, 3, 40_000),
        Err(MatchError::InvalidDistance {
            distance: 32_769,
            available: 32_768
        })
    );
    assert_eq!(&out[WINDOW_SIZE..], &[]);
    assert_eq!(
        copy_match(&mut history, &mut out, 32_768, 3, 40_000),
        Ok(())
    );
    assert_eq!(&out[WINDOW_SIZE..], &[99, 0, 0]);
    // Appending three bytes evicted the three oldest bytes (including 99).
    assert_eq!(history.byte_at_distance(32_768), Some(0));
    assert_eq!(history.byte_at_distance(1), Some(0));
}

#[test]
fn every_legal_length_for_every_small_history_distance() {
    let history = b"ABCDEFGH";
    for distance in 1..=history.len() {
        for length in 3..=258 {
            let mut window = HistoryWindow::from_bytes(history);
            let mut out = history.to_vec();
            copy_match(
                &mut window,
                &mut out,
                distance,
                length,
                (history.len() + length) as u64,
            )
            .unwrap();
            let expected: Vec<u8> = history[history.len() - distance..]
                .iter()
                .copied()
                .cycle()
                .take(length)
                .collect();
            assert_eq!(&out[..history.len()], history);
            assert_eq!(&out[history.len()..], expected, "d={distance} n={length}");
        }
    }
}

#[test]
fn ring_window_matches_logical_history_after_wraparound() {
    let data: Vec<u8> = (0..100_000u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(i / 251)) as u8)
        .collect();
    let history = HistoryWindow::from_bytes(&data);
    assert_eq!(history.len(), WINDOW_SIZE);
    assert_eq!(history.total_output(), data.len() as u64);
    let expected = &data[data.len() - WINDOW_SIZE..];
    assert_eq!(history.to_vec(), expected);
    for distance in [1usize, 2, 3, 257, 32_767, 32_768] {
        assert_eq!(
            history.byte_at_distance(distance),
            Some(expected[WINDOW_SIZE - distance]),
            "distance={distance}"
        );
    }
}

#[test]
fn history_window_matches_unbounded_vector_model_for_generated_matches() {
    let mut model = Vec::new();
    let mut window = HistoryWindow::new();
    let mut state = 0xA5A5_1234u32;
    for step in 0..1_500 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        if model.len() < 3 || step % 3 == 0 {
            let byte = (state & 0xFF) as u8;
            model.push(byte);
            window.push(byte);
        } else {
            let distance = ((state as usize) % model.len().min(WINDOW_SIZE)) + 1;
            let length = ((state >> 12) as usize % 256) + 3;
            let limit = (model.len() + length) as u64;
            copy_match(&mut window, &mut model, distance, length, limit).unwrap();
        }
        let expected: Vec<u8> = model[model.len().saturating_sub(WINDOW_SIZE)..].to_vec();
        assert_eq!(window.to_vec(), expected, "step={step}");
        assert_eq!(window.len(), expected.len());
        assert_eq!(window.total_output(), model.len() as u64);
    }
}
