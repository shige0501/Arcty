//! Unit tests for LZMA properties and helpers.

use super::*;

fn test_state() -> LzmaState {
    LzmaState::new(LzmaProperties {
        lc: 3,
        lp: 0,
        pb: 2,
        dictionary_size: 4096,
    })
}

#[test]
fn match_distance_must_be_nonzero_and_within_history_and_dictionary() {
    let state = test_state();
    assert!(matches!(
        state.validate_distance(0, 100),
        Err(CodecError::InvalidLzmaStream(_))
    ));
    assert!(state.validate_distance(1, 0).is_err());
    assert!(state.validate_distance(101, 100).is_err());
    assert_eq!(state.validate_distance(100, 100).unwrap(), 100);
    assert_eq!(state.validate_distance(4096, 10_000).unwrap(), 4096);
    assert!(state.validate_distance(4097, 10_000).is_err());
}

#[test]
fn fresh_state_uses_the_spec_initial_rep_distances() {
    let state = test_state();
    assert_eq!(state.state, 0);
    assert_eq!(
        (state.rep0, state.rep1, state.rep2, state.rep3),
        (1, 1, 1, 1)
    );
    assert_eq!(state.literals.len(), 0x300 << (state.lc + state.lp));
}
