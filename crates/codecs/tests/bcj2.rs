use arcty_codecs::bcj2::{bcj2_decode, Bcj2Error};

#[test]
fn passthrough_without_converted_markers() {
    let main = b"plain text with e8 and e9 markers: \xe8\x01\x02\x03\x04 \xe9\x05\x06\x07\x08";
    let rc = [0u8, 0, 0, 0, 0];
    assert_eq!(
        bcj2_decode(main, &[], &[], &rc, main.len() as u64).unwrap(),
        main
    );
    // The 0f 8x overlapped marker also passes through when RC selects zero.
    let overlapped = [0x0f, 0x80, 0x11, 0x22];
    let mut rc = vec![0u8, 0, 0, 0, 0];
    rc.resize(64, 0);
    assert_eq!(
        bcj2_decode(&overlapped, &[], &[], &rc, overlapped.len() as u64).unwrap(),
        overlapped
    );
}

#[test]
fn reconstructs_call_and_jump_relative_offsets() {
    // Main byte 0xE8 is written, then the CALL entry is converted to a
    // little-endian relative offset from the position after the operand.
    let rc = [0u8, 0x80, 0, 0, 0];
    let call = 5u32.to_be_bytes();
    assert_eq!(
        bcj2_decode(&[0xe8], &call, &[], &rc, 5).unwrap(),
        [0xe8, 0, 0, 0, 0]
    );
    let jump = 0x0000_0010u32.to_be_bytes();
    assert_eq!(
        bcj2_decode(&[0xe9], &[], &jump, &rc, 5).unwrap(),
        [0xe9, 0x0b, 0, 0, 0]
    );
    // A CALL entry before a preceding literal uses the full output position.
    let call = 0x0000_0100u32.to_be_bytes();
    let mut main = b"A".to_vec();
    main.push(0xe8);
    let expected = {
        let mut expected = b"A\xe8".to_vec();
        expected.extend_from_slice(&(0x100u32 - 6).to_le_bytes());
        expected
    };
    assert_eq!(bcj2_decode(&main, &call, &[], &rc, 6).unwrap(), expected);
}

#[test]
fn rejects_malformed_or_truncated_streams() {
    assert_eq!(
        bcj2_decode(b"abc", &[], &[], &[0, 0, 0, 0], 3),
        Err(Bcj2Error::TruncatedRangeStream)
    );
    assert_eq!(
        bcj2_decode(b"abc", &[], &[], &[1, 0, 0, 0, 0], 3),
        Err(Bcj2Error::InvalidRangePrefix)
    );
    assert_eq!(
        bcj2_decode(b"abc", &[], &[], &[0, 0xff, 0xff, 0xff, 0xff], 3),
        Err(Bcj2Error::InvalidRangeCode)
    );
    assert_eq!(
        bcj2_decode(b"abc", &[0, 0], &[], &[0, 0, 0, 0, 0], 5),
        Err(Bcj2Error::MisalignedBranchStream)
    );
    assert_eq!(
        bcj2_decode(b"abc", &[], &[], &[0, 0, 0, 0, 0], 4),
        Err(Bcj2Error::SizeMismatch {
            declared: 4,
            available: 3
        })
    );
    // Conversion selected mid-stream but the CALL stream has no entry.
    assert_eq!(
        bcj2_decode(&[0xe8, b'X'], &[], &[], &[0, 0x80, 0, 0, 0], 2),
        Err(Bcj2Error::TruncatedBranchStream)
    );
}
