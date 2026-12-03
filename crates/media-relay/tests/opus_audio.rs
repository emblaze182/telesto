//! Opus behind the linear audio's two traits, as the relay's transcoding
//! uses it: the codec's own decoder and encoder, adapted.

use audio::{Decode, DecodeError, Encode, EncodeError, Rate};
use media_relay::{OpusDecoder, OpusEncoder};

/// `frames` of 20 ms of a 440 Hz tone at `rate`.
fn tone(rate: Rate, frames: usize) -> Vec<i16> {
    let hertz = f64::from(rate.hertz());
    (0..rate.frame() * frames)
        .map(|n| (8_000.0 * (2.0 * std::f64::consts::PI * 440.0 * n as f64 / hertz).sin()) as i16)
        .collect()
}

/// At each rate of the linear audio: whole 20 ms frames in, one packet
/// out, and back; and the faults as the traits name them.
#[test]
fn opus_is_a_decode_and_an_encode_at_each_rate() {
    for rate in [Rate::Hz8000, Rate::Hz16000] {
        let frame = rate.frame();
        let mut encoder = OpusEncoder::new(rate, 24_000);
        let mut decoder = OpusDecoder::new(rate);
        assert_eq!((encoder.rate(), decoder.rate()), (rate, rate));

        // Two frames in one packet, as `encode_frames` packs them.
        let mut payload = [0u8; 1_000];
        let length = encoder.encode_frames(&tone(rate, 2), &mut payload).unwrap();
        assert!(length > 1, "{rate:?}: {length}");
        let mut out = vec![0i16; 2 * frame];
        assert_eq!(decoder.decode(&payload[..length], &mut out), Ok(2 * frame));
        // One frame alone, by `encode`.
        let length = encoder.encode(&tone(rate, 1), &mut payload).unwrap();
        assert_eq!(decoder.decode(&payload[..length], &mut out), Ok(frame));

        // What cannot be.
        assert_eq!(
            encoder.encode_frames(&tone(rate, 1)[..frame - 1], &mut payload),
            Err(EncodeError::BadFrame)
        );
        assert_eq!(
            decoder.decode(&payload[..length], &mut out[..frame - 1]),
            Err(DecodeError::OutputTooSmall)
        );
        // A packet of code 3 that says it holds no frame.
        assert_eq!(
            decoder.decode(&[0x03, 0x00], &mut out),
            Err(DecodeError::BadPayload)
        );

        // A packet that never came, and one made up from the next.
        assert_eq!(decoder.conceal(&mut out[..frame]), frame);
        let length = encoder.encode(&tone(rate, 1), &mut payload).unwrap();
        assert_eq!(
            decoder.recover(&payload[..length], &mut out[..frame]),
            frame
        );
        encoder.expect_loss(64);
    }
}
