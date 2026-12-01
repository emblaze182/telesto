//! The crypto underneath SRTP: AES-128 in counter mode and HMAC-SHA1. Both come
//! from audited libraries. Nothing here implements a cipher or a hash.
//!
//! One small interface, so the library can be swapped or benchmarked against
//! another later. RustCrypto is the one in use.

/// AES-128-CTR and HMAC-SHA1 from one library.
pub trait Backend: 'static {
    /// An AES-128 key with its schedule expanded once.
    type Aes: Send;
    /// An HMAC-SHA1 key with its inner and outer state prepared once.
    type Mac: Send;

    fn aes(key: &[u8; 16]) -> Self::Aes;
    /// XORs the AES-CTR keystream starting at `iv` into `data`. SRTP counts in
    /// the low 16 bits of the block, which packets of under 1 MB never wrap.
    fn ctr_xor(aes: &Self::Aes, iv: &[u8; 16], data: &mut [u8]);
    fn mac(key: &[u8; 20]) -> Self::Mac;
    /// HMAC-SHA1 over `first` followed by `second`.
    fn hmac(mac: &mut Self::Mac, first: &[u8], second: &[u8]) -> [u8; 20];
}

/// RustCrypto: pure Rust, using the AES and SHA instructions of x86-64 and
/// aarch64 when the CPU has them, detected at runtime.
pub struct RustCrypto;

impl Backend for RustCrypto {
    type Aes = aes::Aes128Enc;
    // `Hmac` keeps the hash state after the inner and outer key blocks, so
    // each packet skips two compressions that `SimpleHmac` would repeat.
    type Mac = hmac::Hmac<sha1::Sha1>;

    fn aes(key: &[u8; 16]) -> Self::Aes {
        use aes::cipher::KeyInit;
        aes::Aes128Enc::new(key.into())
    }

    fn ctr_xor(aes: &Self::Aes, iv: &[u8; 16], data: &mut [u8]) {
        use ctr::cipher::{InnerIvInit, StreamCipher};
        // Borrowing the key avoids copying its schedule for every packet.
        let core =
            ctr::CtrCore::<&aes::Aes128Enc, ctr::flavors::Ctr128BE>::inner_iv_init(aes, iv.into());
        let mut cipher = ctr::cipher::StreamCipherCoreWrapper::from_core(core);
        cipher.apply_keystream(data);
    }

    fn mac(key: &[u8; 20]) -> Self::Mac {
        use hmac::KeyInit;
        hmac::Hmac::new_from_slice(key).expect("HMAC takes any key length")
    }

    fn hmac(mac: &mut Self::Mac, first: &[u8], second: &[u8]) -> [u8; 20] {
        use hmac::Mac;
        let mut context = mac.clone();
        context.update(first);
        context.update(second);
        let mut out = [0u8; 20];
        out.copy_from_slice(&context.finalize().into_bytes());
        out
    }
}
