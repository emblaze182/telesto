//! Tags, branches and Call-IDs for one signaling core.
//!
//! A first form of the routing identifier: the core
//! number and a 64-bit unique value, in lowercase base32. Version, site,
//! node and the MAC come with the cluster work (1C); until then nothing
//! reads the core back out of a value.
//!
//! **Unguessable.** The unique value is a
//! counter passed through a keyed permutation: a four-round Feistel network
//! whose round function is SipHash-2-4, with a random 128-bit key chosen
//! when the core starts. A permutation keeps every value unique, as the
//! counter was; the key keeps whoever has seen some values from telling the
//! next, so a forged response cannot be aimed at another call's request.
//! No system call per value: the key is drawn once.

/// Makes unique values for one core.
pub struct Idents {
    core: u8,
    /// The counter's value at start, and the next one: the values made
    /// since start are those from `first` up to `next`.
    first: u64,
    next: u64,
    key: (u64, u64),
}

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

impl Idents {
    pub fn new(core: u8) -> Self {
        let mut seed = [0u8; 24];
        // Without the system's random numbers values are still unique; only
        // guessability suffers.
        let _ = getrandom::getrandom(&mut seed);
        let word = |at: usize| u64::from_le_bytes(seed[at..at + 8].try_into().unwrap_or([0; 8]));
        Self {
            core,
            first: word(0),
            next: word(0),
            key: (word(8), word(16)),
        }
    }

    /// The same, from `seed` instead of the system's random numbers, so a
    /// run can be repeated: for tests and fuzzing only. Its values can be
    /// told by whoever knows the seed.
    pub fn seeded(core: u8, seed: u64) -> Self {
        let mut state = seed;
        let mut word = || {
            // SplitMix64: three words from one seed.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let first = word();
        Self {
            core,
            first,
            next: first,
            key: (word(), word()),
        }
    }

    /// 15 characters: core and counter, 9 bytes in base32.
    pub fn token(&mut self) -> String {
        let mut out = String::with_capacity(15);
        self.push_token(&mut out);
        out
    }

    fn push_token(&mut self, out: &mut String) {
        let value = permute(self.key, self.next);
        self.next = self.next.wrapping_add(1);
        let mut bytes = [0u8; 9];
        bytes[0] = self.core;
        bytes[1..].copy_from_slice(&value.to_be_bytes());
        // 72 bits as 15 groups of 5 bits, the last one padded.
        let mut buffer: u32 = 0;
        let mut bits = 0;
        for byte in bytes {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
        }
    }

    /// A Via branch, with the RFC 3261 magic cookie. Built in place: through
    /// `format!` it cost two allocations and the formatting machinery.
    pub fn branch(&mut self) -> String {
        let mut out = String::with_capacity(22);
        out.push_str("z9hG4bK");
        self.push_token(&mut out);
        out
    }
}

impl Idents {
    /// Whether this core made `branch` since it started: the cookie, then
    /// 15 characters that name this core and a counter value it has used.
    /// Without the key a value cannot be made to pass, short of chance:
    /// about one in 2^64 for each value made so far.
    pub fn made_here(&self, branch: &[u8]) -> bool {
        let Some(token) = branch.strip_prefix(b"z9hG4bK") else {
            return false;
        };
        if token.len() != 15 {
            return false;
        }
        let mut buffer: u128 = 0;
        for &byte in token {
            let Some(digit) = ALPHABET.iter().position(|&c| c == byte) else {
                return false;
            };
            buffer = (buffer << 5) | digit as u128;
        }
        // 75 bits written for 72: the padding is zero in ours.
        if buffer & 7 != 0 {
            return false;
        }
        let bytes = buffer >> 3;
        if (bytes >> 64) as u8 != self.core {
            return false;
        }
        let counter = unpermute(self.key, bytes as u64);
        counter.wrapping_sub(self.first) < self.next.wrapping_sub(self.first)
    }
}

/// The core named by `token`, one of ours in form (15 characters of our
/// alphabet), or `None`. Only the form is checked: a forged value can name
/// any core, which then finds no call for it, as with any unknown value,
/// until the MAC of the cluster work.
pub fn core_of(token: &[u8]) -> Option<u8> {
    if token.len() != 15 {
        return None;
    }
    let digit = |byte: u8| ALPHABET.iter().position(|&c| c == byte).map(|d| d as u8);
    let (high, low) = (digit(token[0])?, digit(token[1])?);
    Some((high << 3) | (low >> 2))
}

/// The core named by a Via branch of ours, or `None`.
pub fn core_of_branch(branch: &[u8]) -> Option<u8> {
    core_of(branch.strip_prefix(b"z9hG4bK")?)
}

/// `permute` undone: the same rounds in reverse order.
fn unpermute(key: (u64, u64), value: u64) -> u64 {
    let mut left = (value >> 32) as u32;
    let mut right = value as u32;
    for round in (0..4u64).rev() {
        let input = (round << 32) | u64::from(left);
        let earlier_left = right ^ siphash24(key, &input.to_le_bytes()) as u32;
        right = left;
        left = earlier_left;
    }
    (u64::from(left) << 32) | u64::from(right)
}

/// A keyed permutation of 64-bit values: four Feistel rounds over two
/// 32-bit halves, each round SipHash-2-4 of the round number and one half.
/// Any round function gives a permutation; a keyed pseudorandom one gives
/// one that cannot be told without the key (Luby and Rackoff).
fn permute(key: (u64, u64), value: u64) -> u64 {
    let mut left = (value >> 32) as u32;
    let mut right = value as u32;
    for round in 0..4u64 {
        let input = (round << 32) | u64::from(right);
        let mixed = left ^ siphash24(key, &input.to_le_bytes()) as u32;
        left = right;
        right = mixed;
    }
    (u64::from(left) << 32) | u64::from(right)
}

/// SipHash-2-4 (Aumasson and Bernstein, 2012), written from the paper.
pub(crate) fn siphash24((k0, k1): (u64, u64), message: &[u8]) -> u64 {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut blocks = message.chunks_exact(8);
    for block in &mut blocks {
        let m = u64::from_le_bytes(block.try_into().unwrap_or([0; 8]));
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    // The last block: the remaining bytes, and the length in the top byte.
    let mut last = [0u8; 8];
    let rest = blocks.remainder();
    last[..rest.len()].copy_from_slice(rest);
    let m = u64::from_le_bytes(last) | ((message.len() as u64) << 56);
    v[3] ^= m;
    round(&mut v);
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every core's tags and branches name it.
    #[test]
    fn values_name_their_core() {
        for core in [0u8, 1, 3, 7, 31, 200, 255] {
            let mut idents = Idents::new(core);
            for _ in 0..100 {
                assert_eq!(super::core_of(idents.token().as_bytes()), Some(core));
                assert_eq!(core_of_branch(idents.branch().as_bytes()), Some(core));
            }
        }
        assert_eq!(super::core_of(b"short"), None);
        assert_eq!(super::core_of(b"A0aaaaaaaaaaaaa"), None);
        assert_eq!(core_of_branch(b"z9hG4bKshort"), None);
        assert_eq!(core_of_branch(b"aaaaaaaaaaaaaaa"), None);
    }

    /// The 64-bit unique value inside a token, after the core byte.
    fn value_of(token: &str) -> u64 {
        let mut buffer: u128 = 0;
        for byte in token.bytes() {
            let digit = ALPHABET.iter().position(|&c| c == byte).unwrap() as u128;
            buffer = (buffer << 5) | digit;
        }
        // 75 bits written for 72: drop the padding, then the core byte.
        ((buffer >> 3) & u128::from(u64::MAX)) as u64
    }

    fn core_of(token: &str) -> u8 {
        let first = ALPHABET
            .iter()
            .position(|&c| c == token.as_bytes()[0])
            .unwrap();
        let second = ALPHABET
            .iter()
            .position(|&c| c == token.as_bytes()[1])
            .unwrap();
        ((first << 3) | (second >> 2)) as u8
    }

    /// Whoever has seen one of our values must not be
    /// able to tell the next. Consecutive values are not consecutive
    /// numbers, nor any fixed step apart.
    #[test]
    fn seeing_one_value_does_not_tell_the_next() {
        let mut idents = Idents::new(3);
        let values: Vec<u64> = (0..1_000).map(|_| value_of(&idents.token())).collect();
        let steps: std::collections::HashSet<u64> = values
            .windows(2)
            .map(|pair| pair[1].wrapping_sub(pair[0]))
            .collect();
        assert!(
            steps.len() > 990,
            "values follow a pattern: {} steps",
            steps.len()
        );
        // Another core start, another key: another sequence.
        let mut other = Idents::new(3);
        let others: Vec<u64> = (0..1_000).map(|_| value_of(&other.token())).collect();
        assert!(values.iter().zip(&others).all(|(a, b)| a != b));
    }

    /// Values stay unique, and the core can still be read from the first
    /// byte, as the routing identifier needs.
    #[test]
    fn values_are_unique_and_name_their_core() {
        let mut idents = Idents::new(200);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200_000 {
            let token = idents.token();
            assert_eq!(token.len(), 15);
            assert_eq!(core_of(&token), 200);
            assert!(seen.insert(value_of(&token)), "a value came twice");
        }
        let branch = idents.branch();
        assert!(branch.starts_with("z9hG4bK") && branch.len() == 22);
    }

    /// A branch can be told as one of ours: made by this core since it
    /// started. A branch of another core, of another start of this core,
    /// changed in one place, or never made at all is not ours.
    #[test]
    fn a_branch_made_here_is_known_and_any_other_is_not() {
        let mut idents = Idents::new(5);
        let ours: Vec<String> = (0..1_000).map(|_| idents.branch()).collect();
        assert!(ours
            .iter()
            .all(|branch| idents.made_here(branch.as_bytes())));
        let token = idents.token();
        assert!(idents.made_here(format!("z9hG4bK{token}").as_bytes()));

        let mut other_core = Idents::new(6);
        let mut restarted = Idents::new(5);
        let mut others: Vec<String> = (0..1_000).map(|_| other_core.branch()).collect();
        others.extend((0..1_000).map(|_| restarted.branch()));
        for branch in &ours {
            let mut changed = branch.clone().into_bytes();
            changed[12] = if changed[12] == b'a' { b'b' } else { b'a' };
            others.push(String::from_utf8(changed).unwrap());
        }
        others.extend(
            [
                "",
                "z9hG4bK",
                "z9hG4bKkdjuw",
                "z9hG4bK!!!!!!!!!!!!!!!",
                "abcdefghijklmnopqrstuv",
            ]
            .map(String::from),
        );
        let theirs = others
            .iter()
            .filter(|branch| idents.made_here(branch.as_bytes()))
            .count();
        assert_eq!(theirs, 0);
        // The value it would make next is not one it has made.
        let mut ahead = Idents::new(5);
        (ahead.key, ahead.first, ahead.next) = (idents.key, idents.first, idents.next);
        let future = ahead.branch();
        assert!(!idents.made_here(future.as_bytes()));
        assert!(ahead.made_here(future.as_bytes()));
    }

    /// The keyed function is SipHash-2-4: the test value from its paper
    /// (Aumasson and Bernstein, appendix A).
    #[test]
    fn siphash_matches_the_paper() {
        let key = (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
        let message: Vec<u8> = (0..15).collect();
        assert_eq!(siphash24(key, &message), 0xa129_ca61_49be_45e5);
    }
}
