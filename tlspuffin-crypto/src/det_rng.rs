use std::convert::Infallible;

use sha2::Digest;

/// The only source of randomness of the provider: SHA-256 in counter mode over a seed.
///
/// Callers build the seed from a label and from every input that must change the output (a key
/// and the signed data for a PSS salt, a key-exchange seed and a peer share for an encapsulation),
/// so that the same inputs always give the same bytes and different inputs different bytes.
/// It is not a secure RNG and need not be one: the mapper plays a Dolev-Yao attacker whose secrets
/// are public anyway.
pub struct DetRng {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl DetRng {
    /// A generator over `label` and `parts`, each length-prefixed so that two different splits of
    /// the same bytes give different seeds.
    pub fn new(label: &[u8], parts: &[&[u8]]) -> Self {
        let mut h = sha2::Sha256::new();
        h.update((label.len() as u64).to_be_bytes());
        h.update(label);
        for part in parts {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        Self {
            seed: h.finalize().into(),
            counter: 0,
            block: [0; 32],
            used: 32,
        }
    }

    /// `len` bytes of the stream.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.fill(&mut out);
        out
    }

    pub fn fill(&mut self, dst: &mut [u8]) {
        for byte in dst.iter_mut() {
            if self.used == self.block.len() {
                let mut h = sha2::Sha256::new();
                h.update(self.seed);
                h.update(self.counter.to_be_bytes());
                self.block = h.finalize().into();
                self.counter = self.counter.wrapping_add(1);
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }
}

impl rand_core::TryRng for DetRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for DetRng {}
