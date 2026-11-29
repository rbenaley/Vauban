//! BLAKE3 of a file as it crosses the relay, or nothing.
//!
//! The journal says which content went through without keeping it. The
//! hash is written only when it describes the file: blocks contiguous
//! from offset zero, in order, without a gap or an overlap. The first
//! block out of that order ends the computation for the handle, for
//! good: nothing is buffered to put blocks back in order. A wrong hash
//! is worse than a missing one, and a buffer would be memory the client
//! commands.

/// Why a content hash is absent from a close line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Omitted {
    /// A block did not start where the previous one ended.
    NonContiguous,
    /// Download: no `SSH_FX_EOF` at the end of what was read.
    NoEof,
    /// Upload: the target refused a write.
    FailedWrite,
    /// Upload on a handle opened with `SSH_FXF_APPEND`: the offsets do
    /// not say where the bytes land.
    Append,
    /// The handle was never closed by the client.
    NotClosed,
}

impl Omitted {
    pub const ALL: [Omitted; 5] = [
        Omitted::NonContiguous,
        Omitted::NoEof,
        Omitted::FailedWrite,
        Omitted::Append,
        Omitted::NotClosed,
    ];

    /// The code written in the journal.
    pub const fn code(self) -> &'static str {
        match self {
            Omitted::NonContiguous => "non_contiguous",
            Omitted::NoEof => "no_eof",
            Omitted::FailedWrite => "failed_write",
            Omitted::Append => "append",
            Omitted::NotClosed => "not_closed",
        }
    }
}

/// Running hash of one direction of one file handle.
#[derive(Debug, Clone)]
pub struct ContentHash {
    /// Present while every block so far was contiguous.
    hasher: Option<blake3::Hasher>,
    /// Offset the next block must start at.
    next: u64,
    omitted: Option<Omitted>,
}

impl Default for ContentHash {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentHash {
    pub fn new() -> Self {
        Self {
            hasher: Some(blake3::Hasher::new()),
            next: 0,
            omitted: None,
        }
    }

    /// One block at `offset`. Out of order: the computation stops and
    /// the hasher is dropped.
    pub fn feed(&mut self, offset: u64, data: &[u8]) {
        let Some(hasher) = self.hasher.as_mut() else {
            return;
        };
        if offset != self.next {
            self.abandon(Omitted::NonContiguous);
            return;
        }
        hasher.update(data);
        self.next = self.next.saturating_add(data.len() as u64);
    }

    /// Stop the computation for `reason`. The first reason is kept.
    pub fn abandon(&mut self, reason: Omitted) {
        if self.omitted.is_none() {
            self.omitted = Some(reason);
        }
        self.hasher = None;
    }

    /// Offset after the last contiguous block.
    pub fn position(&self) -> u64 {
        self.next
    }

    /// True while the hash still describes what went through.
    pub fn is_live(&self) -> bool {
        self.hasher.is_some()
    }

    /// The hash in lowercase hexadecimal, or why there is none.
    pub fn finish(&self) -> Result<String, Omitted> {
        match (&self.hasher, self.omitted) {
            (Some(hasher), None) => Ok(hasher.finalize().to_hex().to_string()),
            (_, Some(reason)) => Err(reason),
            // Unreachable by construction; fail toward "no hash".
            (None, None) => Err(Omitted::NonContiguous),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hex(data: &[u8]) -> String {
        blake3::hash(data).to_hex().to_string()
    }

    #[test]
    fn contiguous_blocks_give_the_hash_of_the_file() {
        let mut h = ContentHash::new();
        h.feed(0, b"hello ");
        h.feed(6, b"world");
        assert_eq!(h.position(), 11);
        assert_eq!(h.finish(), Ok(hex(b"hello world")));
    }

    #[test]
    fn no_block_gives_the_hash_of_the_empty_file() {
        assert_eq!(ContentHash::new().finish(), Ok(hex(b"")));
    }

    #[test]
    fn empty_blocks_do_not_move_the_position() {
        let mut h = ContentHash::new();
        h.feed(0, b"");
        h.feed(0, b"ab");
        h.feed(2, b"");
        assert_eq!(h.finish(), Ok(hex(b"ab")));
    }

    #[test]
    fn a_block_not_at_offset_zero_gives_no_hash() {
        // A resumed transfer.
        let mut h = ContentHash::new();
        h.feed(4096, b"tail");
        assert_eq!(h.finish(), Err(Omitted::NonContiguous));
        assert!(!h.is_live());
    }

    #[test]
    fn attack_out_of_order_blocks_yield_no_hash() {
        // The same bytes in another order must not produce the hash of
        // the file, nor any hash at all.
        let mut h = ContentHash::new();
        h.feed(0, b"aaaa");
        h.feed(8, b"cccc");
        h.feed(4, b"bbbb");
        assert_eq!(h.finish(), Err(Omitted::NonContiguous));
    }

    #[test]
    fn gap_and_overlap_give_no_hash() {
        let mut gap = ContentHash::new();
        gap.feed(0, b"aaaa");
        gap.feed(5, b"b");
        assert_eq!(gap.finish(), Err(Omitted::NonContiguous));

        let mut overlap = ContentHash::new();
        overlap.feed(0, b"aaaa");
        overlap.feed(2, b"bb");
        assert_eq!(overlap.finish(), Err(Omitted::NonContiguous));
    }

    #[test]
    fn nothing_revives_an_abandoned_hash() {
        let mut h = ContentHash::new();
        h.feed(1, b"x");
        // Blocks that would have been in order from the start.
        h.feed(0, b"a");
        h.feed(1, b"b");
        assert_eq!(h.finish(), Err(Omitted::NonContiguous));
    }

    #[test]
    fn the_first_reason_is_kept() {
        let mut h = ContentHash::new();
        h.abandon(Omitted::Append);
        h.abandon(Omitted::FailedWrite);
        h.feed(9, b"x");
        assert_eq!(h.finish(), Err(Omitted::Append));
    }

    #[test]
    fn each_reason_has_a_distinct_code() {
        let mut codes: Vec<&str> = Omitted::ALL.iter().map(|o| o.code()).collect();
        assert_eq!(
            codes,
            [
                "non_contiguous",
                "no_eof",
                "failed_write",
                "append",
                "not_closed"
            ]
        );
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), Omitted::ALL.len());
    }

    proptest! {
        /// Whatever the cutting into blocks, feeding a file in order
        /// gives the BLAKE3 of the file.
        #[test]
        fn in_order_feed_is_the_hash_of_the_file(
            file in proptest::collection::vec(any::<u8>(), 0..4096),
            cuts in proptest::collection::vec(1usize..512, 0..32),
        ) {
            let mut h = ContentHash::new();
            let mut offset = 0usize;
            let mut cuts = cuts.into_iter();
            while offset < file.len() {
                let len = cuts.next().unwrap_or(file.len()).min(file.len() - offset);
                h.feed(offset as u64, &file[offset..offset + len]);
                offset += len;
            }
            prop_assert_eq!(h.finish(), Ok(hex(&file)));
        }

        /// Whatever the blocks, a hash that is written is the BLAKE3 of
        /// the contiguous bytes from offset zero; otherwise it is absent.
        #[test]
        fn a_written_hash_is_never_wrong(
            blocks in proptest::collection::vec(
                (0u64..64, proptest::collection::vec(any::<u8>(), 0..16)),
                0..24,
            ),
        ) {
            let mut h = ContentHash::new();
            let mut expected: Vec<u8> = Vec::new();
            let mut in_order = true;
            for (offset, data) in &blocks {
                if in_order {
                    if *offset == expected.len() as u64 {
                        expected.extend_from_slice(data);
                    } else {
                        in_order = false;
                    }
                }
                h.feed(*offset, data);
            }
            match h.finish() {
                Ok(written) => {
                    prop_assert!(in_order);
                    prop_assert_eq!(written, hex(&expected));
                }
                Err(reason) => {
                    prop_assert!(!in_order);
                    prop_assert_eq!(reason, Omitted::NonContiguous);
                }
            }
        }
    }
}
