//! The digests of a recording, as vauban-audit gives them to vauban-web.

use crate::messages::SealedFile;

/// The file that describes the others, sealed with them.
pub const MANIFEST: &str = "meta.json";

/// The most files one message carries. A longer list is sent in several.
pub const FILES_PER_MESSAGE: usize = 1000;

/// Whether every file of a recording is well described, and once.
#[must_use]
pub fn are_well_formed(files: &[SealedFile]) -> bool {
    let mut seen = std::collections::HashSet::new();
    files
        .iter()
        .all(|f| is_well_formed(f) && seen.insert(f.name.as_str()))
}

/// Whether a file is named as the ones of a recording are (`session.cast`,
/// `001.mp4`, `channels/001.pcap.gz`) and has a BLAKE3 digest. The names come
/// from a proxy, and end in a path.
#[must_use]
pub fn is_well_formed(file: &SealedFile) -> bool {
    let named = file.name.len() <= 128
        && file.name.split('/').count() <= 2
        && file.name.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        });
    named && is_digest(&file.blake3)
}

fn is_digest(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> SealedFile {
        SealedFile {
            name: name.to_string(),
            blake3: "ab".repeat(32),
        }
    }

    #[test]
    fn attack_a_name_that_leaves_the_folder_is_rejected() {
        for good in [
            "session.cast",
            "001.mp4",
            "1000.mp4",
            "channels/001.pcap.gz",
            "session.sftp.jsonl",
            MANIFEST,
        ] {
            assert!(is_well_formed(&file(good)), "{good}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../meta.json",
            "channels/../x",
            "a/b/c",
            ".hidden",
            "a b",
            "a\\b",
            "a\0",
            "channels/",
        ] {
            assert!(!is_well_formed(&file(bad)), "{bad:?}");
        }
        for digest in [
            "",
            "AB",
            &"AB".repeat(32),
            &"zz".repeat(32),
            &"ab".repeat(33),
        ] {
            let mut sealed = file("session.cast");
            sealed.blake3 = digest.to_string();
            assert!(!is_well_formed(&sealed), "{digest}");
        }
    }

    /// SECURITY: a proxy names one file twice, with two digests.
    #[test]
    fn attack_a_file_described_twice_is_rejected() {
        let (first, second) = (file("001.mp4"), file("002.mp4"));
        assert!(are_well_formed(&[first.clone(), second]));
        let mut again = first.clone();
        again.blake3 = "cd".repeat(32);
        assert!(!are_well_formed(&[first, again]));
        assert!(!are_well_formed(&[file("../x")]));
    }
}
