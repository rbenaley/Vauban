//! Width of a character as the bundled xterm.js lays it out.
//!
//! The owner's terminal is xterm.js 5.5 with its default width
//! provider, `UnicodeV6`: the tables of Markus Kuhn's `wcwidth`, frozen
//! at Unicode 6. An emoji takes one column there, and a combining mark
//! none. The server-side emulator follows a recent Unicode instead, so
//! the two disagree on where the cursor is after such characters.
//!
//! This module is that provider, transcribed. The tables below are the
//! ones in `static/js/vendor/xterm.min.js`; a test reads that file and
//! fails when they differ, so an upgrade of xterm.js cannot silently
//! move the columns.

/// Zero-width ranges of the Basic Multilingual Plane, sorted.
pub const COMBINING_BMP: [(u32, u32); 129] = [
    (0x0300, 0x036F),
    (0x0483, 0x0486),
    (0x0488, 0x0489),
    (0x0591, 0x05BD),
    (0x05BF, 0x05BF),
    (0x05C1, 0x05C2),
    (0x05C4, 0x05C5),
    (0x05C7, 0x05C7),
    (0x0600, 0x0603),
    (0x0610, 0x0615),
    (0x064B, 0x065E),
    (0x0670, 0x0670),
    (0x06D6, 0x06E4),
    (0x06E7, 0x06E8),
    (0x06EA, 0x06ED),
    (0x070F, 0x070F),
    (0x0711, 0x0711),
    (0x0730, 0x074A),
    (0x07A6, 0x07B0),
    (0x07EB, 0x07F3),
    (0x0901, 0x0902),
    (0x093C, 0x093C),
    (0x0941, 0x0948),
    (0x094D, 0x094D),
    (0x0951, 0x0954),
    (0x0962, 0x0963),
    (0x0981, 0x0981),
    (0x09BC, 0x09BC),
    (0x09C1, 0x09C4),
    (0x09CD, 0x09CD),
    (0x09E2, 0x09E3),
    (0x0A01, 0x0A02),
    (0x0A3C, 0x0A3C),
    (0x0A41, 0x0A42),
    (0x0A47, 0x0A48),
    (0x0A4B, 0x0A4D),
    (0x0A70, 0x0A71),
    (0x0A81, 0x0A82),
    (0x0ABC, 0x0ABC),
    (0x0AC1, 0x0AC5),
    (0x0AC7, 0x0AC8),
    (0x0ACD, 0x0ACD),
    (0x0AE2, 0x0AE3),
    (0x0B01, 0x0B01),
    (0x0B3C, 0x0B3C),
    (0x0B3F, 0x0B3F),
    (0x0B41, 0x0B43),
    (0x0B4D, 0x0B4D),
    (0x0B56, 0x0B56),
    (0x0B82, 0x0B82),
    (0x0BC0, 0x0BC0),
    (0x0BCD, 0x0BCD),
    (0x0C3E, 0x0C40),
    (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56),
    (0x0CBC, 0x0CBC),
    (0x0CBF, 0x0CBF),
    (0x0CC6, 0x0CC6),
    (0x0CCC, 0x0CCD),
    (0x0CE2, 0x0CE3),
    (0x0D41, 0x0D43),
    (0x0D4D, 0x0D4D),
    (0x0DCA, 0x0DCA),
    (0x0DD2, 0x0DD4),
    (0x0DD6, 0x0DD6),
    (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A),
    (0x0E47, 0x0E4E),
    (0x0EB1, 0x0EB1),
    (0x0EB4, 0x0EB9),
    (0x0EBB, 0x0EBC),
    (0x0EC8, 0x0ECD),
    (0x0F18, 0x0F19),
    (0x0F35, 0x0F35),
    (0x0F37, 0x0F37),
    (0x0F39, 0x0F39),
    (0x0F71, 0x0F7E),
    (0x0F80, 0x0F84),
    (0x0F86, 0x0F87),
    (0x0F90, 0x0F97),
    (0x0F99, 0x0FBC),
    (0x0FC6, 0x0FC6),
    (0x102D, 0x1030),
    (0x1032, 0x1032),
    (0x1036, 0x1037),
    (0x1039, 0x1039),
    (0x1058, 0x1059),
    (0x1160, 0x11FF),
    (0x135F, 0x135F),
    (0x1712, 0x1714),
    (0x1732, 0x1734),
    (0x1752, 0x1753),
    (0x1772, 0x1773),
    (0x17B4, 0x17B5),
    (0x17B7, 0x17BD),
    (0x17C6, 0x17C6),
    (0x17C9, 0x17D3),
    (0x17DD, 0x17DD),
    (0x180B, 0x180D),
    (0x18A9, 0x18A9),
    (0x1920, 0x1922),
    (0x1927, 0x1928),
    (0x1932, 0x1932),
    (0x1939, 0x193B),
    (0x1A17, 0x1A18),
    (0x1B00, 0x1B03),
    (0x1B34, 0x1B34),
    (0x1B36, 0x1B3A),
    (0x1B3C, 0x1B3C),
    (0x1B42, 0x1B42),
    (0x1B6B, 0x1B73),
    (0x1DC0, 0x1DCA),
    (0x1DFE, 0x1DFF),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2063),
    (0x206A, 0x206F),
    (0x20D0, 0x20EF),
    (0x302A, 0x302F),
    (0x3099, 0x309A),
    (0xA806, 0xA806),
    (0xA80B, 0xA80B),
    (0xA825, 0xA826),
    (0xFB1E, 0xFB1E),
    (0xFE00, 0xFE0F),
    (0xFE20, 0xFE23),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
];

/// Zero-width ranges above U+FFFF, sorted.
pub const COMBINING_HIGH: [(u32, u32); 13] = [
    (0x10A01, 0x10A03),
    (0x10A05, 0x10A06),
    (0x10A0C, 0x10A0F),
    (0x10A38, 0x10A3A),
    (0x10A3F, 0x10A3F),
    (0x1D167, 0x1D169),
    (0x1D173, 0x1D182),
    (0x1D185, 0x1D18B),
    (0x1D1AA, 0x1D1AD),
    (0x1D242, 0x1D244),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
    (0xE0100, 0xE01EF),
];

/// Ranges of the Basic Multilingual Plane that take two columns, sorted.
/// The combining ranges take precedence over them.
pub const WIDE_BMP: [(u32, u32); 9] = [
    (0x1100, 0x115F),
    (0x2329, 0x232A),
    (0x2E80, 0xA4CF),
    (0xAC00, 0xD7A3),
    (0xF900, 0xFAFF),
    (0xFE10, 0xFE19),
    (0xFE30, 0xFE6F),
    (0xFF00, 0xFF60),
    (0xFFE0, 0xFFE6),
];

/// The one narrow character inside [`WIDE_BMP`].
pub const NARROW_EXCEPTION: u32 = 0x303F;

/// Ranges above U+FFFF that take two columns.
pub const WIDE_HIGH: [(u32, u32); 2] = [(0x2_0000, 0x2_FFFD), (0x3_0000, 0x3_FFFD)];

fn in_ranges(code: u32, ranges: &[(u32, u32)]) -> bool {
    ranges
        .binary_search_by(|&(first, last)| {
            if code < first {
                std::cmp::Ordering::Greater
            } else if code > last {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Columns `c` takes in the bundled xterm.js: 0, 1 or 2.
pub fn width(c: char) -> u8 {
    let code = u32::from(c);
    if code < 0x20 || (0x7F..0xA0).contains(&code) {
        return 0;
    }
    if code < 0x7F {
        return 1;
    }
    if code < 0x1_0000 {
        if in_ranges(code, &COMBINING_BMP) {
            0
        } else if code != NARROW_EXCEPTION && in_ranges(code, &WIDE_BMP) {
            2
        } else {
            1
        }
    } else if in_ranges(code, &COMBINING_HIGH) {
        0
    } else if in_ranges(code, &WIDE_HIGH) {
        2
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn width_of_common_characters() {
        for (c, expected) in [
            ('a', 1),
            ('~', 1),
            ('\u{e9}', 1),     // precomposed e acute
            ('\u{301}', 0),    // combining acute
            ('\u{200d}', 0),   // zero width joiner
            ('\u{fe0f}', 0),   // variation selector 16
            ('\u{65e5}', 2),   // CJK ideograph
            ('\u{ac00}', 2),   // Hangul syllable
            ('\u{ff21}', 2),   // fullwidth A
            ('\u{303f}', 1),   // the exception inside the wide range
            ('\u{2705}', 1),   // check mark: wide today, narrow in Unicode 6
            ('\u{1f642}', 1),  // emoji: narrow in Unicode 6
            ('\u{1f1eb}', 1),  // regional indicator
            ('\u{20000}', 2),  // CJK extension B
            ('\u{e0100}', 0),  // variation selector supplement
            ('\u{100000}', 1), // private use, plane 16
            ('\u{fffd}', 1),
        ] {
            assert_eq!(width(c), expected, "U+{:04X}", u32::from(c));
        }
    }

    #[test]
    fn controls_take_no_column() {
        for code in (0..0x20).chain(0x7F..0xA0) {
            assert_eq!(width(char::from_u32(code).unwrap()), 0, "U+{code:04X}");
        }
    }

    #[test]
    fn tables_are_sorted_and_disjoint() {
        for table in [
            &COMBINING_BMP[..],
            &COMBINING_HIGH[..],
            &WIDE_BMP[..],
            &WIDE_HIGH[..],
        ] {
            assert!(table.iter().all(|(first, last)| first <= last));
            assert!(table.windows(2).all(|pair| pair[0].1 < pair[1].0));
        }
    }

    // ----- the transcription is pinned to the bundled file ----------------

    fn bundled() -> String {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("static/js/vendor/xterm.min.js");
        std::fs::read_to_string(path).expect("bundled xterm.js")
    }

    /// Parse `[[a,b],[c,d],...]` starting at `source`.
    fn ranges(source: &str) -> Vec<(u32, u32)> {
        let end = source.find("]]").expect("end of table");
        source[2..end]
            .split("],[")
            .map(|pair| {
                let (first, last) = pair.split_once(',').expect("pair");
                (first.parse().unwrap(), last.parse().unwrap())
            })
            .collect()
    }

    #[test]
    fn combining_tables_are_those_of_the_bundled_xterm() {
        let js = bundled();
        let module = &js[js.find("t.UnicodeV6=void 0").expect("UnicodeV6 provider")..];
        let bmp = &module[module.find("r=[[").expect("BMP table") + 2..];
        assert_eq!(ranges(bmp), COMBINING_BMP);
        let after = &bmp[bmp.find("]]").unwrap()..];
        let high = &after[after.find("n=[[").expect("high table") + 2..];
        assert_eq!(ranges(high), COMBINING_HIGH);
    }

    #[test]
    fn width_rules_are_those_of_the_bundled_xterm() {
        let js = bundled();
        // The table of the Basic Multilingual Plane, as the provider
        // fills it (ends are exclusive there, inclusive here).
        let fill = "o=new Uint8Array(65536),o.fill(1),o[0]=0,o.fill(0,1,32),o.fill(0,127,160),\
o.fill(2,4352,4448),o[9001]=2,o[9002]=2,o.fill(2,11904,42192),o[12351]=1,\
o.fill(2,44032,55204),o.fill(2,63744,64256),o.fill(2,65040,65050),\
o.fill(2,65072,65136),o.fill(2,65280,65377),o.fill(2,65504,65511);";
        assert!(
            js.contains(fill),
            "xterm.js fills its width table differently"
        );
        // Above it: combining, then the two wide planes, else one column.
        let high = "?0:e>=131072&&e<=196605||e>=196608&&e<=262141?2:1}";
        assert!(
            js.contains(high),
            "xterm.js decides high widths differently"
        );
        // And it is the provider in use: nothing loads another one.
        assert!(js.contains("this.version=\"6\""));
        let components = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("static/js/vauban-components.js"),
        )
        .unwrap();
        assert!(!components.contains("activeVersion"));
        assert!(!components.contains("Unicode11Addon"));
    }
}
