//! The motive an operator gives before watching a session.
//!
//! The motive is written to the WORM journal next to the operator's
//! identity. It is free text typed by a human, so it is bounded and
//! stripped of anything that could forge a log line or reorder what a
//! reader sees.

/// Shortest accepted motive, in characters, once trimmed.
pub const REASON_MIN_CHARS: usize = 5;
/// Longest accepted motive, in characters, once trimmed.
pub const REASON_MAX_CHARS: usize = 500;

/// Why a motive was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonError {
    /// Fewer than [`REASON_MIN_CHARS`] characters.
    TooShort,
    /// More than [`REASON_MAX_CHARS`] characters.
    TooLong,
    /// A control, line-separator or text-direction character.
    ForbiddenCharacter,
}

impl ReasonError {
    /// Message shown next to the form field.
    pub const fn message(self) -> &'static str {
        match self {
            ReasonError::TooShort => "The reason must be at least 5 characters long.",
            ReasonError::TooLong => "The reason must be at most 500 characters long.",
            ReasonError::ForbiddenCharacter => "The reason must be a single line of plain text.",
        }
    }
}

/// Characters that change how a line is displayed without being seen:
/// line and paragraph separators, zero-width characters, and the
/// directional controls used to make a text read differently from what
/// it stores.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{2028}' | '\u{2029}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}' | '\u{061c}' | '\u{feff}'
    )
}

/// Validate a motive and return it trimmed.
pub fn validate_reason(raw: &str) -> Result<String, ReasonError> {
    let trimmed = raw.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(ReasonError::ForbiddenCharacter);
    }
    let chars = trimmed.chars().count();
    if chars < REASON_MIN_CHARS {
        return Err(ReasonError::TooShort);
    }
    if chars > REASON_MAX_CHARS {
        return Err(ReasonError::TooLong);
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn reason_is_trimmed() {
        assert_eq!(
            validate_reason("  Incident INC-4821  ").unwrap(),
            "Incident INC-4821"
        );
    }

    #[test]
    fn limit_reason_length_bounds_are_inclusive() {
        assert_eq!(REASON_MIN_CHARS, 5);
        assert_eq!(REASON_MAX_CHARS, 500);
        assert_eq!(validate_reason("abcd"), Err(ReasonError::TooShort));
        assert!(validate_reason("abcde").is_ok());
        assert!(validate_reason(&"x".repeat(500)).is_ok());
        assert_eq!(validate_reason(&"x".repeat(501)), Err(ReasonError::TooLong));
    }

    #[test]
    fn reason_length_counts_characters_not_bytes() {
        // 500 three-byte characters: 1500 bytes, still accepted.
        assert!(validate_reason(&"\u{4e16}".repeat(500)).is_ok());
    }

    #[test]
    fn reason_of_spaces_only_is_rejected() {
        assert_eq!(validate_reason("          "), Err(ReasonError::TooShort));
        assert_eq!(validate_reason(""), Err(ReasonError::TooShort));
    }

    #[test]
    fn attack_reason_with_a_line_break_is_rejected() {
        for forged in [
            "audit\nSessionObservationStopped forged",
            "audit\rforged line",
            "tab\tseparated value",
            "nul\0inside the text",
            "escape \u{1b}[2J sequence",
            "c1 control \u{85} next line",
            "line separator \u{2028} here",
            "paragraph separator \u{2029} here",
        ] {
            assert_eq!(
                validate_reason(forged),
                Err(ReasonError::ForbiddenCharacter),
                "{forged:?}"
            );
        }
    }

    #[test]
    fn attack_reason_with_text_direction_controls_is_rejected() {
        for forged in [
            "routine \u{202e}tnedicni",
            "routine \u{2066}check\u{2069}",
            "routine \u{200f}check",
            "\u{feff}routine check",
            "routine \u{061c}check",
            "rou\u{200b}tine check",
            "rou\u{200d}tine check",
            "rou\u{2060}tine check",
        ] {
            assert_eq!(
                validate_reason(forged),
                Err(ReasonError::ForbiddenCharacter),
                "{forged:?}"
            );
        }
    }

    proptest! {
        /// An accepted motive is bounded, trimmed and single-line.
        #[test]
        fn prop_accepted_reason_is_bounded_and_single_line(raw in "\\PC{0,600}|[\\x00-\\x7f]{0,40}") {
            if let Ok(reason) = validate_reason(&raw) {
                let chars = reason.chars().count();
                prop_assert!((REASON_MIN_CHARS..=REASON_MAX_CHARS).contains(&chars));
                prop_assert_eq!(reason.trim(), reason.as_str());
                prop_assert!(!reason.chars().any(char::is_control));
                prop_assert!(!reason.chars().any(is_invisible_format));
            }
        }
    }
}
