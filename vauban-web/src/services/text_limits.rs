//! The longest texts a form or the API may store, and the sentence that
//! refuses a longer one. Counted in characters, on the text as it is stored:
//! escaping makes `&` five characters, and the column counts those.

/// Names of rules, groups, assets and API keys.
pub const NAME_MAX: usize = 100;
/// User names, first names, last names.
pub const PERSON_MAX: usize = 150;
/// E-mail addresses, host names, names of vault secrets.
pub const LONG_NAME_MAX: usize = 255;
/// Descriptions. Longer, a rule would not fit in an IPC message: no list
/// could show it.
pub const DESCRIPTION_MAX: usize = 2000;
/// Why access is asked for, granted or refused.
pub const JUSTIFICATION_MAX: usize = 1000;

/// Why `stored` is refused; `None` when it fits.
#[must_use]
pub fn too_long(label: &str, stored: &str, max: usize) -> Option<String> {
    (stored.chars().count() > max).then(|| format!("{label} must be at most {max} characters"))
}

/// [`too_long`], but for the text that is there already: an older version
/// may have let a longer one in, and the rest can still be edited.
#[must_use]
pub fn grown_too_long(
    label: &str,
    stored: Option<&str>,
    held: Option<&str>,
    max: usize,
) -> Option<String> {
    stored
        .filter(|_| stored != held)
        .and_then(|text| too_long(label, text, max))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_text_held_already_may_stay_and_no_other() {
        let long = "x".repeat(11);
        assert_eq!(grown_too_long("N", Some(&long), Some(&long), 10), None);
        assert_eq!(grown_too_long("N", None, Some(&long), 10), None);
        assert_eq!(
            grown_too_long("N", Some(&long), None, 10).as_deref(),
            Some("N must be at most 10 characters")
        );
    }

    proptest! {
        /// Characters, not bytes, as PostgreSQL counts them.
        #[test]
        fn prop_exactly_the_longer_texts_are_refused(text in "\\PC{0,30}", max in 0usize..30) {
            prop_assert_eq!(too_long("N", &text, max).is_some(), text.chars().count() > max);
        }
    }
}
