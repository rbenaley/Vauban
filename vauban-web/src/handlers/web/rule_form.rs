//! What the forms of the three kinds of rules (access, MCP, secrets) share:
//! their dates, their texts, and what was typed, given back after a refusal.

use super::access_rules::{parse_datetime, to_rfc3339_opt};
use super::{HashMap, sanitize, sanitize_opt};
use crate::services::text_limits::{DESCRIPTION_MAX, NAME_MAX, grown_too_long, too_long};
use shared::rule_validity::{RuleState, refusal_in};

/// A date of a form: a blank field is no date, a filled one that cannot be
/// read (an hour the clock change skips, for example) is an error, never
/// "no end".
pub(crate) fn read_datetime(
    label: &str,
    s: &Option<String>,
    tz: chrono_tz::Tz,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    let s = s.as_deref().map(str::trim).filter(|v| !v.is_empty());
    let Some(s) = s else {
        return Ok(None);
    };
    parse_datetime(&Some(s.to_string()), tz)
        .map(Some)
        .ok_or_else(|| {
            format!(
                "{label} is not a date and time that exists in your time zone. Nothing was saved."
            )
        })
}

/// "Valid from" and "Valid until" as they are sent, or why one is refused.
pub(crate) fn validity_from_form(
    from: &Option<String>,
    until: &Option<String>,
    tz: chrono_tz::Tz,
) -> Result<(Option<String>, Option<String>), String> {
    Ok((
        to_rfc3339_opt(&read_datetime("Valid from", from, tz)?),
        to_rfc3339_opt(&read_datetime("Valid until", until, tz)?),
    ))
}

/// The state of a rule whose dates came as text. One that cannot be read
/// counts as absent: the page shows the field itself beside the state.
pub(crate) fn rule_state(switched_on: bool, from: Option<&str>, until: Option<&str>) -> RuleState {
    let read = |s: Option<&str>| {
        s.and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc))
    };
    RuleState::of(
        switched_on,
        read(from).as_ref(),
        read(until).as_ref(),
        &chrono::Utc::now(),
    )
}

/// Whether the status filter of a list keeps a rule in this state.
pub(crate) fn state_wanted(filter: Option<&str>, state: RuleState) -> bool {
    filter.is_none_or(|wanted| wanted.eq_ignore_ascii_case(state.label()))
}

/// The name and description of a rule as they are stored, or why one of them
/// is refused. `held`: those the edited rule has already.
pub(crate) fn rule_texts(
    name: &str,
    description: Option<String>,
    held: Option<(&str, Option<&str>)>,
) -> Result<(String, Option<String>), String> {
    let held = held.and_then(|(_, description)| description);
    named_texts(("Rule name", NAME_MAX), name, description, held)
}

/// A name, with what it is called and its longest length, and a description,
/// as they are stored: cleaned first, then counted.
pub(crate) fn named_texts(
    (label, max): (&str, usize),
    name: &str,
    description: Option<String>,
    held_description: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let name = sanitize(name.trim());
    if name.trim().is_empty() {
        return Err(format!("{label} is required"));
    }
    let description = sanitize_opt(description.filter(|s| !s.trim().is_empty()));
    let refusal = too_long(label, &name, max).or_else(|| {
        grown_too_long(
            "Description",
            description.as_deref(),
            held_description,
            DESCRIPTION_MAX,
        )
    });
    refusal.map_or(Ok((name, description)), Err)
}

/// The sentence of a refusal by vauban-access that the user can act on.
pub(crate) fn refused_by_access(error: &crate::error::AppError) -> Option<&'static str> {
    match error {
        crate::error::AppError::Ipc(said) => refusal_in(said),
        _ => None,
    }
}

/// Longest address a draft makes: proxies refuse a request line over 8 KiB.
const DRAFT_MAX: usize = 6000;

/// The address of `page` with what was typed, so that a refused form comes
/// back filled. Never the anti-forgery token, nor the version read: the page
/// shows the rule as it is now. A field too long to travel is left out.
pub(crate) fn draft(page: &str, typed: &[u8]) -> String {
    let mut out = format!("{page}?draft=1");
    for (key, value) in url::form_urlencoded::parse(typed) {
        if matches!(key.as_ref(), "csrf_token" | "version" | "draft") {
            continue;
        }
        let pair = url::form_urlencoded::Serializer::new(String::new())
            .append_pair(&key, &value)
            .finish();
        if out.len() + pair.len() < DRAFT_MAX {
            out.push('&');
            out.push_str(&pair);
        }
    }
    out
}

/// [`draft`] of a form that was read into a structure.
pub(crate) fn draft_of(page: &str, form: &impl serde::Serialize) -> String {
    let fields = serde_json::to_value(form).unwrap_or_default();
    let mut typed = url::form_urlencoded::Serializer::new(String::new());
    for (field, value) in fields.as_object().into_iter().flatten() {
        match value {
            serde_json::Value::Null => {}
            serde_json::Value::String(text) => drop(typed.append_pair(field, text)),
            other => drop(typed.append_pair(field, &other.to_string())),
        }
    }
    draft(page, typed.finish().as_bytes())
}

/// What [`draft`] put in an address.
pub(crate) struct Draft(HashMap<String, String>);

impl Draft {
    /// `None`: the page was opened, not sent back.
    pub(crate) fn read(mut query: HashMap<String, String>) -> Option<Self> {
        query.remove("draft").map(|_| Self(query))
    }

    pub(crate) fn text(&self, field: &str) -> String {
        self.0.get(field).cloned().unwrap_or_default()
    }

    /// A box that is not sent was not ticked.
    pub(crate) fn ticked(&self, field: &str) -> bool {
        self.0.contains_key(field)
    }

    pub(crate) fn number(&self, field: &str) -> Option<i32> {
        self.0.get(field).and_then(|v| v.trim().parse().ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn back(address: &str) -> HashMap<String, String> {
        let (_, query) = address.split_once('?').unwrap_or_default();
        url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect()
    }

    #[test]
    fn a_draft_never_carries_the_token_nor_the_version() {
        let address = draft(
            "/p",
            b"csrf_token=secret&version=v1&name=a%26b&allowed_ssh=true",
        );
        assert!(!address.contains("secret") && !address.contains("v1"));
        let draft = Draft::read(back(&address)).expect("a draft");
        assert_eq!(draft.text("name"), "a&b");
        assert!(draft.ticked("allowed_ssh") && !draft.ticked("allowed_rdp"));
        assert!(Draft::read(back("/p?name=x")).is_none());
    }

    #[test]
    fn a_field_too_long_to_travel_is_left_out_and_the_others_stay() {
        let typed = format!("description={}&name=kept", "%26".repeat(4000));
        let address = draft("/p", typed.as_bytes());
        assert!(address.len() < DRAFT_MAX);
        assert_eq!(back(&address).get("name").map(String::as_str), Some("kept"));
    }

    #[test]
    fn a_name_is_counted_as_it_is_stored() {
        let kept = rule_texts(&"x".repeat(NAME_MAX), None, None);
        assert_eq!(kept, Ok(("x".repeat(NAME_MAX), None)));
        let said = rule_texts(&"&".repeat(NAME_MAX / 2), None, None).unwrap_err();
        assert_eq!(said, "Rule name must be at most 100 characters");
        for blank in ["", "  ", "<b></b>"] {
            assert!(rule_texts(blank, None, None).is_err(), "{blank:?}");
        }
    }

    #[test]
    fn a_long_description_may_stay_but_not_come() {
        let long = "d".repeat(DESCRIPTION_MAX + 1);
        let held = Some(("n", Some(long.as_str())));
        assert!(rule_texts("n", Some(long.clone()), held).is_ok());
        assert!(rule_texts("n", Some(long.clone()), None).is_err());
    }

    #[test]
    fn the_filter_reads_the_state_shown() {
        for state in [RuleState::Active, RuleState::Scheduled, RuleState::Expired] {
            assert!(state_wanted(None, state));
            assert!(state_wanted(Some(&state.label().to_lowercase()), state));
            assert!(!state_wanted(Some("inactive"), state));
        }
    }

    proptest! {
        /// Whatever was typed comes back as it was, and never leaves `page`.
        #[test]
        fn prop_a_draft_gives_back_what_was_typed(name in "\\PC{0,60}", date in "\\PC{0,20}") {
            let typed = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("name", &name)
                .append_pair("valid_from", &date)
                .finish();
            let address = draft("/assets/access/new", typed.as_bytes());
            prop_assert!(address.starts_with("/assets/access/new?draft=1"));
            prop_assert!(!address.contains(['\r', '\n', '#', ' ']));
            let draft = Draft::read(back(&address)).expect("a draft");
            prop_assert_eq!(draft.text("name"), name);
            prop_assert_eq!(draft.text("valid_from"), date);
        }

        /// A date that is typed is read or refused, never dropped.
        #[test]
        fn prop_a_typed_date_is_never_dropped(typed in "\\PC{0,20}") {
            let read = read_datetime("d", &Some(typed.clone()), chrono_tz::Europe::Paris);
            if let Ok(None) = read {
                prop_assert!(typed.trim().is_empty());
            }
        }
    }
}
