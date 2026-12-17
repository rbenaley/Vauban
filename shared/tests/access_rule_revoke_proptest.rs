//! Property tests for the closing sentences of [`shared::access_rule_revoke`]:
//! an access-rule change and a tool disapproval each read back as
//! themselves, never as the other, whatever the names hold.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use shared::access_rule_revoke::{
    REASON, TOOL_DISAPPROVED, client_message, reason_code, sentence, tool_disapproved_sentence,
    tool_disapproved_wire_reason, wire_reason,
};

proptest! {
    #[test]
    fn each_closing_sentence_reads_back_as_its_own_kind(
        rule in "\\PC{0,40}",
        tool in "\\PC{0,40}",
        asset in "\\PC{0,40}",
    ) {
        let rule_wire = wire_reason(&rule);
        let rule_text = sentence(&rule);
        prop_assert_eq!(client_message(&rule_wire), Some(rule_text.as_str()));
        prop_assert_eq!(reason_code(&rule_wire), Some(REASON));

        let tool_wire = tool_disapproved_wire_reason(&tool, &asset);
        let tool_text = tool_disapproved_sentence(&tool, &asset);
        prop_assert_eq!(client_message(&tool_wire), Some(tool_text.as_str()));
        prop_assert_eq!(reason_code(&tool_wire), Some(TOOL_DISAPPROVED));
        prop_assert_eq!(reason_code(&tool_text), Some(TOOL_DISAPPROVED));
    }

    /// A newline in a name cannot split the wire form or forge a code.
    #[test]
    fn a_newline_in_a_name_never_splits_the_wire_form(
        a in "[a-z\n\r]{0,20}",
        b in "[a-z\n\r]{0,20}",
    ) {
        for wire in [wire_reason(&a), tool_disapproved_wire_reason(&a, &b)] {
            let message = client_message(&wire).expect("sentence");
            prop_assert!(!message.contains('\n') && !message.contains('\r'));
            prop_assert_eq!(wire.matches('\n').count(), 1);
        }
    }

    /// Any other reason is not a closing sentence.
    #[test]
    fn other_reasons_carry_no_sentence(reason in "[a-z_]{1,30}") {
        prop_assume!(reason != REASON && reason != TOOL_DISAPPROVED);
        prop_assert!(client_message(&reason).is_none());
        prop_assert!(reason_code(&reason).is_none());
    }
}
