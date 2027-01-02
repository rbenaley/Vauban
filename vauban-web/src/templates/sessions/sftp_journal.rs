//! Journal page of an SFTP session.
//!
//! The view carries the rows of one page of the journal. Every string
//! comes from evidence written during the session and is shown as
//! text: the template uses no `safe` filter.

use askama::Template;

use crate::services::sftp_journal::{Integrity, Journal, JournalEntry, page_of};
use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};
#[allow(unused_imports)]
use crate::utils::filters;

/// What the journal page shows.
#[derive(Debug, Clone)]
pub struct SftpJournalView {
    pub session_uuid: String,
    pub username: String,
    pub asset_name: String,
    pub asset_hostname: String,
    pub integrity: Integrity,
    /// Format name of the header, when the journal has one.
    pub format: Option<String>,
    /// The journal does not end with a complete line.
    pub cut_short: bool,
    /// Lines of the file, header included: the count its seal gives.
    pub file_lines: usize,
    /// Lines after the header.
    pub total: usize,
    pub entries: Vec<JournalEntry>,
    pub page: usize,
    pub pages: usize,
    pub detail_url: String,
    pub download_url: String,
    pub journal_url: String,
}

impl SftpJournalView {
    pub fn new(
        session_uuid: uuid::Uuid,
        username: String,
        asset_name: String,
        asset_hostname: String,
        integrity: Integrity,
        journal: Journal,
        page: usize,
    ) -> Self {
        let (slice, page, pages) = page_of(&journal.entries, page);
        let entries = slice.to_vec();
        let file_lines = journal.entries.len() + usize::from(journal.header.is_some());
        Self {
            session_uuid: session_uuid.to_string(),
            username,
            asset_name,
            asset_hostname,
            integrity,
            format: journal.header.map(|h| h.format),
            cut_short: !journal.ends_cleanly,
            file_lines,
            total: journal.entries.len(),
            entries,
            page,
            pages,
            detail_url: format!("/sessions/recordings/{session_uuid}"),
            download_url: format!("/sessions/recordings/{session_uuid}/download"),
            journal_url: format!("/sessions/recordings/{session_uuid}/journal"),
        }
    }

    pub fn has_prev(&self) -> bool {
        self.page > 1
    }

    pub fn has_next(&self) -> bool {
        self.page < self.pages
    }

    pub fn prev_page(&self) -> usize {
        self.page.saturating_sub(1).max(1)
    }

    pub fn next_page(&self) -> usize {
        (self.page + 1).min(self.pages)
    }
}

/// Full journal page.
#[derive(Template)]
#[template(path = "sessions/sftp_journal.html")]
pub struct SftpJournalTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<UserContext>,
    pub view: SftpJournalView,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::sftp_journal::{PAGE_SIZE, parse};
    use crate::templates::base::BaseTemplate;

    const HEADER: &str = r#"{"format":"sftp-jsonl-v1","session_id":"5b0f2a3c-1111-4222-8333-444455556666","started":"2026-11-29T10:05:01.000000Z"}"#;

    fn render(journal_text: &str, seal: Option<&str>, page: usize) -> String {
        let journal = parse(journal_text.as_bytes());
        let digest = blake3::hash(journal_text.as_bytes()).to_hex();
        let integrity = match seal {
            None => Integrity::NotSealed,
            Some(seal) if digest.as_str() == seal => Integrity::Verified,
            Some(_) => Integrity::Altered,
        };
        let view = SftpJournalView::new(
            uuid::Uuid::nil(),
            "alice".to_string(),
            "files-01".to_string(),
            "files-01.contoso.com".to_string(),
            integrity,
            journal,
            page,
        );
        let (title, user, vauban, messages, language_code, sidebar_content, header_user) =
            BaseTemplate::new("SFTP Journal".to_string(), None, chrono_tz::Tz::UTC).into_fields();
        SftpJournalTemplate {
            title,
            user,
            vauban,
            messages,
            language_code,
            sidebar_content,
            header_user,
            view,
        }
        .render()
        .unwrap()
    }

    fn line(packet: &str, path: &str, status: &str) -> String {
        serde_json::json!({
            "ts": "2026-11-29T10:05:02.250000Z",
            "ch": 0,
            "packet": packet,
            "path": path,
            "status": status,
        })
        .to_string()
    }

    /// The page counts the lines of the file, header included: the
    /// same number as in the seal of the journal.
    #[test]
    fn the_line_count_is_the_one_of_the_seal() {
        let text = format!(
            "{HEADER}\n{}\n{}\n",
            line("SSH_FXP_OPEN", "/data.txt", "SSH_FX_OK"),
            line("SSH_FXP_CLOSE", "/data.txt", "SSH_FX_OK")
        );
        let html = render(&text, None, 1);
        assert!(html.contains("3 lines"), "header and two requests");
        assert!(!html.contains("2 lines"));
        // Without a header, every line is a request.
        let html = render(
            &format!("{}\n", line("SSH_FXP_OPEN", "/a", "SSH_FX_OK")),
            None,
            1,
        );
        assert!(html.contains("1 lines"));
    }

    #[test]
    fn journal_rows_are_rendered_with_local_time() {
        let text = format!(
            "{HEADER}\n{}\n",
            line("SSH_FXP_OPEN", "/data.txt", "SSH_FX_OK")
        );
        let html = render(&text, None, 1);
        assert!(html.contains("SSH_FXP_OPEN"));
        assert!(html.contains("/data.txt"));
        assert!(html.contains("SSH_FX_OK"));
        assert!(html.contains("2026-11-29 10:05:02 UTC"));
        assert!(html.contains("sftp-jsonl-v1"));
        assert!(html.contains("files-01.contoso.com"));
    }

    #[test]
    fn attack_path_with_markup_is_rendered_as_text() {
        let hostile = r#"/<script>alert(1)</script><img src=x onerror=alert(2)>"#;
        let text = format!(
            "{HEADER}\n{}\n{}\n",
            line("SSH_FXP_OPEN", hostile, "SSH_FX_OK"),
            line("<b>PKT</b>", "/a", "<i>st</i>"),
        );
        let html = render(&text, None, 1);
        assert!(!html.contains("<script>alert(1)"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<b>PKT</b>"));
        assert!(!html.contains("<i>st</i>"));
        assert!(html.contains("&#60;script&#62;alert(1)"));
    }

    #[test]
    fn attack_markup_in_an_unreadable_line_and_in_a_field_name_is_text() {
        let text = format!(
            "{HEADER}\n<svg onload=alert(1)>\n{}\n",
            r#"{"packet":"SSH_FXP_STAT","<u>k</u>":"<s>v</s>"}"#
        );
        let html = render(&text, None, 1);
        assert!(!html.contains("<svg onload"));
        assert!(!html.contains("<u>k</u>"));
        assert!(!html.contains("<s>v</s>"));
        assert!(html.contains("UNREADABLE LINE"));
    }

    #[test]
    fn integrity_banner_follows_the_seal() {
        let text = format!("{HEADER}\n{}\n", line("SSH_FXP_STAT", "/a", "SSH_FX_OK"));
        let seal = blake3::hash(text.as_bytes()).to_hex().to_string();
        assert!(render(&text, Some(&seal), 1).contains("Verified: the files are what was sealed"));
        let other = "0".repeat(64);
        assert!(render(&text, Some(&other), 1).contains("changed after it was sealed"));
        assert!(render(&text, None, 1).contains("no digest was kept"));
    }

    #[test]
    fn pages_are_linked_and_bounded() {
        let mut text = format!("{HEADER}\n");
        for n in 0..PAGE_SIZE + 3 {
            text.push_str(&line("SSH_FXP_STAT", &format!("/f{n}"), "SSH_FX_OK"));
            text.push('\n');
        }
        let first = render(&text, None, 1);
        assert!(first.contains("/journal?page=2"));
        assert!(first.contains("/f0<") || first.contains("/f0 ") || first.contains("/f0\n"));
        assert!(!first.contains(&format!("/f{}", PAGE_SIZE + 1)));
        let second = render(&text, None, 2);
        assert!(second.contains(&format!("/f{}", PAGE_SIZE + 1)));
        assert!(second.contains("/journal?page=1"));
        // A page past the end shows the last one.
        let far = render(&text, None, 50);
        assert!(far.contains(&format!("/f{}", PAGE_SIZE + 2)));
    }

    #[test]
    fn journal_cut_short_and_empty_journal_say_so() {
        let cut = format!("{HEADER}\n{{\"packet\":\"SSH_FX");
        assert!(render(&cut, None, 1).contains("does not end with a complete line"));
        assert!(render("", None, 1).contains("No request was recorded"));
    }
}
