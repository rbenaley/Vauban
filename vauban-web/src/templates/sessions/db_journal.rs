//! Journal page of a SQL connection.
//!
//! The view carries the rows of one page of the journal. Every string
//! comes from evidence written during the connection and is shown as
//! text: the template uses no `safe` filter.

use askama::Template;

use crate::services::db_journal::{Filter, Integrity, SqlEntry, SqlJournal, page_of};
use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};
#[allow(unused_imports)]
use crate::utils::filters;

/// What the journal page shows.
#[derive(Debug, Clone)]
pub struct DbJournalView {
    pub session_uuid: String,
    /// `MySQL` or `PostgreSQL`.
    pub engine_label: &'static str,
    pub username: String,
    pub asset_name: String,
    pub asset_hostname: String,
    pub integrity: Integrity,
    /// Format name of the header, when the journal has one.
    pub format: Option<String>,
    pub route: Option<String>,
    pub role: Option<String>,
    pub database: Option<String>,
    /// The journal does not end with a complete line.
    pub cut_short: bool,
    /// Lines of the file, header included: the count its seal gives.
    pub file_lines: usize,
    /// Lines after the header, before the filter.
    pub total: usize,
    /// Lines the filter keeps.
    pub matching: usize,
    pub entries: Vec<SqlEntry>,
    pub page: usize,
    pub pages: usize,
    pub only: &'static str,
    pub search: String,
    pub filtered: bool,
    pub detail_url: String,
    pub download_url: String,
    pub journal_url: String,
}

impl DbJournalView {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_uuid: uuid::Uuid,
        engine_label: &'static str,
        username: String,
        asset_name: String,
        asset_hostname: String,
        integrity: Integrity,
        journal: SqlJournal,
        filter: Filter,
        page: usize,
    ) -> Self {
        let total = journal.entries.len();
        let header = journal.header;
        let file_lines = total + usize::from(header.is_some());
        let kept = filter.apply(journal.entries);
        let (slice, page, pages) = page_of(&kept, page);
        let entries = slice.to_vec();
        Self {
            session_uuid: session_uuid.to_string(),
            engine_label,
            username,
            asset_name,
            asset_hostname,
            integrity,
            format: header.as_ref().map(|h| h.format.clone()),
            route: header.as_ref().and_then(|h| h.route.clone()),
            role: header.as_ref().and_then(|h| h.role.clone()),
            database: header.and_then(|h| h.database),
            cut_short: !journal.ends_cleanly,
            file_lines,
            total,
            matching: kept.len(),
            entries,
            page,
            pages,
            only: filter.only.as_str(),
            filtered: !filter.is_empty(),
            search: filter.search,
            detail_url: format!("/sessions/recordings/{session_uuid}"),
            download_url: format!("/sessions/recordings/{session_uuid}/download"),
            journal_url: format!("/sessions/recordings/{session_uuid}/sql-journal"),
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
#[template(path = "sessions/db_journal.html")]
pub struct DbJournalTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<UserContext>,
    pub view: DbJournalView,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::db_journal::parse;
    use crate::templates::base::BaseTemplate;

    const HEADER: &str = r#"{"format":"postgres-jsonl-v1","engine":"postgres","route":"ssh_tls","role":"app_ro","database":"appdb","started":"2026-12-19T10:05:01.000000Z"}"#;

    fn render(journal_text: &str, seal: Option<&str>, filter: Filter, page: usize) -> String {
        let journal = parse(journal_text.as_bytes());
        let digest = blake3::hash(journal_text.as_bytes()).to_hex();
        let integrity = match seal {
            None => Integrity::NotSealed,
            Some(seal) if digest.as_str() == seal => Integrity::Verified,
            Some(_) => Integrity::Altered,
        };
        let view = DbJournalView::new(
            uuid::Uuid::nil(),
            "PostgreSQL",
            "alice".to_string(),
            "db-01".to_string(),
            "db01.contoso.com".to_string(),
            integrity,
            journal,
            filter,
            page,
        );
        let (title, user, vauban, messages, language_code, sidebar_content, header_user) =
            BaseTemplate::new("SQL Journal".to_string(), None, chrono_tz::Tz::UTC).into_fields();
        DbJournalTemplate {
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
        .expect("render")
    }

    fn journal(lines: &[&str]) -> String {
        let mut text = format!("{HEADER}\n");
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    #[test]
    fn the_page_shows_statements_transactions_and_the_end() {
        let text = journal(&[
            r#"{"seq":1,"ts":"2026-12-19T10:05:02.000000Z","kind":"query","sql":"UPDATE people SET salary = ? WHERE id = ?;","duration_us":900,"status":"ok","rows":1}"#,
            r#"{"seq":2,"ts":"2026-12-19T10:05:03.000000Z","kind":"tx","event":"commit","after_seq":1}"#,
            r#"{"seq":3,"ts":"2026-12-19T10:05:04.000000Z","kind":"query","sql_omitted":"ambiguous","duration_us":5,"status":"error","code":"42601"}"#,
            r#"{"synthetic":true,"kind":"end","ts":"2026-12-19T10:05:09.000000Z","cause":"client_closed","bytes_to_engine":1,"bytes_to_client":2}"#,
        ]);
        let seal = blake3::hash(text.as_bytes()).to_hex().to_string();
        let html = render(&text, Some(&seal), Filter::default(), 1);
        assert!(html.contains("PostgreSQL Journal"));
        assert!(html.contains("Verified: the files are what was sealed"));
        assert!(html.contains("UPDATE people SET salary = ? WHERE id = ?;"));
        assert!(html.contains("commit"));
        assert!(html.contains("Statement not recorded: ambiguous"));
        assert!(html.contains("42601"));
        assert!(html.contains("client_closed"));
        assert!(html.contains("ssh_tls") && html.contains("app_ro") && html.contains("appdb"));
        // The header counts: the same number as in the seal.
        assert!(html.contains("5 lines"));
        assert!(
            html.contains("/sessions/recordings/00000000-0000-0000-0000-000000000000/download")
        );
    }

    /// The journal is evidence a client had a hand in: nothing of it
    /// is markup.
    #[test]
    fn attack_values_of_the_journal_are_escaped() {
        let text = journal(&[
            r#"{"seq":1,"kind":"query","sql":"SELECT \"<img src=x onerror=alert(1)>\" FROM t","status":"ok","statement":"<script>alert(2)</script>"}"#,
            r#"<b>not json</b>"#,
        ]);
        let html = render(&text, None, Filter::default(), 1);
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<script>alert(2)"));
        assert!(!html.contains("<b>not json</b>"));
        assert!(html.contains("&lt;script&gt;") || html.contains("&#60;script&#62;"));
        assert!(html.contains("no digest was kept"));
    }

    #[test]
    fn the_filter_is_shown_and_kept_in_the_page_links() {
        let line = r#"{"seq":1,"kind":"query","sql":"SELECT ? FROM people","status":"error","code":"42P01"}"#;
        let mut lines = vec![line; crate::services::db_journal::PAGE_SIZE + 3];
        lines.push(r#"{"seq":2,"kind":"query","sql":"SELECT ?","status":"ok"}"#);
        let text = journal(&lines);
        let filter = Filter::new(Some("errors"), Some("people"));
        let html = render(&text, None, filter, 1);
        assert!(html.contains("Page 1 of 2"));
        assert!(html.contains("only=errors"));
        assert!(html.contains("q=people"));
        assert!(html.contains("page=2"));
        assert!(html.contains("203 of 204 entries"));
        assert!(html.contains("205 lines"));
        // A search text is data too.
        let filter = Filter::new(None, Some("\"><script>x</script>"));
        let html = render(&text, None, filter, 1);
        assert!(!html.contains("<script>x</script>"));
        assert!(html.contains("No line of this journal matches"));
    }

    #[test]
    fn an_altered_journal_and_a_cut_one_are_told() {
        let text = journal(&[r#"{"seq":1,"kind":"query","sql":"SELECT ?","status":"ok"}"#]);
        let html = render(&text, Some("00"), Filter::default(), 1);
        assert!(html.contains("changed after it was sealed"));
        let cut = text.trim_end().to_string();
        let html = render(&cut, None, Filter::default(), 1);
        assert!(html.contains("does not end with a complete line"));
        let empty = format!("{HEADER}\n");
        let html = render(&empty, None, Filter::default(), 1);
        assert!(html.contains("No statement was recorded in this journal."));
    }
}
