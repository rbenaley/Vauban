//! Docs hygiene pins (architecture quick-win QW2 / I-DOC-1..3).
//!
//! - Runbooks must not link stale Recording 1.3.
//! - Superseded banners on n-1 Vault / Privsep / Recording archaeology.
//! - Fictional root mermaid diagram must stay deleted.
//! - The README links the latest revision of every technical document.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use proptest::prelude::*;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn runbooks_do_not_link_recording_architecture_1_3() {
    let runbooks = workspace_root().join("docs/runbooks");
    let mut hits = Vec::new();
    for entry in std::fs::read_dir(&runbooks).expect("runbooks dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let body = std::fs::read_to_string(&path).expect("read");
        if body.contains("Vauban_Recording_Architecture_EN(1.3)") {
            hits.push(path.display().to_string());
        }
    }
    assert!(
        hits.is_empty(),
        "runbooks must not link Recording Architecture 1.3 (I-DOC-1); hits: {hits:?}"
    );
}

#[test]
fn superseded_banners_on_archaeology_docs() {
    let root = workspace_root();
    let cases = [
        (
            "docs/technical/Vauban_Recording_Architecture_EN(1.0).md",
            "1.8",
        ),
        (
            "docs/technical/Vauban_Recording_Architecture_EN(1.4).md",
            "1.8",
        ),
        (
            "docs/technical/Vauban_Privsep_Architecture_EN(1.0).md",
            "1.3",
        ),
        (
            "docs/technical/Vauban_Privsep_Architecture_EN(1.1).md",
            "1.3",
        ),
        (
            "docs/technical/Vauban_Privsep_Architecture_EN(1.2).md",
            "1.3",
        ),
        ("docs/technical/Vauban_IAM_Architecture_EN(1.0).md", "1.1"),
        ("docs/technical/Vauban_IAM_Architecture_EN(1.1).md", "1.2"),
        (
            "docs/technical/Vauban_Privsep_Architecture_EN(1.3).md",
            "1.4",
        ),
        (
            "docs/technical/Vauban_Privsep_Architecture_EN(1.4).md",
            "1.5",
        ),
        (
            "docs/technical/Vauban_AccessGuard_Architecture_EN(1.0).md",
            "1.1",
        ),
        ("docs/technical/Vauban_SFTP_Architecture_EN(1.0).md", "1.1"),
        (
            "docs/technical/Vauban_Recording_Architecture_EN(1.9).md",
            "1.10",
        ),
        ("docs/technical/Vauban_Vault_Architecture_EN(1.0).md", "1.2"),
        ("docs/technical/Vauban_Vault_Architecture_EN(1.1).md", "1.2"),
    ];
    for (rel, latest) in cases {
        let path = root.join(rel);
        let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(
            body.contains("**Superseded.**"),
            "{rel} must carry Superseded banner (I-DOC-2)"
        );
        assert!(
            body.contains(&format!("EN({latest}).md")),
            "{rel} banner must point at EN({latest})"
        );
    }
}

#[test]
fn root_architecture_mermaid_is_deleted() {
    let path = workspace_root().join("docs/technical/Vauban_Architecture_Diagram.mermaid");
    assert!(
        !path.exists(),
        "fictional root mermaid must stay deleted (I-DOC-3): {}",
        path.display()
    );
}

#[test]
fn readme_architecture_table_has_no_adr_links() {
    let readme = std::fs::read_to_string(workspace_root().join("README.md")).expect("README");
    assert!(
        !readme.contains("docs/adr/"),
        "README must not link ADRs from the architecture table"
    );
}

/// Every document the README links under `docs/technical/` exists.
#[test]
fn readme_technical_links_resolve() {
    let root = workspace_root();
    let readme = std::fs::read_to_string(root.join("README.md")).expect("README");
    let mut links = Vec::new();
    let mut rest = readme.as_str();
    while let Some(start) = rest.find("](docs/technical/Vauban_") {
        let after = &rest[start + 2..];
        let end = after.find(".md)").expect("link ends with .md)");
        links.push(after[..end + 3].to_string());
        rest = &after[end..];
    }
    assert!(links.len() >= 10, "README lists the technical documents");
    for link in &links {
        assert!(
            root.join(link).is_file(),
            "README links a missing file: {link}"
        );
    }
}

/// The revision of a document: `(major, minor)`.
type Revision = (u32, u32);

/// Splits `<document>(<major>.<minor>).md` into the document name and
/// its revision. Revisions compare as numbers: 1.10 follows 1.9.
fn parse_revision(file: &str) -> Option<(&str, Revision)> {
    fn number(part: &str) -> Option<u32> {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    }
    let (document, revision) = file.strip_suffix(").md")?.rsplit_once('(')?;
    let (major, minor) = revision.split_once('.')?;
    if document.is_empty() {
        return None;
    }
    Some((document, (number(major)?, number(minor)?)))
}

/// Whether `readme` holds a Markdown link to `file`, with or without
/// an anchor.
fn links_technical_document(readme: &str, file: &str) -> bool {
    let target = format!("](docs/technical/{file}");
    readme
        .match_indices(&target)
        .any(|(start, _)| readme[start + target.len()..].starts_with([')', '#']))
}

/// The revisions of each document among `files`, oldest first. Files
/// without a revision are left out.
fn revisions_by_document(files: &[String]) -> BTreeMap<&str, Vec<&str>> {
    let mut documents: BTreeMap<&str, Vec<(Revision, &str)>> = BTreeMap::new();
    for file in files {
        if let Some((document, revision)) = parse_revision(file) {
            documents
                .entry(document)
                .or_default()
                .push((revision, file));
        }
    }
    documents
        .into_iter()
        .map(|(document, mut revisions)| {
            revisions.sort_unstable();
            (document, revisions.into_iter().map(|(_, f)| f).collect())
        })
        .collect()
}

/// Lists what is wrong between `readme` and the Markdown files of
/// `docs/technical/`: a file without a revision, a document whose
/// latest revision is not linked, a superseded revision still cited.
fn readme_revision_problems(readme: &str, files: &[String]) -> Vec<String> {
    let mut problems: Vec<String> = files
        .iter()
        .filter(|file| parse_revision(file).is_none())
        .map(|file| format!("{file}: expected a name of the form <document>(<major>.<minor>).md"))
        .collect();
    for revisions in revisions_by_document(files).values() {
        let Some((latest, superseded)) = revisions.split_last() else {
            continue;
        };
        if !links_technical_document(readme, latest) {
            problems.push(format!("README must link docs/technical/{latest}"));
        }
        for old in superseded {
            if readme.contains(old) {
                problems.push(format!(
                    "README cites superseded {old}; the latest revision is {latest}"
                ));
            }
        }
    }
    problems
}

/// The names of the Markdown files of `docs/technical/`.
fn technical_documents() -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(workspace_root().join("docs/technical"))
        .expect("docs/technical dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("md"))
        .filter_map(|path| Some(path.file_name()?.to_str()?.to_string()))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "docs/technical holds documents");
    files
}

/// The file name of the latest revision of `document`.
fn latest_revision(document: &str) -> String {
    revisions_by_document(&technical_documents())
        .get(document)
        .and_then(|revisions| revisions.last())
        .map(|file| (*file).to_string())
        .unwrap_or_else(|| panic!("docs/technical has no revision of {document}"))
}

/// What `pkg/latest-doc.sh` prints for `document`; `None` when it
/// refuses.
fn latest_doc_script(document: &str, root: &Path) -> Option<String> {
    let out = Command::new("sh")
        .arg(workspace_root().join("pkg/latest-doc.sh"))
        .arg(document)
        .arg(root)
        .output()
        .expect("run pkg/latest-doc.sh");
    let said = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(out.status.success(), !said.is_empty(), "{document}");
    out.status.success().then(|| said.trim_end().to_string())
}

/// The README links the latest revision of every document of
/// `docs/technical/`, and no superseded one. The revisions are read
/// from the directory, so a new document or a new revision is covered
/// without editing this test.
#[test]
fn readme_links_latest_revision_of_every_technical_document() {
    let readme = std::fs::read_to_string(workspace_root().join("README.md")).expect("README");
    let files = technical_documents();
    let problems = readme_revision_problems(&readme, &files);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

fn files(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_string()).collect()
}

fn link(file: &str) -> String {
    format!("[doc](docs/technical/{file})")
}

#[test]
fn test_parse_revision_accepts_only_versioned_names() {
    let cases = [
        ("Doc_EN(1.0).md", Some(("Doc_EN", (1, 0)))),
        ("Doc_EN(2.11).md", Some(("Doc_EN", (2, 11)))),
        ("Doc_EN.md", None),
        ("Doc_EN(1).md", None),
        ("Doc_EN(1.0.1).md", None),
        ("Doc_EN(+1.0).md", None),
        ("Doc_EN(.1).md", None),
        ("(1.0).md", None),
        ("Doc_EN(1.0).pdf", None),
    ];
    for (file, expected) in cases {
        assert_eq!(parse_revision(file), expected, "{file}");
    }
}

#[test]
fn test_revision_problems_with_latest_links_is_empty() {
    let files = files(&["A_EN(1.9).md", "A_EN(1.10).md", "B_EN(1.0).md"]);
    let readme = format!(
        "{} [b](docs/technical/B_EN(1.0).md#scope)",
        link("A_EN(1.10).md")
    );
    assert!(readme_revision_problems(&readme, &files).is_empty());
}

#[test]
fn test_revision_problems_with_new_revision_reports_it() {
    let files = files(&["A_EN(1.11).md", "A_EN(1.12).md"]);
    let problems = readme_revision_problems(&link("A_EN(1.11).md"), &files);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems[0].contains("must link docs/technical/A_EN(1.12).md"));
    assert!(problems[1].contains("superseded A_EN(1.11).md"));
}

#[test]
fn test_revision_problems_with_one_stale_link_left_reports_it() {
    let files = files(&["A_EN(1.0).md", "A_EN(1.1).md"]);
    let readme = format!("{} {}", link("A_EN(1.1).md"), link("A_EN(1.0).md"));
    let problems = readme_revision_problems(&readme, &files);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("superseded A_EN(1.0).md"));
}

#[test]
fn test_revision_problems_with_unlinked_document_reports_it() {
    let files = files(&["A_EN(1.0).md", "B_EN(1.0).md"]);
    // Naming the file without linking it does not count.
    let readme = format!("{} `docs/technical/B_EN(1.0).md`", link("A_EN(1.0).md"));
    assert_eq!(
        readme_revision_problems(&readme, &files),
        ["README must link docs/technical/B_EN(1.0).md"]
    );
}

#[test]
fn test_revision_problems_with_unversioned_file_reports_it() {
    let problems = readme_revision_problems(&link("notes.md"), &files(&["notes.md"]));
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("notes.md:"));
}

/// The script the `pkg/check-*-docs.sh` lints use finds the same
/// revisions as this file.
#[test]
fn latest_doc_script_agrees_on_every_technical_document() {
    let root = workspace_root();
    for document in revisions_by_document(&technical_documents()).keys() {
        assert_eq!(
            latest_doc_script(document, &root),
            Some(latest_revision(document)),
            "{document}"
        );
    }
}

#[test]
fn test_latest_doc_script_follows_a_new_revision() {
    let dir = tempfile::tempdir().expect("tempdir");
    let technical = dir.path().join("docs/technical");
    std::fs::create_dir_all(&technical).expect("mkdir");
    for file in ["A_EN(1.9).md", "A_EN(1.10).md", "A_EN_B(3.0).md"] {
        std::fs::write(technical.join(file), "").expect("write");
    }
    let cases = [
        (link("A_EN(1.10).md"), Some("A_EN(1.10).md")),
        (
            "[a](docs/technical/A_EN(1.10).md#scope)".to_string(),
            Some("A_EN(1.10).md"),
        ),
        (link("A_EN(1.9).md"), None),
        (
            format!("{} {}", link("A_EN(1.10).md"), link("A_EN(1.9).md")),
            None,
        ),
        ("`docs/technical/A_EN(1.10).md`".to_string(), None),
    ];
    for (readme, expected) in cases {
        std::fs::write(dir.path().join("README.md"), &readme).expect("write");
        assert_eq!(
            latest_doc_script("A_EN", dir.path()).as_deref(),
            expected,
            "{readme}"
        );
    }
    assert_eq!(latest_doc_script("Missing_EN", dir.path()), None);
    assert_eq!(latest_doc_script(".*", dir.path()), None);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Whatever the revisions and their order on disk, only the
    /// numerically greatest one is accepted.
    #[test]
    fn only_the_greatest_revision_is_accepted(
        revisions in prop::collection::btree_set((0u32..4, 0u32..30), 1..8)
            .prop_map(|set| set.into_iter().collect::<Vec<_>>())
            .prop_shuffle(),
    ) {
        let name = |(major, minor): &(u32, u32)| format!("A_EN({major}.{minor}).md");
        let files: Vec<String> = revisions.iter().map(name).collect();
        let latest = revisions.iter().max().expect("at least one revision");
        for revision in &revisions {
            let problems = readme_revision_problems(&link(&name(revision)), &files);
            let expected = if revision == latest { 0 } else { 2 };
            prop_assert_eq!(problems.len(), expected, "{:?}", problems);
        }
    }
}

/// The SFTP documents cite each other at their current revision, and
/// every relative link of the architecture document resolves.
#[test]
fn sftp_documents_are_linked_together() {
    let root = workspace_root();
    let architecture = latest_revision("Vauban_SFTP_Architecture_EN");
    let privsep = latest_revision("Vauban_Privsep_Architecture_EN");
    let recording = latest_revision("Vauban_Recording_Architecture_EN");
    let iam = latest_revision("Vauban_IAM_Architecture_EN");
    let access_guard = latest_revision("Vauban_AccessGuard_Architecture_EN");
    for rel in [
        "docs/runbooks/sftp_mandate_smoke_test.md",
        "docs/adr/011-sftp-mandate.md",
        "docs/user/Vauban_SFTP_User_Guide_EN.md",
        format!("docs/technical/{privsep}").as_str(),
        &format!("docs/technical/{recording}"),
        &format!("docs/technical/{iam}"),
        "config/vauban.conf",
    ] {
        let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        if rel != "docs/user/Vauban_SFTP_User_Guide_EN.md" {
            assert!(
                body.contains(&architecture),
                "{rel} must cite {architecture}"
            );
        }
    }
    let dir = root.join("docs/technical");
    let body = std::fs::read_to_string(dir.join(&architecture)).expect("architecture");
    for target in [
        privsep.as_str(),
        &recording,
        &iam,
        &access_guard,
        "../adr/011-sftp-mandate.md",
        "../runbooks/sftp_mandate_smoke_test.md",
        "../user/Vauban_SFTP_User_Guide_EN.md",
    ] {
        assert!(
            body.contains(&format!("]({target})")),
            "architecture links {target}"
        );
        assert!(dir.join(target).is_file(), "missing link target {target}");
    }
}

/// Every test the SFTP architecture document names exists in the
/// workspace: a security statement points at a real attack test.
#[test]
fn sftp_architecture_names_only_existing_tests() {
    fn collect(dir: &Path, out: &mut String) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Ok(body) = std::fs::read_to_string(&path)
            {
                out.push_str(&body);
            }
        }
    }
    let root = workspace_root();
    let mut sources = String::new();
    for krate in [
        "shared",
        "vauban-access",
        "vauban-proxy-ssh",
        "vauban-supervisor",
        "vauban-web",
        "vauban-web-evidence",
    ] {
        collect(&root.join(krate).join("src"), &mut sources);
        collect(&root.join(krate).join("tests"), &mut sources);
    }
    let mut checked = 0;
    let architecture = format!(
        "docs/technical/{}",
        latest_revision("Vauban_SFTP_Architecture_EN")
    );
    for rel in [architecture.as_str(), "docs/adr/011-sftp-mandate.md"] {
        let body = std::fs::read_to_string(root.join(rel)).expect("document");
        for token in body.split('`') {
            let is_test_name = (token.starts_with("attack_")
                || token.starts_with("forged_")
                || token.contains("_is_refused")
                || token.contains("_is_rejected"))
                && token
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            if is_test_name {
                checked += 1;
                assert!(
                    sources.contains(&format!("fn {token}(")),
                    "{rel} names a test that does not exist: {token}"
                );
            }
        }
    }
    assert!(
        checked >= 40,
        "the documents name their attack tests ({checked})"
    );
}
