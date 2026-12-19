//! Docs hygiene pins (architecture quick-win QW2 / I-DOC-1..3).
//!
//! - Runbooks must not link stale Recording 1.3.
//! - Superseded banners on n-1 Vault / Privsep / Recording archaeology.
//! - Fictional root mermaid diagram must stay deleted.

use std::path::{Path, PathBuf};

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
    assert!(
        links
            .iter()
            .any(|l| l == "docs/technical/Vauban_SFTP_Architecture_EN(1.1).md"),
        "README lists the SFTP architecture document"
    );
}

/// The README points at the current revision of the documents that
/// were bumped for SFTP and for signed session tokens, not at a
/// superseded one.
#[test]
fn readme_links_current_revisions_of_bumped_documents() {
    let readme = std::fs::read_to_string(workspace_root().join("README.md")).expect("README");
    for current in [
        "Vauban_Privsep_Architecture_EN(1.5).md",
        "Vauban_Recording_Architecture_EN(1.11).md",
        "Vauban_IAM_Architecture_EN(1.2).md",
        "Vauban_AccessGuard_Architecture_EN(1.1).md",
        "Vauban_SFTP_Architecture_EN(1.1).md",
    ] {
        assert!(readme.contains(current), "README must link {current}");
    }
    for superseded in [
        "Vauban_Recording_Architecture_EN(1.10).md",
        "Vauban_Privsep_Architecture_EN(1.3).md",
        "Vauban_Privsep_Architecture_EN(1.4).md",
        "Vauban_AccessGuard_Architecture_EN(1.0).md",
        "Vauban_SFTP_Architecture_EN(1.0).md",
        "Vauban_Recording_Architecture_EN(1.9).md",
        "Vauban_IAM_Architecture_EN(1.1).md",
    ] {
        assert!(
            !readme.contains(superseded),
            "README must not link superseded {superseded}"
        );
    }
}

/// The SFTP documents cite each other at their current revision, and
/// every relative link of the architecture document resolves.
#[test]
fn sftp_documents_are_linked_together() {
    let root = workspace_root();
    let architecture = "Vauban_SFTP_Architecture_EN(1.1).md";
    for rel in [
        "docs/runbooks/sftp_mandate_smoke_test.md",
        "docs/adr/011-sftp-mandate.md",
        "docs/user/Vauban_SFTP_User_Guide_EN.md",
        "docs/technical/Vauban_Privsep_Architecture_EN(1.5).md",
        "docs/technical/Vauban_Recording_Architecture_EN(1.11).md",
        "docs/technical/Vauban_IAM_Architecture_EN(1.2).md",
        "config/vauban.conf",
    ] {
        let body = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        if rel != "docs/user/Vauban_SFTP_User_Guide_EN.md" {
            assert!(
                body.contains(architecture),
                "{rel} must cite {architecture}"
            );
        }
    }
    let dir = root.join("docs/technical");
    let body = std::fs::read_to_string(dir.join(architecture)).expect("architecture");
    for target in [
        "Vauban_Privsep_Architecture_EN(1.5).md",
        "Vauban_Recording_Architecture_EN(1.11).md",
        "Vauban_IAM_Architecture_EN(1.2).md",
        "Vauban_AccessGuard_Architecture_EN(1.1).md",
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
    for rel in [
        "docs/technical/Vauban_SFTP_Architecture_EN(1.1).md",
        "docs/adr/011-sftp-mandate.md",
    ] {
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
