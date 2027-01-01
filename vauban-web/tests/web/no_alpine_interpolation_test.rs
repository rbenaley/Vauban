//! No template value inside an Alpine expression.
//!
//! Askama escapes for HTML; the browser undoes it before Alpine evaluates
//! the attribute as a script, which the CSP allows (`'unsafe-eval'`). Two
//! pages ran a value somebody else chose: the name of an asset in the page
//! that adds assets to a group, and the `asset_type` of a link to the page
//! that creates one. Values now go in `data-` attributes, which the
//! expressions read.
//!
//! * the detector of `scripts/check_no_alpine_interpolation.sh`, mirrored
//!   here, on hostile and harmless spellings and on random templates;
//! * the script itself, on the templates and on a faulty one;
//! * the two attacks, through the real pages.

use crate::common::{TestApp, test_db};
use crate::fixtures::{create_admin_user, create_test_asset_group, unique_name};
use axum::http::header;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use proptest::prelude::*;
use regex::Regex;
use serial_test::serial;
use std::path::PathBuf;
use std::process::Command;
use std::sync::LazyLock;
use vauban_web::schema::assets;

static TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}").unwrap());
static ALPINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"[ \t\n"'/](x-[A-Za-z0-9:._-]+|@[A-Za-z0-9:._-]+|:[A-Za-z0-9._-]+)[ \t\n]*=[ \t\n]*("[^"]*"|'[^']*')"#,
    )
    .unwrap()
});

/// The Alpine attributes of `template` that hold a template value.
fn interpolated(template: &str) -> Vec<String> {
    let masked = TAG.replace_all(template, |tag: &regex::Captures<'_>| {
        if tag[0].starts_with("{{") {
            "\u{1}"
        } else {
            "\u{2}"
        }
    });
    ALPINE
        .captures_iter(&masked)
        .filter(|found| found[2].contains('\u{1}'))
        .map(|found| found[1].to_string())
        .collect()
}

fn script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/check_no_alpine_interpolation.sh")
}

#[test]
fn the_detector_sees_every_spelling() {
    for (template, name) in [
        (r#"<p x-show="'{{ name }}' === s">"#, "x-show"),
        (r#"<p x-data='{ a: "{{ name|json }}" }'>"#, "x-data"),
        (r#"<p @click="open('{{ id|escape }}')">"#, "@click"),
        (
            r#"<p @keydown.enter.prevent="go({{ n }})">"#,
            "@keydown.enter.prevent",
        ),
        (r#"<p :class="'{{ c }}'">"#, ":class"),
        (r#"<p x-on:click = "f({{ n }})">"#, "x-on:click"),
        (
            "<p\n  x-data=\"{\n    a: 1,\n    b: {{ n }},\n  }\">",
            "x-data",
        ),
        // The quotes of a tag do not end the attribute.
        (r#"<p x-data="{ a: '{{ v.unwrap_or("x") }}' }">"#, "x-data"),
        (
            r#"<p x-data="{ a: '{% if b %}{{ v }}{% endif %}' }">"#,
            "x-data",
        ),
    ] {
        assert_eq!(interpolated(template), [name], "{template}");
    }
}

#[test]
fn the_detector_leaves_the_rest_alone() {
    for template in [
        r#"<p data-name="{{ name }}" x-show="$el.dataset.name === s">"#,
        r#"<p x-data="f({% if a %}'live'{% else %}'off'{% endif %})">"#,
        r#"<a href="/assets/{{ id }}" class="a:{{ b }}" hx-get="/x/{{ id }}">"#,
        r#"<p title="at 10:{{ minutes }}">{{ name }}</p>"#,
        r#"{# x-show="'{{ name }}'" #}<p x-show="open">"#,
    ] {
        assert!(interpolated(template).is_empty(), "{template}");
    }
}

proptest! {
    /// Wherever the value stands in the expression, and whatever surrounds
    /// it, it is found; moved to a data attribute, it is not.
    #[test]
    fn prop_a_value_is_found_wherever_it_stands(
        before in "[a-z0-9 (){}.,!=\n]{0,30}",
        after in "[a-z0-9 (){}.,!=\n]{0,30}",
        value in "[a-z_.]{1,12}",
        name in prop::sample::select(vec!["x-data", "x-show", "@click", ":class", "x-bind:title"]),
    ) {
        prop_assume!(!before.contains("{{") && !after.contains("{{") && !before.ends_with('{') && !after.starts_with('}'));
        let bad = format!("<p {name}=\"{before}{{{{ {value} }}}}{after}\">");
        prop_assert_eq!(interpolated(&bad), [name]);
        let good = format!("<p data-v=\"{{{{ {value} }}}}\" {name}=\"{before}$el.dataset.v{after}\">");
        prop_assert!(interpolated(&good).is_empty(), "{}", good);
    }
}

#[test]
fn no_template_holds_one() {
    fn walk(dir: &std::path::Path, seen: &mut usize) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, seen);
            } else if path.extension().is_some_and(|e| e == "html") {
                *seen += 1;
                let found = interpolated(&std::fs::read_to_string(&path).unwrap());
                assert!(found.is_empty(), "{}: {found:?}", path.display());
            }
        }
    }
    let mut seen = 0;
    walk(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("templates"),
        &mut seen,
    );
    assert!(seen > 80, "{seen} templates read");
}

#[test]
fn the_script_passes_and_refuses_a_faulty_template() {
    let passes = Command::new("bash").arg(script()).output().unwrap();
    assert!(passes.status.success(), "{passes:?}");

    let dir = tempfile::tempdir().unwrap();
    let page = "<p>\n<p x-show=\"open\"\n   @click=\"go('{{ v.or(\"a\") }}')\">\n";
    std::fs::write(dir.path().join("page.html"), page).unwrap();
    let refused = Command::new("bash")
        .arg(script())
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    let said = String::from_utf8_lossy(&refused.stderr).to_string();
    assert!(said.contains("page.html:3: @click"), "{said}");
}

/// What a script would be in an expression, whatever the quotes.
const HOSTILE: &str = "x'),fetch('/hostile'),('";

/// Attack: a link to the page that creates an asset carries a script as the
/// type or the status. Only the known values are taken from a link.
#[tokio::test]
#[serial]
async fn attack_asset_type_from_the_url_is_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("alp_link")).await;
    let page = async |query: &[(&str, &str)]| {
        let mut request = app.server.get("/assets/manage/new");
        for (name, value) in query {
            request = request.add_query_param(name, value);
        }
        let answer = request
            .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
            .await;
        assert_eq!(answer.status_code(), 200);
        answer.text()
    };
    for name in ["asset_type", "status"] {
        let html = page(&[(name, HOSTILE)]).await;
        assert!(!html.contains("/hostile"), "{name}");
        assert!(html.contains(r#"data-asset-type="ssh""#), "{name}");
    }
    let html = page(&[("asset_type", "rdp"), ("port", "3390")]).await;
    assert!(html.contains(r#"data-asset-type="rdp""#) && html.contains(r#"data-port="3390""#));
    test_db::cleanup(&mut conn).await;
}

/// Attack: an asset is named as a script. The page that adds assets to a
/// group writes the name in text and in a data attribute only, and every
/// expression of the page is the one of the template.
#[tokio::test]
#[serial]
async fn attack_an_asset_name_never_runs_in_the_group_page() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("alp_name")).await;
    let group = create_test_asset_group(&mut conn, &unique_name("alp-group")).await;
    let name = unique_name("alp-asset");
    let asset = crate::fixtures::create_simple_ssh_asset(&mut conn, &name, admin.user.id).await;
    diesel::update(assets::table.filter(assets::id.eq(asset)))
        .set(assets::name.eq(HOSTILE))
        .execute(&mut conn)
        .await
        .unwrap();
    let html = app
        .server
        .get(&format!("/assets/manage/groups/{group}/add-asset"))
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .await
        .text();
    assert!(html.contains("/hostile"), "the asset is listed");
    for expression in ALPINE.captures_iter(&html) {
        assert!(!expression[2].contains("hostile"), "{}", &expression[0]);
    }
    test_db::cleanup(&mut conn).await;
}
