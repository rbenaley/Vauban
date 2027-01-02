//! The refusals a person reads in a browser.
//!
//! Handlers and gates answer an error as JSON: that is what a script, an HTMX
//! request and the API read. Followed as a link, such an answer was shown as it
//! came. This layer gives the same answer as a page, with the same status and
//! the same sentence, to whoever asked for one.

use askama::Template;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::templates::error_page::ErrorPage;

/// The sentence an error answer carries, kept with it for its page.
#[derive(Debug, Clone)]
pub struct Sentence(pub String);

/// Answers of these are read by programs, whatever they say they accept.
const NOT_PAGES: [&str; 5] = ["/api/", "/ws/", "/mcp", "/static/", "/.well-known/"];

/// Whether this request is a person following a link or sending a form.
fn wants_a_page(headers: &HeaderMap, path: &str) -> bool {
    let accepts = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    accepts
        && !headers.contains_key("HX-Request")
        && path != "/api"
        && !NOT_PAGES.iter().any(|begin| path.starts_with(begin))
}

/// What is said when the answer says nothing for a person.
fn usual_sentence(status: StatusCode) -> &'static str {
    match status {
        StatusCode::NOT_FOUND => "There is no such page.",
        StatusCode::FORBIDDEN => "You may not see this page.",
        StatusCode::METHOD_NOT_ALLOWED => "This address is not a page.",
        StatusCode::REQUEST_TIMEOUT | StatusCode::SERVICE_UNAVAILABLE => {
            "Vauban could not answer in time. Try again in a moment."
        }
        s if s.is_server_error() => {
            "Something went wrong in Vauban. The administrators can read what in its log."
        }
        _ => "This request could not be read.",
    }
}

fn title(status: StatusCode) -> &'static str {
    match status {
        StatusCode::NOT_FOUND | StatusCode::GONE => "Not found",
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => "Access refused",
        StatusCode::CONFLICT => "Not possible",
        s if s.is_server_error() => "Vauban could not answer",
        _ => "Request refused",
    }
}

/// Give an error answer as a page to whoever asked for one.
pub async fn error_page_middleware(request: Request, next: Next) -> Response {
    let wanted = wants_a_page(request.headers(), request.uri().path());
    let answer = next.run(request).await;
    let status = answer.status();
    let is_a_page = answer
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|kind| kind.starts_with("text/html"));
    if !wanted || is_a_page || !(status.is_client_error() || status.is_server_error()) {
        return answer;
    }
    let said = answer.extensions().get::<Sentence>();
    let sentence = said.map_or_else(|| usual_sentence(status).to_string(), |s| s.0.clone());
    let Ok(page) = ErrorPage::new(title(status), status.as_u16(), sentence).render() else {
        return answer;
    };
    // The headers stay: those of security, and the cookies.
    let (mut parts, _) = answer.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    Response::from_parts(parts, Body::from(page))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn browser() -> HeaderMap {
        let mut headers = HeaderMap::new();
        let accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
        headers.insert(header::ACCEPT, accept.parse().unwrap());
        headers
    }

    #[test]
    fn only_a_person_gets_a_page() {
        assert!(wants_a_page(&browser(), "/sessions"));
        assert!(!wants_a_page(&HeaderMap::new(), "/sessions"));
        for path in [
            "/api",
            "/api/v1/assets",
            "/ws/dashboard",
            "/mcp",
            "/static/x.js",
        ] {
            assert!(!wants_a_page(&browser(), path), "{path}");
        }
        let mut fragment = browser();
        fragment.insert("HX-Request", "true".parse().unwrap());
        assert!(!wants_a_page(&fragment, "/sessions"));
        let mut script = HeaderMap::new();
        script.insert(header::ACCEPT, "*/*".parse().unwrap());
        assert!(!wants_a_page(&script, "/sessions"));
    }

    proptest! {
        /// SECURITY: a sentence may hold what somebody typed (the name of an
        /// asset). It is text in the page, whatever it is.
        #[test]
        fn prop_a_sentence_is_never_markup(said in ".{0,80}") {
            let said = format!("<script>{said}</script>");
            let page = ErrorPage::new("Request refused", 400, said).render().unwrap();
            prop_assert!(!page.contains("<script>"));
        }
    }

    #[test]
    fn every_error_status_has_its_words() {
        for code in 400..600u16 {
            let status = StatusCode::from_u16(code).unwrap();
            assert!(!usual_sentence(status).is_empty() && !title(status).is_empty());
        }
    }
}
