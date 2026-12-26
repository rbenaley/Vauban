//! JSON body extractor of the API, which never repeats what was sent.
//!
//! `axum::Json` answers a body it cannot read with the text of the
//! `serde_json` error, and that text quotes the offending value:
//! `invalid type: string "hunter2", expected a boolean`. A client that
//! puts a password in the wrong field would find it in the answer, in
//! its own logs and in those of every proxy on the way.
//!
//! [`ApiJson`] keeps the status `axum::Json` would have given and
//! replaces the text by a sentence of ours.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::json;

/// `axum::Json`, with a refusal that quotes nothing of the body.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiJson<T>(pub T);

/// Refusal of [`ApiJson`]: a status and a fixed sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiJsonRejection {
    status: StatusCode,
    message: &'static str,
}

impl From<JsonRejection> for ApiJsonRejection {
    fn from(rejection: JsonRejection) -> Self {
        let message = match &rejection {
            JsonRejection::JsonDataError(_) => {
                "The JSON body does not have the expected fields: one is missing or has the wrong type"
            }
            JsonRejection::JsonSyntaxError(_) => "The request body is not valid JSON",
            JsonRejection::MissingJsonContentType(_) => {
                "The request must be sent with `Content-Type: application/json`"
            }
            _ => "The request body could not be read",
        };
        Self {
            status: rejection.status(),
            message,
        }
    }
}

impl IntoResponse for ApiJsonRejection {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": self.message,
            "status": self.status.as_u16(),
        }));
        (self.status, body).into_response()
    }
}

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiJsonRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await?;
        Ok(Self(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use proptest::prelude::*;

    #[derive(Debug, serde::Deserialize)]
    struct Probe {
        #[allow(dead_code)]
        port: i32,
        #[allow(dead_code)]
        password: String,
    }

    async fn refusal(content_type: Option<&str>, body: String) -> (StatusCode, String) {
        let mut request = Request::builder().method("POST").uri("/");
        if let Some(value) = content_type {
            request = request.header("content-type", value);
        }
        let request = request.body(Body::from(body)).expect("request");
        let rejection = ApiJson::<Probe>::from_request(request, &())
            .await
            .expect_err("this body must be refused");
        let response = rejection.into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn attack_a_value_in_the_wrong_field_is_not_quoted() {
        let (status, text) = refusal(
            Some("application/json"),
            r#"{"port":"S3cr3t-value","password":"x"}"#.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!text.contains("S3cr3t-value"), "{text}");
    }

    #[tokio::test]
    async fn the_status_is_the_one_axum_gives() {
        let (status, _) = refusal(Some("application/json"), "{".to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = refusal(None, "{}".to_string()).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    proptest! {
        /// Whatever sits where a number is expected, the answer is the
        /// same sentence.
        #[test]
        fn no_submitted_text_reaches_the_answer(secret in "[A-Za-z0-9]{9,40}Zq9") {
            let rt = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
            let body = json!({ "port": secret, "password": secret }).to_string();
            let (_, text) = rt.block_on(refusal(Some("application/json"), body));
            prop_assert!(!text.contains(&secret));
        }
    }
}
