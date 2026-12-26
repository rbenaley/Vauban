//! A call outside the visit's mission: one drift per visit, whose sanction
//! runs to its end.
//!
//! The first such call claims the drift, before anything is waited for:
//! from then on the visit sends nothing, and the calls sent beside it are
//! answered as those of an ended visit. Its line is recorded, the visit
//! ends and web is told, in a task of its own: an agent that closes its
//! connection, or a visit that ends meanwhile, escapes nothing.

use super::*;

pub(crate) struct Drift {
    pub session_id: String,
    pub user_id: Option<String>,
    pub tool: String,
    pub args: Option<Value>,
    pub reason: String,
    pub mandate_id: String,
    pub sealed_digest: String,
}

impl Drift {
    /// Claim the visit's drift. `false` when it already has one.
    pub fn claim(&self, state: &GatewayState) -> bool {
        state
            .lock_inner()
            .sessions
            .get_mut(&self.session_id)
            .is_none_or(|s| s.memory.claim_drift())
    }

    /// Record the claimed drift, end the visit, tell web. The answer says
    /// whether the line was recorded; the sanction follows either way.
    pub fn sanction(self, state: &GatewayState) -> tokio::task::JoinHandle<std::io::Result<()>> {
        let state = state.clone();
        tokio::spawn(async move {
            let recorded = state
                .record_tool_call(
                    &self.session_id,
                    self.user_id.as_deref(),
                    &self.tool,
                    "deny",
                    &self.reason,
                    self.args.as_ref(),
                    None,
                )
                .await;
            state.emit_mandate_perimeter_drift(
                &self.session_id,
                &self.tool,
                &self.reason,
                &self.mandate_id,
                &self.sealed_digest,
                self.user_id.as_deref().unwrap_or_default(),
            );
            recorded
        })
    }
}
