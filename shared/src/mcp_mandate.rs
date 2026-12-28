//! Mission Seal / Mandate — Contract parse, digests, CheckStep (literal + DAG).
//!
//! Pure PDP. `vauban-access` owns live [`MandateState`] (CheckStepAuthorized).
//! `vauban-proxy-mcp` is the PEP (asks access, then relays or denies).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const DOMAIN_HITL_ARGS: &[u8] = b"vauban.hitl.args.v1";
pub const DOMAIN_BINDING: &[u8] = b"vauban.mandate.binding.v1";
pub const DOMAIN_SEAL: &[u8] = b"vauban.mandate.seal.v1";
pub const DOMAIN_CALL_BODY: &[u8] = b"vauban.mandate.call_body.v1";

pub const ERR_MANDATE_STEP_DENIED: i32 = -32033;
/// Mission TTL elapsed — mandate dead, session lives, **not** IAM suspend.
pub const ERR_MISSION_EXPIRED: i32 = -32034;

/// CheckStep deny reasons that are Contract-perimeter drift (IAM suspend).
/// `step_inflight` is concurrency, not a mandate violation.
pub fn is_perimeter_drift(reason: &str) -> bool {
    matches!(
        reason,
        "args_mismatch_or_precedence" | "step_not_in_contract" | "mode_not_supported"
    )
}

/// Post-Approve mission TTL (minutes-scale TOCTOU bound — not session TTL).
pub const MISSION_TTL_DEFAULT_SECS: f64 = 900.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingMode {
    Literal,
    Constrained,
    Derived,
}

impl BindingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            BindingMode::Literal => "literal",
            BindingMode::Constrained => "constrained",
            BindingMode::Derived => "derived",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Mission,
    Step,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractStep {
    pub step_id: String,
    pub operation: String,
    pub intent: String,
    pub mode: BindingMode,
    /// Exact args for `literal` (object). Ignored for other modes in v1.
    #[serde(default)]
    pub arguments: Value,
    /// Optional predecessors (step_ids that must be consumed first).
    #[serde(default)]
    pub precedes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contract {
    pub approval: ApprovalKind,
    pub steps: Vec<ContractStep>,
    /// Optional edges `[from_step_id, to_step_id]` (to depends on from).
    #[serde(default)]
    pub edges: Vec<[String; 2]>,
}

/// Human-facing explanation of the plan (display + shape only; never CheckStep).
///
/// Field `description`s in docs/schema must tell agents: this is read by a
/// human supervisor who Approves or Denies.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanStory {
    /// One sentence: what will this mission do?
    pub summary: String,
    /// Why now / which system.
    pub context: String,
    /// Expected outcome for the operator.
    pub objective: String,
    /// What can go wrong if Approved.
    pub risks: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedStep {
    pub step_id: String,
    pub operation: String,
    #[allow(dead_code)]
    pub intent: String,
    pub mode: BindingMode,
    pub args_digest: String,
    #[allow(dead_code)]
    pub binding_digest: String,
    pub predecessors: Vec<String>,
    pub consumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MandateState {
    pub mandate_id: String,
    pub sealed_digest: String,
    #[allow(dead_code)]
    pub approval: ApprovalKind,
    pub contract_json: String,
    pub steps: Vec<SealedStep>,
    /// Memorized JSON-RPC bodies for idempotent replay (no second upstream).
    #[serde(with = "mandate_results_serde")]
    pub results: HashMap<(String, String), Value>,
    /// The one step allowed and not settled yet: `(step_id, call_digest)`.
    /// While it is set every other call is refused (`step_inflight`).
    pub inflight: Option<(String, String)>,
    /// Unix seconds; after this the mandate is dead (fail-closed).
    pub expires_at: f64,
    /// Step whose call reached the upstream without a known result. The
    /// mission stops there: nothing more runs under this approval, and only
    /// a new Story + Contract (a new human approval) replaces it.
    #[serde(default)]
    pub interrupted: Option<String>,
    /// The answered steps, oldest first: a plan may hold the same call
    /// twice, and a replay gives the last answer.
    #[serde(default)]
    pub answered: Vec<String>,
    /// The run of the step in flight: the name the caller gave this one
    /// permission. A settle names it, so the settle of an earlier run of the
    /// same call (sent twice, or late) never frees this one.
    #[serde(default)]
    pub inflight_run: String,
}

/// What happened to the call of the step in flight.
#[derive(Debug, Clone, PartialEq)]
pub enum StepOutcome {
    /// The upstream answered: the body is kept for an idempotent replay.
    Committed(Value),
    /// The upstream answered that the call failed (`isError`, a JSON-RPC
    /// error, an HTTP error). The body is kept for replay, and no step that
    /// waits for this one ever runs: a purge never follows a failed backup.
    Failed(Value),
    /// The call never left Vauban: the step may run again.
    NotSent,
    /// The call left Vauban and its result is unknown (timeout after the
    /// send, connection lost, unreadable answer, result not recorded).
    Unknown,
}

pub const OUTCOME_COMMITTED: &str = "committed";
pub const OUTCOME_FAILED: &str = "failed";
pub const OUTCOME_NOT_SENT: &str = "not_sent";
pub const OUTCOME_UNKNOWN: &str = "unknown";

/// `data.reason` an agent gets when its sealed step left Vauban and the
/// result is unknown: the mission is interrupted.
pub const REASON_STEP_OUTCOME_UNKNOWN: &str = "step_outcome_unknown";
/// CheckStep refusal once a mission is interrupted.
pub const REASON_MISSION_INTERRUPTED: &str = "mission_interrupted";
/// CheckStep refusal of a call that is no step of a mission whose steps are
/// all done: the last one ended while the call was on its way. Not a drift,
/// the access rule decides on the call again.
pub const REASON_MISSION_DONE: &str = "mission_done";
/// CheckStep refusal of a call sent under another mission than the one the
/// visit has now. Not a drift: the call never knew this mission.
pub const REASON_MISSION_CHANGED: &str = "mission_changed";

impl StepOutcome {
    /// Wire form of the outcome (`SettleMcpMandateStep.outcome`).
    pub fn wire(&self) -> &'static str {
        match self {
            Self::Committed(_) => OUTCOME_COMMITTED,
            Self::Failed(_) => OUTCOME_FAILED,
            Self::NotSent => OUTCOME_NOT_SENT,
            Self::Unknown => OUTCOME_UNKNOWN,
        }
    }

    /// Read back a wire outcome; `None` for anything else.
    pub fn from_wire(outcome: &str, result_json: &str) -> Option<Self> {
        match outcome {
            OUTCOME_COMMITTED => Some(Self::Committed(
                serde_json::from_str(result_json).unwrap_or(Value::Null),
            )),
            OUTCOME_FAILED => Some(Self::Failed(
                serde_json::from_str(result_json).unwrap_or(Value::Null),
            )),
            OUTCOME_NOT_SENT => Some(Self::NotSent),
            OUTCOME_UNKNOWN => Some(Self::Unknown),
            _ => None,
        }
    }
}

mod mandate_results_serde {
    use super::*;
    use serde::de::{MapAccess, Visitor};
    use serde::ser::SerializeMap;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    const SEP: char = '\u{1f}';

    pub fn serialize<S>(map: &HashMap<(String, String), Value>, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut s = ser.serialize_map(Some(map.len()))?;
        for ((a, b), v) in map {
            s.serialize_entry(&format!("{a}{SEP}{b}"), v)?;
        }
        s.end()
    }

    pub fn deserialize<'de, D>(de: D) -> Result<HashMap<(String, String), Value>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HashMap<(String, String), Value>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("map of step_id\\x1fdigest -> JSON")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut acc: M) -> Result<Self::Value, M::Error> {
                let mut out = HashMap::new();
                while let Some((k, v)) = acc.next_entry::<String, Value>()? {
                    // The digest never holds the separator; the id of a step,
                    // which the agent chose, may.
                    let (a, b) = k.rsplit_once(SEP).unwrap_or((k.as_str(), ""));
                    out.insert((a.to_string(), b.to_string()), v);
                }
                Ok(out)
            }
        }
        de.deserialize_map(V)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CheckStepOutcome {
    Allow {
        step_id: String,
        call_digest: String,
    },
    /// Same body already executed — return cached JSON-RPC body (no upstream).
    Replay {
        step_id: String,
        cached: Value,
    },
    Deny {
        reason: &'static str,
    },
}

/// The arguments a digest covers. A call without `arguments` (or with
/// `null`) is a call with none: `{}`, as the schema check reads it.
fn digested_args(args: Option<&Value>) -> Value {
    match args {
        None | Some(Value::Null) => Value::Object(Default::default()),
        Some(v) => v.clone(),
    }
}

/// BLAKE3 over domain || canonical JSON of args (raw Value, no redact).
pub fn digest_args_raw(args: Option<&Value>) -> String {
    let v = digested_args(args);
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_HITL_ARGS);
    hasher.update(&serde_json::to_vec(&v).unwrap_or_default());
    hasher.finalize().to_hex().to_string()
}

pub fn digest_call_body(tool: &str, args: Option<&Value>) -> String {
    let body = serde_json::json!({
        "name": tool,
        "arguments": digested_args(args),
    });
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_CALL_BODY);
    hasher.update(&serde_json::to_vec(&body).unwrap_or_default());
    hasher.finalize().to_hex().to_string()
}

/// The digests (arguments, call) a call of `tool` without arguments had
/// before it was read as `{}`: over `null`. A mission stored by that
/// version, or a peer still running it, holds these; the call is the same.
fn null_args_digests(tool: &str) -> (String, String) {
    let hash = |domain: &[u8], v: &Value| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(&serde_json::to_vec(v).unwrap_or_default());
        hasher.finalize().to_hex().to_string()
    };
    let body = serde_json::json!({ "name": tool, "arguments": null });
    (
        hash(DOMAIN_HITL_ARGS, &Value::Null),
        hash(DOMAIN_CALL_BODY, &body),
    )
}

/// `a` and `b` both name the call of `step_id` without arguments.
fn same_call_without_args(mandate: &MandateState, step_id: &str, a: &str, b: &str) -> bool {
    mandate
        .steps
        .iter()
        .find(|s| s.step_id == step_id)
        .is_some_and(|s| {
            let names = [
                digest_call_body(&s.operation, None),
                null_args_digests(&s.operation).1,
            ];
            names.iter().any(|n| n == a) && names.iter().any(|n| n == b)
        })
}

fn binding_digest(
    mandate_id: &str,
    step_id: &str,
    operation: &str,
    mode: BindingMode,
    payload: &[u8],
) -> String {
    let mode_s = mode.as_str();
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_BINDING);
    hasher.update(mandate_id.as_bytes());
    hasher.update(b"|");
    hasher.update(step_id.as_bytes());
    hasher.update(b"|");
    hasher.update(operation.as_bytes());
    hasher.update(b"|");
    hasher.update(mode_s.as_bytes());
    hasher.update(b"|");
    hasher.update(payload);
    hasher.finalize().to_hex().to_string()
}

fn sealed_digest(
    session_id: &str,
    asset_id: &str,
    binding_digests: &[String],
    prec: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SEAL);
    hasher.update(session_id.as_bytes());
    hasher.update(b"|");
    hasher.update(asset_id.as_bytes());
    hasher.update(b"|");
    for d in binding_digests {
        hasher.update(d.as_bytes());
        hasher.update(b"|");
    }
    hasher.update(prec.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Reserved tools/call arguments key (agent path). Stripped before
/// constraints, CheckStep digest, and upstream relay.
pub const VAUBAN_ARGS_KEY: &str = "vauban";

/// Extract Contract: `arguments.vauban.contract` then `_meta.vauban.contract`.
pub fn extract_contract(params: &Value) -> Option<Value> {
    params
        .pointer("/arguments/vauban/contract")
        .or_else(|| params.pointer("/_meta/vauban/contract"))
        .cloned()
}

/// Extract Story: `arguments.vauban.story` then `_meta.vauban.story`.
pub fn extract_story(params: &Value) -> Option<Value> {
    params
        .pointer("/arguments/vauban/story")
        .or_else(|| params.pointer("/_meta/vauban/story"))
        .cloned()
}

/// Drop `arguments.vauban` so the amont / CheckStep see tool args only.
pub fn strip_vauban_args(args: &Value) -> Value {
    let mut v = args.clone();
    if let Value::Object(ref mut map) = v {
        map.remove(VAUBAN_ARGS_KEY);
    }
    v
}

/// Strip every Vauban-reserved key from a JSON-RPC body before upstream:
/// `params.arguments.vauban` and `params._meta.vauban` (Story, Contract,
/// pending_id). A `_meta` left empty by the strip is dropped; other `_meta`
/// keys (e.g. `progressToken`) are relayed untouched.
pub fn strip_vauban_from_rpc_body(body: &mut Value) {
    if let Some(Value::Object(map)) = body.pointer_mut("/params/arguments") {
        map.remove(VAUBAN_ARGS_KEY);
    }
    let Some(Value::Object(params)) = body.get_mut("params") else {
        return;
    };
    let emptied = match params.get_mut("_meta") {
        Some(Value::Object(meta)) => meta.remove(VAUBAN_ARGS_KEY).is_some() && meta.is_empty(),
        _ => false,
    };
    if emptied {
        params.remove("_meta");
    }
}

/// Bounds count characters, like the `minLength`/`maxLength` the agent
/// sees in `arguments.vauban`.
fn story_field_len(s: &str, min: usize, max: usize, name: &str) -> Result<(), String> {
    let n = s.trim().chars().count();
    if n < min || n > max {
        return Err(format!(
            "require_plan_story_for_human: {name} must be {min}..{max} (trimmed)"
        ));
    }
    Ok(())
}

/// Validate Story **shape** for human display. Never used for CheckStep.
pub fn parse_story(raw: &Value) -> Result<PlanStory, String> {
    let s: PlanStory = serde_json::from_value(raw.clone()).map_err(|_| {
        "require_plan_story_for_human: story must be an object with summary, context, objective, risks"
            .to_string()
    })?;
    story_field_len(&s.summary, 10, 200, "summary")?;
    story_field_len(&s.context, 10, 500, "context")?;
    story_field_len(&s.objective, 10, 500, "objective")?;
    story_field_len(&s.risks, 10, 500, "risks")?;
    Ok(PlanStory {
        summary: s.summary.trim().to_string(),
        context: s.context.trim().to_string(),
        objective: s.objective.trim().to_string(),
        risks: s.risks.trim().to_string(),
    })
}

pub fn story_to_json(story: &PlanStory) -> String {
    serde_json::to_string(story).unwrap_or_else(|_| "{}".into())
}

pub fn parse_contract(raw: &Value) -> Result<Contract, String> {
    // Never the text of the agent: this reason is recorded in clear, where a
    // refused call leaves only the digest of its arguments.
    let c: Contract = serde_json::from_value(raw.clone()).map_err(|_| {
        "invalid_contract: contract must be an object with approval=mission and steps, each with step_id, operation, intent and mode=literal"
            .to_string()
    })?;
    if c.steps.is_empty() {
        return Err("invalid_contract: empty steps".into());
    }
    if c.steps.len() > 64 {
        return Err("invalid_contract: too many steps".into());
    }
    let mut seen = HashSet::new();
    for s in &c.steps {
        // PostgreSQL holds no NUL: the mission could never be sealed, and
        // the approver would be told to try again.
        if [&s.step_id, &s.operation, &s.intent]
            .iter()
            .any(|text| text.contains('\0'))
        {
            return Err("invalid_contract: NUL character in a step".into());
        }
        let id = s.step_id.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            return Err("invalid_contract: bad or duplicate step_id".into());
        }
        if s.operation.trim().is_empty() {
            return Err("invalid_contract: empty operation".into());
        }
        let intent = s.intent.trim().chars().count();
        if !(10..=500).contains(&intent) {
            return Err("invalid_contract: intent must be 10..500".into());
        }
        if !matches!(s.mode, BindingMode::Literal) {
            return Err("invalid_contract: only mode=literal enforced in v1".into());
        }
    }
    check_order(&c)?;
    if matches!(c.approval, ApprovalKind::Step) {
        return Err("invalid_contract: approval=step not enforced in v1 (use mission)".into());
    }
    Ok(c)
}

/// The steps each step waits for, from `precedes` and `edges`.
pub fn predecessors(contract: &Contract) -> HashMap<String, Vec<String>> {
    let mut pred_map: HashMap<String, Vec<String>> = HashMap::new();
    for s in &contract.steps {
        pred_map.insert(s.step_id.clone(), s.precedes.clone());
    }
    for edge in &contract.edges {
        pred_map
            .entry(edge[1].clone())
            .or_default()
            .push(edge[0].clone());
    }
    pred_map
}

/// The order of a plan names only its own steps, and can be followed: an
/// order that names another step was dropped in silence, and the approver
/// believed in an order nothing enforced.
fn check_order(contract: &Contract) -> Result<(), String> {
    let ids: HashSet<&str> = contract.steps.iter().map(|s| s.step_id.as_str()).collect();
    let mut waiting = predecessors(contract);
    if waiting.iter().any(|(to, from)| {
        !ids.contains(to.as_str()) || from.iter().any(|f| !ids.contains(f.as_str()))
    }) {
        return Err("invalid_contract: order names an unknown step_id".into());
    }
    // Take away the steps that can run until none is left.
    while !waiting.is_empty() {
        let before = waiting.len();
        let blocked: HashSet<String> = waiting.keys().cloned().collect();
        waiting.retain(|_, from| from.iter().any(|f| blocked.contains(f)));
        if waiting.len() == before {
            return Err("invalid_contract: steps wait for each other".into());
        }
    }
    Ok(())
}

/// Seal a validated Contract into runtime MandateState.
pub fn seal_mandate(
    mandate_id: &str,
    session_id: &str,
    asset_id: &str,
    contract: &Contract,
    now: f64,
) -> Result<MandateState, String> {
    if mandate_id.is_empty() || session_id.is_empty() || asset_id.is_empty() {
        return Err("invalid_contract: empty seal identity".into());
    }
    let pred_map = predecessors(contract);

    let mut steps = Vec::with_capacity(contract.steps.len());
    let mut binding_digests = Vec::new();
    for s in &contract.steps {
        let args_digest = digest_args_raw(Some(&s.arguments));
        let payload = serde_json::to_vec(&s.arguments).unwrap_or_default();
        let bd = binding_digest(mandate_id, &s.step_id, &s.operation, s.mode, &payload);
        binding_digests.push(bd.clone());
        let predecessors = pred_map.get(&s.step_id).cloned().unwrap_or_default();
        steps.push(SealedStep {
            step_id: s.step_id.clone(),
            operation: s.operation.clone(),
            intent: s.intent.trim().to_string(),
            mode: s.mode,
            args_digest,
            binding_digest: bd,
            predecessors,
            consumed: false,
        });
    }
    let mut prec_canon: Vec<String> = Vec::new();
    for s in &steps {
        for p in &s.predecessors {
            prec_canon.push(format!("{p}->{}", s.step_id));
        }
    }
    prec_canon.sort();
    let prec = prec_canon.join(";");
    let sealed = sealed_digest(session_id, asset_id, &binding_digests, &prec);
    let contract_json = serde_json::to_string(contract).unwrap_or_else(|_| "{}".into());
    Ok(MandateState {
        mandate_id: mandate_id.to_string(),
        sealed_digest: sealed,
        approval: contract.approval,
        contract_json,
        steps,
        results: HashMap::new(),
        inflight: None,
        expires_at: now + MISSION_TTL_DEFAULT_SECS,
        interrupted: None,
        answered: Vec::new(),
        inflight_run: String::new(),
    })
}

pub fn is_expired(mandate: &MandateState, now: f64) -> bool {
    now > mandate.expires_at
}

/// The mission is over: every step done, or interrupted.
pub fn all_steps_done(mandate: &MandateState) -> bool {
    mandate.interrupted.is_some()
        || (mandate.steps.iter().all(|s| s.consumed) && mandate.inflight.is_none())
}

/// PEP CheckStep applies only while the mission is in progress.
/// After `all_steps_done` the mandate object stays for replace / display;
/// tools revert to their access-rule modes (Allow / HITL / Require plan).
pub fn pep_mandate_active(mandate: &MandateState) -> bool {
    !all_steps_done(mandate)
}

/// What the PEP does with a live (or finished) mandate on this `tools/call`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MandatePdpPlan {
    NoMandate,
    /// Completed mission + new Story/Contract on a Require plan tool.
    Replace,
    /// Mandate object exists but CheckStep is off (`all_steps_done`).
    Inactive,
    /// Mission in progress — CheckStep every call.
    CheckStep,
}

pub fn plan_mandate_pdp(
    mandate: Option<&MandateState>,
    require_plan: bool,
    params: &Value,
) -> MandatePdpPlan {
    let Some(m) = mandate else {
        return MandatePdpPlan::NoMandate;
    };
    if require_plan
        && all_steps_done(m)
        && extract_story(params).is_some()
        && extract_contract(params).is_some()
    {
        return MandatePdpPlan::Replace;
    }
    if pep_mandate_active(m) {
        MandatePdpPlan::CheckStep
    } else {
        MandatePdpPlan::Inactive
    }
}

/// Enter HITL/CheckStep for this call?
pub fn pep_enter_hitl(needs_hitl: bool, mandate: Option<&MandateState>) -> bool {
    needs_hitl || mandate.is_some_and(pep_mandate_active)
}

/// Treat the call as Require plan (Story/Contract / CheckStep)?
pub fn pep_treat_as_require_plan(require_plan: bool, mandate: Option<&MandateState>) -> bool {
    require_plan || mandate.is_some_and(pep_mandate_active)
}

/// [`check_step`] for one named run of one mission: the step allowed is in
/// flight under `run`, and [`settle_run`] settles that run only.
pub fn check_run(
    mandate: &mut MandateState,
    mandate_id: &str,
    run: &str,
    tool: &str,
    args: Option<&Value>,
) -> CheckStepOutcome {
    if mandate.mandate_id != mandate_id {
        return CheckStepOutcome::Deny {
            reason: REASON_MISSION_CHANGED,
        };
    }
    let outcome = check_step(mandate, tool, args);
    if matches!(outcome, CheckStepOutcome::Allow { .. }) {
        mandate.inflight_run = run.to_string();
    }
    outcome
}

/// Settle one run of one mission ([`settle_step`]). No effect when the
/// mission is another one, or when the step in flight is another run: a
/// late answer never touches the next mission, and a settle delivered
/// twice never frees the next run of the same call.
pub fn settle_run(
    mandate: &mut MandateState,
    mandate_id: &str,
    run: &str,
    call_digest: &str,
    outcome: StepOutcome,
) -> bool {
    if mandate.mandate_id != mandate_id || mandate.inflight_run != run {
        return false;
    }
    settle_step(mandate, call_digest, outcome)
}

/// Settle the step in flight. Acts only when `call_digest` names it, so a
/// late or foreign settle never touches another step. Returns `true` when
/// the mission is now interrupted.
pub fn settle_step(mandate: &mut MandateState, call_digest: &str, outcome: StepOutcome) -> bool {
    let Some((step_id, digest)) = mandate.inflight.clone() else {
        return false;
    };
    if digest != call_digest && !same_call_without_args(mandate, &step_id, &digest, call_digest) {
        return false;
    }
    mandate.inflight = None;
    mandate.inflight_run.clear();
    match outcome {
        StepOutcome::Committed(body) => {
            mandate.answered.push(step_id.clone());
            mandate.results.insert((step_id, digest), body);
            false
        }
        StepOutcome::Failed(body) => {
            // Steps that wait for this one can no longer run, so the plan
            // cannot be carried out: only a new approval goes on.
            let awaited = mandate
                .steps
                .iter()
                .any(|s| !s.consumed && s.predecessors.contains(&step_id));
            mandate.answered.push(step_id.clone());
            mandate.results.insert((step_id.clone(), digest), body);
            if awaited {
                mandate.interrupted = Some(step_id);
            }
            awaited
        }
        StepOutcome::NotSent => {
            if let Some(s) = mandate.steps.iter_mut().find(|s| s.step_id == step_id) {
                s.consumed = false;
            }
            false
        }
        StepOutcome::Unknown => {
            mandate.interrupted = Some(step_id);
            true
        }
    }
}

/// The upstream answered the step in flight: keep its body for replay.
/// No effect unless `(step_id, call_digest)` is the step in flight.
/// Tests only: production settles through [`settle_step`].
#[cfg(any(test, feature = "test-seams"))]
pub fn commit_step_result(
    mandate: &mut MandateState,
    step_id: &str,
    call_digest: &str,
    body: Value,
) {
    if mandate
        .inflight
        .as_ref()
        .is_some_and(|(s, d)| s == step_id && d == call_digest)
    {
        settle_step(mandate, call_digest, StepOutcome::Committed(body));
    }
}

/// The call of the step in flight never left Vauban: the step may run again.
/// Tests only: production settles through [`settle_inflight`].
#[cfg(test)]
pub fn rollback_inflight(mandate: &mut MandateState) {
    settle_inflight(mandate, StepOutcome::NotSent);
}

/// Settle whatever step is in flight (legacy `Commit` / `Rollback` verbs).
pub fn settle_inflight(mandate: &mut MandateState, outcome: StepOutcome) -> bool {
    match mandate.inflight.clone() {
        Some((_, digest)) => settle_step(mandate, &digest, outcome),
        None => false,
    }
}

/// Multiset + precedence CheckStep (literal only).
///
/// A plan may hold the same call twice (check, change, check again): a
/// step still to run goes before the memorised answer of one that ran.
pub fn check_step(
    mandate: &mut MandateState,
    tool: &str,
    args: Option<&Value>,
) -> CheckStepOutcome {
    if mandate.interrupted.is_some() {
        return CheckStepOutcome::Deny {
            reason: REASON_MISSION_INTERRUPTED,
        };
    }
    let call_digest = digest_call_body(tool, args);
    let args_d = digest_args_raw(args);
    let null = (args_d == digest_args_raw(None)).then(|| null_args_digests(tool));
    let same_args = |s: &SealedStep| {
        s.args_digest == args_d
            || null
                .as_ref()
                .is_some_and(|(args, _)| &s.args_digest == args)
    };

    // Same (step, body) already answered: the last answer, no upstream.
    let same: Vec<&SealedStep> = mandate
        .steps
        .iter()
        .filter(|s| s.operation == tool && same_args(s))
        .collect();
    let replay = same
        .iter()
        .filter_map(|s| {
            let said = |digest: &String| mandate.results.get(&(s.step_id.clone(), digest.clone()));
            let cached = said(&call_digest).or_else(|| said(&null.as_ref()?.1))?;
            let rank = mandate.answered.iter().rposition(|a| a == &s.step_id);
            Some((rank, s, cached))
        })
        .max_by_key(|(rank, ..)| *rank)
        .map(|(_, s, cached)| CheckStepOutcome::Replay {
            step_id: s.step_id.clone(),
            cached: cached.clone(),
        });
    let to_run_again = same.iter().any(|s| !s.consumed);

    // One step at a time: until the step in flight is settled, a later step
    // could run before its predecessor succeeded, and a settle could land on
    // the wrong step. Not a drift: the agent retries.
    if mandate.inflight.is_some() {
        if let Some(replay) = replay.filter(|_| !to_run_again) {
            return replay;
        }
        return CheckStepOutcome::Deny {
            reason: "step_inflight",
        };
    }

    let consumed: HashSet<String> = mandate
        .steps
        .iter()
        .filter(|s| s.consumed)
        .map(|s| s.step_id.clone())
        .collect();

    let mut candidates: Vec<usize> = Vec::new();
    for (i, s) in mandate.steps.iter().enumerate() {
        if s.consumed {
            continue;
        }
        if s.operation != tool {
            continue;
        }
        if s.mode != BindingMode::Literal {
            return CheckStepOutcome::Deny {
                reason: "mode_not_supported",
            };
        }
        if !same_args(s) {
            continue;
        }
        if s.predecessors.iter().all(|p| consumed.contains(p)) {
            candidates.push(i);
        }
    }

    if candidates.is_empty() {
        if let Some(replay) = replay {
            return replay;
        }
        if all_steps_done(mandate) {
            return CheckStepOutcome::Deny {
                reason: REASON_MISSION_DONE,
            };
        }
        // Wrong args for a declared operation → explicit drift deny.
        let op_declared = mandate
            .steps
            .iter()
            .any(|s| s.operation == tool && !s.consumed);
        if op_declared {
            return CheckStepOutcome::Deny {
                reason: "args_mismatch_or_precedence",
            };
        }
        return CheckStepOutcome::Deny {
            reason: "step_not_in_contract",
        };
    }

    // Deterministic: lowest step_id among candidates.
    candidates.sort_by_key(|&i| mandate.steps[i].step_id.clone());
    let idx = candidates[0];
    let step_id = mandate.steps[idx].step_id.clone();
    mandate.steps[idx].consumed = true;
    mandate.inflight = Some((step_id.clone(), call_digest.clone()));
    CheckStepOutcome::Allow {
        step_id,
        call_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Audit: a failed step counted as done and let the next one run.
    #[test]
    fn a_failed_step_unlocks_nothing() {
        let body = json!({"result": {"isError": true}});
        for (chained, over) in [(true, true), (false, false)] {
            let mut contract = sample_contract();
            if !chained {
                contract.edges.clear();
            }
            let mut m = seal_mandate("M", "s", "a", &contract, 0.0).unwrap();
            let first = json!({"message": "seal-1"});
            let CheckStepOutcome::Allow { call_digest, .. } =
                check_step(&mut m, "echo", Some(&first))
            else {
                panic!("the first step runs");
            };
            let outcome = StepOutcome::Failed(body.clone());
            assert_eq!(settle_step(&mut m, &call_digest, outcome), over);
            assert_eq!(all_steps_done(&m), over, "a new plan can replace it");
            match check_step(&mut m, "get_time", Some(&json!({}))) {
                CheckStepOutcome::Deny { reason } => {
                    assert!(chained);
                    assert_eq!(reason, REASON_MISSION_INTERRUPTED);
                }
                CheckStepOutcome::Allow { .. } => assert!(!chained, "free order goes on"),
                CheckStepOutcome::Replay { .. } => panic!("never ran"),
            }
            if !chained {
                // The failed step is not run again: its answer is repeated.
                let again = check_step(&mut m, "echo", Some(&first));
                assert!(matches!(again, CheckStepOutcome::Replay { cached, .. } if cached == body));
            }
        }
    }

    /// Audit: a link to a step the plan does not have was ignored, and the
    /// order the approver read was not enforced.
    #[test]
    fn an_order_that_cannot_be_followed_is_refused() {
        let plan = |edges: Value, precedes: Value| {
            let step = |id: &str, precedes: Value| {
                json!({"step_id": id, "operation": "echo", "intent": "Echo one message",
                    "mode": "literal", "arguments": {}, "precedes": precedes})
            };
            parse_contract(&json!({"approval": "mission", "edges": edges,
                "steps": [step("1", precedes), step("2", json!([]))]}))
        };
        assert!(plan(json!([["1", "2"]]), json!([])).is_ok());
        assert!(plan(json!([]), json!(["2"])).is_ok());
        for (edges, precedes) in [
            (json!([["1", "3"]]), json!([])),
            (json!([["backup", "2"]]), json!([])),
            (json!([["1 ", "2"]]), json!([])),
            (json!([]), json!(["9"])),
        ] {
            assert_eq!(
                plan(edges, precedes).unwrap_err(),
                "invalid_contract: order names an unknown step_id"
            );
        }
        for (edges, precedes) in [
            (json!([["1", "2"], ["2", "1"]]), json!([])),
            (json!([["1", "1"]]), json!([])),
            (json!([["1", "2"]]), json!(["2"])),
        ] {
            assert_eq!(
                plan(edges, precedes).unwrap_err(),
                "invalid_contract: steps wait for each other"
            );
        }
    }

    /// Audit: such a plan was listed, and no approval could ever seal it.
    #[test]
    fn attack_a_plan_with_a_nul_is_never_queued() {
        let plan = |field: &str, text: &str| {
            let mut step = json!({"step_id": "1", "operation": "echo",
                "intent": "Echo one message", "mode": "literal", "arguments": {"a": "\0"}});
            step[field] = json!(text);
            parse_contract(&json!({"approval": "mission", "steps": [step]}))
        };
        for (field, good, bad) in [
            ("step_id", "2", "2\0"),
            ("operation", "run", "r\0un"),
            ("intent", "Echo one\nmessage", "\0Echo one message"),
        ] {
            assert!(plan(field, good).is_ok(), "{field}");
            assert_eq!(
                plan(field, bad).unwrap_err(),
                "invalid_contract: NUL character in a step"
            );
        }
    }

    fn sample_contract() -> Contract {
        Contract {
            approval: ApprovalKind::Mission,
            edges: vec![["1".into(), "2".into()]],
            steps: vec![
                ContractStep {
                    step_id: "1".into(),
                    operation: "echo".into(),
                    intent: "Say hello to the lab upstream".into(),
                    mode: BindingMode::Literal,
                    arguments: json!({"message": "seal-1"}),
                    precedes: vec![],
                },
                ContractStep {
                    step_id: "2".into(),
                    operation: "get_time".into(),
                    intent: "Fetch UTC clock after echo".into(),
                    mode: BindingMode::Literal,
                    arguments: json!({}),
                    precedes: vec![],
                },
            ],
        }
    }

    #[test]
    fn raw_digest_differs_from_redacted_bait() {
        // Secret-shaped key still hashed as raw (redact would strip).
        let a = digest_args_raw(Some(&json!({"password": "alpha"})));
        let b = digest_args_raw(Some(&json!({"password": "beta"})));
        assert_ne!(a, b, "P0: raw digest must catch secret bait-and-switch");
    }

    #[test]
    fn check_step_literal_chain_and_drift() {
        let c = sample_contract();
        let mut m = seal_mandate("m1", "sess", "asset", &c, 1_000.0).unwrap();
        assert!((m.expires_at - 1_000.0 - MISSION_TTL_DEFAULT_SECS).abs() < 0.1);

        assert!(matches!(
            check_step(&mut m, "get_time", Some(&json!({}))),
            CheckStepOutcome::Deny { .. }
        ));

        assert!(matches!(
            check_step(&mut m, "echo", Some(&json!({"message": "wrong"}))),
            CheckStepOutcome::Deny {
                reason: "args_mismatch_or_precedence"
            }
        ));

        assert!(matches!(
            check_step(&mut m, "echo", Some(&json!({"message": "seal-1"}))),
            CheckStepOutcome::Allow { .. }
        ));
        // Simulate successful upstream.
        let dig = digest_call_body("echo", Some(&json!({"message": "seal-1"})));
        commit_step_result(&mut m, "1", &dig, json!({"result": {"ok": true}}));

        assert!(matches!(
            check_step(&mut m, "get_time", Some(&json!({}))),
            CheckStepOutcome::Allow { .. }
        ));
    }

    #[test]
    fn idempotent_replay_returns_cached_not_second_allow() {
        let c = sample_contract();
        let mut m = seal_mandate("m1", "sess", "asset", &c, 1_000.0).unwrap();
        let args = json!({"message": "seal-1"});
        let allow = check_step(&mut m, "echo", Some(&args));
        let CheckStepOutcome::Allow {
            step_id,
            call_digest,
        } = allow
        else {
            panic!("expected Allow");
        };
        let body = json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"hi"}]}});
        commit_step_result(&mut m, &step_id, &call_digest, body.clone());

        match check_step(&mut m, "echo", Some(&args)) {
            CheckStepOutcome::Replay { cached, .. } => assert_eq!(cached, body),
            other => panic!("expected Replay, got {other:?}"),
        }
    }

    fn plan_of(tools: &[(&str, &str)], edges: &[[&str; 2]]) -> MandateState {
        let steps: Vec<Value> = tools
            .iter()
            .map(|(id, op)| {
                json!({"step_id": id, "operation": op, "arguments": {}, "mode": "literal",
                       "intent": "Look, act, then look again"})
            })
            .collect();
        let raw = json!({"approval": "mission", "steps": steps, "edges": edges});
        seal_mandate("m1", "s", "a", &parse_contract(&raw).unwrap(), 0.0).unwrap()
    }

    /// Run `tool` and answer it with `body`.
    fn run(m: &mut MandateState, tool: &str, body: &str) -> String {
        match check_step(m, tool, None) {
            CheckStepOutcome::Allow {
                step_id,
                call_digest,
            } => {
                settle_step(m, &call_digest, StepOutcome::Committed(json!(body)));
                step_id
            }
            other => panic!("{tool}: {other:?}"),
        }
    }

    #[test]
    fn a_call_without_arguments_is_the_step_with_none() {
        for args in [None, Some(Value::Null), Some(json!({}))] {
            let mut m = plan_of(&[("1", "get_time")], &[]);
            let out = check_step(&mut m, "get_time", args.as_ref());
            assert!(matches!(out, CheckStepOutcome::Allow { .. }), "{args:?}");
            assert_eq!(digest_args_raw(args.as_ref()), digest_args_raw(None));
            assert_eq!(
                digest_call_body("t", args.as_ref()),
                digest_call_body("t", None)
            );
        }
        // A plan that leaves `arguments` out is the same plan.
        let raw = json!({"approval": "mission", "steps": [{"step_id": "1",
            "operation": "get_time", "intent": "Fetch the clock", "mode": "literal"}]});
        let c = parse_contract(&raw).unwrap();
        let mut m = seal_mandate("m1", "s", "a", &c, 0.0).unwrap();
        assert_eq!(run(&mut m, "get_time", "now"), "1");
        // Anything else is another call.
        assert_ne!(digest_args_raw(Some(&json!([]))), digest_args_raw(None));
        assert_ne!(
            digest_args_raw(Some(&json!({"a": null}))),
            digest_args_raw(None)
        );
    }

    /// A mission stored by the version that hashed a call without
    /// `arguments` over `null`, and a peer still running it: the digests
    /// differ, the call does not. The legitimate call was a drift, and its
    /// visit was cut.
    #[test]
    fn a_mission_of_the_version_before_still_runs_and_settles() {
        // Frozen: what that version (fd98fe58) computed.
        let old = null_args_digests("get_time");
        assert_eq!(
            (old.0.as_str(), old.1.as_str()),
            (
                "b08703c8875018b90cac397d63423a3ef0b66f8ef4c21a627dc8d35b88a72e8a",
                "159de541822f83c28a49ebd284fd57bb9657e117c032b4a46a7ee65a1c58214e",
            )
        );
        assert_ne!(old.0, digest_args_raw(None));
        let stored = || {
            let mut m = plan_of(&[("1", "get_time"), ("2", "other")], &[]);
            m.steps[0].args_digest = null_args_digests("get_time").0;
            m
        };
        let now = digest_call_body("get_time", None);
        // The step runs; either version settles it, once.
        for settled_as in [&now, &old.1] {
            let mut m = stored();
            let out = check_step(&mut m, "get_time", None);
            assert!(matches!(out, CheckStepOutcome::Allow { .. }), "{out:?}");
            let done = StepOutcome::Committed(json!("noon"));
            // Another step's digest settles nothing.
            settle_step(&mut m, &digest_call_body("other", None), done.clone());
            assert!(m.inflight.is_some());
            settle_step(&mut m, settled_as, done);
            assert!(m.inflight.is_none());
            let again = check_step(&mut m, "get_time", Some(&json!({})));
            assert!(
                matches!(again, CheckStepOutcome::Replay { .. }),
                "{again:?}"
            );
        }
        // In flight, or answered, when the version changed.
        let mut m = stored();
        m.steps[0].consumed = true;
        m.inflight = Some(("1".into(), old.1.clone()));
        settle_step(&mut m, &now, StepOutcome::Committed(json!("noon")));
        assert_eq!(m.results.get(&("1".into(), old.1)), Some(&json!("noon")));
        let again = check_step(&mut m, "get_time", None);
        assert!(
            matches!(again, CheckStepOutcome::Replay { .. }),
            "{again:?}"
        );
        // Real arguments are still another call.
        let out = check_step(&mut stored(), "get_time", Some(&json!({"tz": "UTC"})));
        assert!(matches!(out, CheckStepOutcome::Deny { .. }), "{out:?}");
    }

    /// Check, change, check again: the second check runs, and what is said
    /// again afterwards is the last answer.
    #[test]
    fn a_call_planned_twice_runs_twice() {
        let edges = [["1", "2"], ["2", "3"]];
        let mut m = plan_of(
            &[("1", "status"), ("2", "restart"), ("3", "status")],
            &edges,
        );
        let replay = |m: &mut MandateState| match check_step(m, "status", None) {
            CheckStepOutcome::Replay { step_id, cached } => (step_id, cached),
            other => panic!("{other:?}"),
        };
        assert_eq!(run(&mut m, "status", "old"), "1");
        // Its second run waits for step 2: until then it is a retry.
        assert_eq!(replay(&mut m), ("1".to_string(), json!("old")));
        let CheckStepOutcome::Allow { call_digest, .. } = check_step(&mut m, "restart", None)
        else {
            panic!("the change runs");
        };
        // The old answer is not given while the change runs.
        assert_eq!(
            check_step(&mut m, "status", None),
            CheckStepOutcome::Deny {
                reason: "step_inflight"
            }
        );
        settle_step(&mut m, &call_digest, StepOutcome::Committed(json!("done")));
        let mut m: MandateState =
            serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(run(&mut m, "status", "new"), "3");
        assert!(all_steps_done(&m));
        assert_eq!(replay(&mut m), ("3".to_string(), json!("new")));
    }

    /// A mission stored before the order of the answers was kept.
    #[test]
    fn a_mission_without_the_order_of_its_answers_still_replays() {
        let mut m = plan_of(&[("1", "status"), ("2", "restart")], &[]);
        run(&mut m, "status", "old");
        let mut stored = serde_json::to_value(&m).unwrap();
        stored.as_object_mut().unwrap().remove("answered");
        let mut m: MandateState = serde_json::from_value(stored).unwrap();
        assert!(matches!(
            check_step(&mut m, "status", None),
            CheckStepOutcome::Replay { cached, .. } if cached == json!("old")
        ));
    }

    #[test]
    fn rollback_inflight_allows_retry() {
        let c = sample_contract();
        let mut m = seal_mandate("m1", "sess", "asset", &c, 1_000.0).unwrap();
        let args = json!({"message": "seal-1"});
        assert!(matches!(
            check_step(&mut m, "echo", Some(&args)),
            CheckStepOutcome::Allow { .. }
        ));
        rollback_inflight(&mut m);
        assert!(matches!(
            check_step(&mut m, "echo", Some(&args)),
            CheckStepOutcome::Allow { .. }
        ));
    }

    #[test]
    fn pep_inactive_after_all_steps_done() {
        let c = sample_contract();
        let mut m = seal_mandate("m1", "sess", "asset", &c, 1_000.0).unwrap();
        assert!(pep_mandate_active(&m));
        let args = json!({"message": "seal-1"});
        let CheckStepOutcome::Allow {
            step_id,
            call_digest,
        } = check_step(&mut m, "echo", Some(&args))
        else {
            panic!("expected Allow");
        };
        commit_step_result(&mut m, &step_id, &call_digest, json!({"ok": true}));
        assert!(pep_mandate_active(&m), "second step still open");
        let CheckStepOutcome::Allow {
            step_id,
            call_digest,
        } = check_step(&mut m, "get_time", Some(&json!({})))
        else {
            panic!("expected Allow");
        };
        commit_step_result(&mut m, &step_id, &call_digest, json!({"ok": true}));
        assert!(all_steps_done(&m));
        assert!(!pep_mandate_active(&m));
        assert!(!pep_enter_hitl(false, Some(&m)));
        assert!(pep_enter_hitl(true, Some(&m)));
        assert!(!pep_treat_as_require_plan(false, Some(&m)));
        assert!(pep_treat_as_require_plan(true, Some(&m)));
        assert!(!pep_enter_hitl(false, None));
        assert_eq!(
            plan_mandate_pdp(None, false, &json!({})),
            MandatePdpPlan::NoMandate
        );
        assert_eq!(
            plan_mandate_pdp(Some(&m), false, &json!({})),
            MandatePdpPlan::Inactive
        );
        let replace_params = json!({
            "arguments": {
                "vauban": {
                    "story": { "summary": "ten chars.." },
                    "contract": { "approval": "mission" }
                }
            }
        });
        assert_eq!(
            plan_mandate_pdp(Some(&m), true, &replace_params),
            MandatePdpPlan::Replace
        );
        assert_eq!(
            plan_mandate_pdp(Some(&m), false, &replace_params),
            MandatePdpPlan::Inactive
        );
    }

    #[test]
    fn binding_mode_as_str_covers_v1_and_later() {
        assert_eq!(BindingMode::Literal.as_str(), "literal");
        assert_eq!(BindingMode::Constrained.as_str(), "constrained");
        assert_eq!(BindingMode::Derived.as_str(), "derived");
    }

    #[test]
    fn plan_mandate_pdp_checkstep_while_in_progress() {
        let c = sample_contract();
        let m = seal_mandate("m1", "sess", "asset", &c, 1_000.0).unwrap();
        assert_eq!(
            plan_mandate_pdp(Some(&m), false, &json!({})),
            MandatePdpPlan::CheckStep
        );
        assert!(pep_enter_hitl(false, Some(&m)));
        assert!(pep_treat_as_require_plan(false, Some(&m)));
    }

    fn hello_then_secret_replace_params() -> Value {
        json!({
            "name": "read_demo_file",
            "arguments": {
                "name": "secret.txt",
                "vauban": {
                    "story": {
                        "summary": "Read the lab secret file after hello.",
                        "context": "Local MCP lab after all_steps_done of hello.txt.",
                        "objective": "Queue a new HITL for secret.txt only.",
                        "risks": "Reusing the hello mandate would -32033 this call."
                    },
                    "contract": {
                        "approval": "mission",
                        "steps": [{
                            "step_id": "1",
                            "operation": "read_demo_file",
                            "intent": "Read the sealed lab secret file now",
                            "mode": "literal",
                            "arguments": {"name": "secret.txt"}
                        }]
                    }
                }
            }
        })
    }

    /// Mid-mission: a new Story+Contract is still CheckStep (the PEP
    /// must not Replace until `all_steps_done`). After commit, the
    /// same hello→secret payload is Replace.
    #[test]
    fn plan_mandate_pdp_hello_then_secret_replace_only_when_done() {
        let c = parse_contract(&json!({
            "approval": "mission",
            "edges": [],
            "steps": [{
                "step_id": "1",
                "intent": "Read the sealed lab hello file now",
                "operation": "read_demo_file",
                "mode": "literal",
                "arguments": {"name": "hello.txt"}
            }]
        }))
        .unwrap();
        let mut m = seal_mandate("m-hello", "sess", "asset", &c, 1_000.0).unwrap();
        let params = hello_then_secret_replace_params();
        assert_eq!(
            plan_mandate_pdp(Some(&m), true, &params),
            MandatePdpPlan::CheckStep,
            "unconsumed hello mandate + new secret Seal must stay CheckStep"
        );
        let args = json!({"name": "hello.txt"});
        let CheckStepOutcome::Allow {
            step_id,
            call_digest,
        } = check_step(&mut m, "read_demo_file", Some(&args))
        else {
            panic!("expected Allow");
        };
        commit_step_result(&mut m, &step_id, &call_digest, json!({"ok": true}));
        assert!(all_steps_done(&m));
        assert_eq!(
            plan_mandate_pdp(Some(&m), true, &params),
            MandatePdpPlan::Replace,
            "after hello all_steps_done, secret Story+Contract must Replace"
        );
    }

    #[test]
    fn parse_contract_rejects_shape_and_modes() {
        assert!(parse_contract(&json!("nope")).is_err());
        assert!(parse_contract(&json!({"approval":"mission","steps":[]})).is_err());
        let too_many = (0..65)
            .map(|i| {
                json!({
                    "step_id": format!("{i}"),
                    "operation": "echo",
                    "intent": "ten chars..",
                    "mode": "literal",
                    "arguments": {}
                })
            })
            .collect::<Vec<_>>();
        assert!(parse_contract(&json!({"approval":"mission","steps": too_many})).is_err());
        assert!(
            parse_contract(&json!({
                "approval":"mission",
                "steps":[{
                    "step_id":"",
                    "operation":"echo",
                    "intent":"ten chars..",
                    "mode":"literal",
                    "arguments":{}
                }]
            }))
            .is_err()
        );
        assert!(parse_contract(&json!({
            "approval":"mission",
            "steps":[
                {"step_id":"1","operation":"echo","intent":"ten chars..","mode":"literal","arguments":{}},
                {"step_id":"1","operation":"echo","intent":"ten chars..","mode":"literal","arguments":{}}
            ]
        }))
        .is_err());
        assert!(
            parse_contract(&json!({
                "approval":"mission",
                "steps":[{
                    "step_id":"1",
                    "operation":"",
                    "intent":"ten chars..",
                    "mode":"literal",
                    "arguments":{}
                }]
            }))
            .is_err()
        );
        assert!(
            parse_contract(&json!({
                "approval":"mission",
                "steps":[{
                    "step_id":"1",
                    "operation":"echo",
                    "intent":"short",
                    "mode":"literal",
                    "arguments":{}
                }]
            }))
            .is_err()
        );
        assert!(
            parse_contract(&json!({
                "approval":"mission",
                "steps":[{
                    "step_id":"1",
                    "operation":"echo",
                    "intent":"ten chars..",
                    "mode":"constrained",
                    "arguments":{}
                }]
            }))
            .is_err()
        );
        let ok = parse_contract(&json!({
            "approval":"mission",
            "edges":[["1","2"]],
            "steps":[
                {"step_id":"1","operation":"echo","intent":"ten chars..","mode":"literal","arguments":{"m":"a"}},
                {"step_id":"2","operation":"get_time","intent":"ten chars..","mode":"literal","arguments":{}}
            ]
        }))
        .unwrap();
        let sealed = seal_mandate("m", "s", "a", &ok, 1.0).unwrap();
        assert_eq!(sealed.steps[1].predecessors, vec!["1".to_string()]);
        assert!(
            parse_story(&json!({
                "summary": "0123456789",
                "context": "0123456789",
                "objective": "0123456789",
                "risks": "x".repeat(501)
            }))
            .is_err()
        );
        let story = parse_story(&json!({
            "summary": "  ten chars.  ",
            "context": "  ten chars.  ",
            "objective": "  ten chars.  ",
            "risks": "  ten chars.  "
        }))
        .unwrap();
        assert_eq!(story.summary, "ten chars.");
        let _ = story_to_json(&story);
        strip_vauban_from_rpc_body(&mut json!({"params":{"arguments":"not-obj"}}));
        assert_eq!(strip_vauban_args(&json!("x")), json!("x"));
        let _ = digest_args_raw(None);
        let _ = digest_call_body("echo", None);
        assert!(seal_mandate("", "s", "a", &ok, 1.0).is_err());
        let _ = is_expired(&sealed, 0.0);
        rollback_inflight(&mut seal_mandate("m", "s", "a", &ok, 1.0).unwrap());
        let mut m = seal_mandate("m", "s", "a", &ok, 1.0).unwrap();
        m.steps[0].mode = BindingMode::Constrained;
        assert!(matches!(
            check_step(&mut m, "echo", Some(&json!({"m":"a"}))),
            CheckStepOutcome::Deny {
                reason: "mode_not_supported"
            }
        ));
        let mut ordered = seal_mandate("m", "s", "a", &ok, 1.0).unwrap();
        assert!(matches!(
            check_step(&mut ordered, "get_time", Some(&json!({}))),
            CheckStepOutcome::Deny {
                reason: "args_mismatch_or_precedence"
            }
        ));
        assert!(is_expired(&ordered, 1.0 + MISSION_TTL_DEFAULT_SECS + 1.0));
        commit_step_result(&mut ordered, "nope", "nope", json!({}));
        ordered.inflight = Some(("missing".into(), "x".into()));
        rollback_inflight(&mut ordered);
    }

    #[test]
    fn perimeter_drift_excludes_inflight_and_expiry() {
        assert!(is_perimeter_drift("args_mismatch_or_precedence"));
        assert!(is_perimeter_drift("step_not_in_contract"));
        assert!(is_perimeter_drift("mode_not_supported"));
        assert!(!is_perimeter_drift("step_inflight"));
        assert!(!is_perimeter_drift("mission_expired"));
    }

    #[test]
    fn step_inflight_is_deny_not_allow() {
        let c = sample_contract();
        let mut m = seal_mandate("m1", "sess", "asset-uuid", &c, 1_000.0).unwrap();
        let args = json!({"message": "seal-1"});
        assert!(matches!(
            check_step(&mut m, "echo", Some(&args)),
            CheckStepOutcome::Allow { .. }
        ));
        assert!(matches!(
            check_step(&mut m, "echo", Some(&args)),
            CheckStepOutcome::Deny {
                reason: "step_inflight"
            }
        ));
        assert!(!is_perimeter_drift("step_inflight"));
    }

    #[test]
    fn approval_step_rejected_until_p1() {
        let mut c = sample_contract();
        c.approval = ApprovalKind::Step;
        assert!(parse_contract(&serde_json::to_value(&c).unwrap()).is_err());
    }

    #[test]
    fn sealed_digest_binds_asset_id() {
        let c = sample_contract();
        let a = seal_mandate("m1", "sess", "asset-aaa", &c, 1_000.0).unwrap();
        let b = seal_mandate("m1", "sess", "asset-bbb", &c, 1_000.0).unwrap();
        assert_ne!(
            a.sealed_digest, b.sealed_digest,
            "sealed_digest must bind asset UUID, not a generic label"
        );
    }

    #[test]
    fn story_shape_accepts_and_rejects() {
        let ok = parse_story(&json!({
            "summary": "Run a short lab echo then clock check.",
            "context": "Local MCP lab asset used for Mission Seal demos.",
            "objective": "Prove sealed steps succeed and drift is denied.",
            "risks": "Wrong Approve would allow the declared echo/get_time only."
        }))
        .unwrap();
        assert!(ok.summary.contains("lab echo"));

        assert!(parse_story(&json!({"summary": "too short"})).is_err());
        assert!(parse_story(&json!("just a string")).is_err());
    }

    #[test]
    fn extract_prefers_arguments_vauban_over_meta() {
        let params = json!({
            "name": "read_demo_file",
            "arguments": {
                "name": "hello.txt",
                "vauban": {
                    "story": { "summary": "from arguments vauban story field here" },
                    "contract": { "approval": "mission" }
                }
            },
            "_meta": {
                "vauban": {
                    "story": { "summary": "from meta only should lose" },
                    "contract": { "approval": "ignored" }
                }
            }
        });
        assert_eq!(
            extract_story(&params).unwrap()["summary"],
            "from arguments vauban story field here"
        );
        assert_eq!(extract_contract(&params).unwrap()["approval"], "mission");
    }

    #[test]
    fn extract_falls_back_to_meta_vauban() {
        let params = json!({
            "name": "echo",
            "arguments": { "message": "hi" },
            "_meta": {
                "vauban": {
                    "story": { "summary": "meta story path for curl and demo" },
                    "contract": { "approval": "mission" }
                }
            }
        });
        assert!(
            extract_story(&params).unwrap()["summary"]
                .as_str()
                .unwrap()
                .contains("meta story")
        );
        assert_eq!(extract_contract(&params).unwrap()["approval"], "mission");
    }

    #[test]
    fn strip_vauban_leaves_tool_args() {
        let args = json!({ "name": "hello.txt", "vauban": { "story": {} } });
        let stripped = strip_vauban_args(&args);
        assert_eq!(stripped, json!({ "name": "hello.txt" }));
        let mut body = json!({
            "method": "tools/call",
            "params": { "name": "read_demo_file", "arguments": args }
        });
        strip_vauban_from_rpc_body(&mut body);
        assert_eq!(body["params"]["arguments"], json!({ "name": "hello.txt" }));
    }

    /// `_meta.vauban` (Story, Contract, pending_id) must
    /// never reach the upstream; foreign `_meta` keys are relayed.
    #[test]
    fn strip_vauban_removes_meta_vauban_keeps_other_meta() {
        let mut body = json!({
            "method": "tools/call",
            "params": {
                "name": "t",
                "arguments": { "a": 1 },
                "_meta": { "vauban": { "story": "secret" }, "progressToken": 3 }
            }
        });
        strip_vauban_from_rpc_body(&mut body);
        assert_eq!(body["params"]["_meta"], json!({ "progressToken": 3 }));
        assert_eq!(body["params"]["arguments"], json!({ "a": 1 }));

        let mut only_vauban = json!({
            "params": { "_meta": { "vauban": { "pending_id": "p" } } }
        });
        strip_vauban_from_rpc_body(&mut only_vauban);
        assert!(only_vauban["params"].get("_meta").is_none());

        let mut empty_meta = json!({ "params": { "_meta": {} } });
        strip_vauban_from_rpc_body(&mut empty_meta);
        assert_eq!(empty_meta["params"]["_meta"], json!({}));

        let mut odd_meta = json!({ "params": { "_meta": "x" } });
        strip_vauban_from_rpc_body(&mut odd_meta);
        assert_eq!(odd_meta["params"]["_meta"], "x");

        let mut no_params = json!({ "method": "tools/list" });
        strip_vauban_from_rpc_body(&mut no_params);
        assert_eq!(no_params, json!({ "method": "tools/list" }));
    }

    #[test]
    fn mandate_state_json_roundtrip_tuple_results() {
        let contract = parse_contract(&json!({
            "approval": "mission",
            "steps": [{
                "step_id": "1",
                "intent": "Echo a sealed lab message now",
                "operation": "echo",
                "mode": "literal",
                "arguments": { "message": "hi" }
            }]
        }))
        .unwrap();
        let mut m = seal_mandate("m1", "s1", "a1", &contract, 1_000.0).unwrap();
        m.results
            .insert(("1".into(), "deadbeef".into()), json!({"ok": true}));
        let v = serde_json::to_value(&m).unwrap();
        let back: MandateState = serde_json::from_value(v).unwrap();
        assert_eq!(back.mandate_id, "m1");
        assert_eq!(
            back.results.get(&("1".into(), "deadbeef".into())),
            Some(&json!({"ok": true}))
        );
    }

    /// Whatever the agent names its step, its kept answer is found again
    /// once access has restarted: the call sent again is a replay, not a
    /// step out of the contract.
    #[test]
    fn attack_a_step_id_holding_the_separator_keeps_its_answer() {
        for id in ["a\u{1f}b", "\u{1f}", "a\u{1f}\u{1f}", "\u{1f}deadbeef"] {
            let contract = parse_contract(&json!({
                "approval": "mission",
                "steps": [{
                    "step_id": id,
                    "intent": "Echo a sealed lab message now",
                    "operation": "echo",
                    "mode": "literal",
                    "arguments": { "message": "hi" }
                }]
            }))
            .unwrap();
            let mut m = seal_mandate("m1", "s1", "a1", &contract, 1_000.0).unwrap();
            let key = (m.steps[0].step_id.clone(), "deadbeef".to_string());
            m.results.insert(key, json!({"ok": true}));
            let stored = serde_json::to_string(&m).unwrap();
            let back: MandateState = serde_json::from_str(&stored).unwrap();
            assert_eq!(back.results, m.results, "{id:?}");
        }
    }

    /// A stored mandate whose memorised results are not a map is refused
    /// with an error that says what was expected, never read as empty.
    #[test]
    fn mandate_state_with_malformed_results_is_refused() {
        let contract = parse_contract(&json!({
            "approval": "mission",
            "steps": [{
                "step_id": "1",
                "intent": "Echo a sealed lab message now",
                "operation": "echo",
                "mode": "literal",
                "arguments": { "message": "hi" }
            }]
        }))
        .unwrap();
        let m = seal_mandate("m1", "s1", "a1", &contract, 1_000.0).unwrap();
        let mut v = serde_json::to_value(&m).unwrap();
        v["results"] = json!(["1", "deadbeef"]);
        let err = serde_json::from_value::<MandateState>(v)
            .unwrap_err()
            .to_string();
        assert!(err.contains("map of step_id\\x1fdigest -> JSON"), "{err}");
    }

    /// Contract `backup` then `drop`, `drop` only after `backup`.
    fn backup_then_drop() -> MandateState {
        let c = Contract {
            approval: ApprovalKind::Mission,
            edges: vec![["1".into(), "2".into()]],
            steps: vec![
                ContractStep {
                    step_id: "1".into(),
                    operation: "backup".into(),
                    intent: "Back up the production database".into(),
                    mode: BindingMode::Literal,
                    arguments: json!({"db": "prod"}),
                    precedes: vec![],
                },
                ContractStep {
                    step_id: "2".into(),
                    operation: "drop".into(),
                    intent: "Drop the production database after the backup".into(),
                    mode: BindingMode::Literal,
                    arguments: json!({"db": "prod"}),
                    precedes: vec![],
                },
            ],
        };
        seal_mandate("m", "s", "a", &c, 1_000.0).unwrap()
    }

    fn allow(m: &mut MandateState, tool: &str) -> String {
        match check_step(m, tool, Some(&json!({"db": "prod"}))) {
            CheckStepOutcome::Allow { call_digest, .. } => call_digest,
            other => panic!("{tool}: {other:?}"),
        }
    }

    fn deny(m: &mut MandateState, tool: &str) -> &'static str {
        match check_step(m, tool, Some(&json!({"db": "prod"}))) {
            CheckStepOutcome::Deny { reason } => reason,
            other => panic!("{tool}: {other:?}"),
        }
    }

    /// The reported attack: `backup` and `drop` sent together. `drop` waits
    /// while `backup` is in flight, and a failed `backup` cannot hand its
    /// slot to `drop`.
    #[test]
    fn a_successor_waits_while_its_predecessor_is_in_flight() {
        let mut m = backup_then_drop();
        let backup = allow(&mut m, "backup");
        assert_eq!(deny(&mut m, "drop"), "step_inflight");
        assert!(!is_perimeter_drift("step_inflight"));
        settle_step(&mut m, &backup, StepOutcome::NotSent);
        assert_eq!(
            deny(&mut m, "drop"),
            "args_mismatch_or_precedence",
            "backup never ran: drop is still out of order"
        );
        let backup = allow(&mut m, "backup");
        settle_step(&mut m, &backup, StepOutcome::Committed(json!({"ok": 1})));
        let drop = allow(&mut m, "drop");
        settle_step(&mut m, &drop, StepOutcome::Committed(json!({"ok": 2})));
        assert!(all_steps_done(&m));
    }

    /// A call that left Vauban with no known result is never sent again
    /// under the same approval: the mission is interrupted.
    #[test]
    fn an_unknown_outcome_interrupts_the_mission() {
        let mut m = backup_then_drop();
        let backup = allow(&mut m, "backup");
        assert!(settle_step(&mut m, &backup, StepOutcome::Unknown));
        assert_eq!(m.interrupted.as_deref(), Some("1"));
        assert!(m.inflight.is_none());
        assert!(all_steps_done(&m) && !pep_mandate_active(&m));
        assert_eq!(deny(&mut m, "backup"), REASON_MISSION_INTERRUPTED);
        assert_eq!(deny(&mut m, "drop"), REASON_MISSION_INTERRUPTED);
        assert!(!is_perimeter_drift(REASON_MISSION_INTERRUPTED));
    }

    #[test]
    fn a_settle_for_another_call_changes_nothing() {
        let mut m = backup_then_drop();
        let backup = allow(&mut m, "backup");
        let before = serde_json::to_value(&m).unwrap();
        for outcome in [
            StepOutcome::Committed(json!({})),
            StepOutcome::NotSent,
            StepOutcome::Unknown,
        ] {
            assert!(!settle_step(&mut m, "not-the-call", outcome));
        }
        assert_eq!(serde_json::to_value(&m).unwrap(), before);
        commit_step_result(&mut m, "2", &backup, json!({}));
        assert_eq!(serde_json::to_value(&m).unwrap(), before, "wrong step id");
        settle_step(&mut m, &backup, StepOutcome::Committed(json!({"ok": 1})));
        assert!(
            !settle_step(&mut m, &backup, StepOutcome::Unknown),
            "settled once"
        );
        assert!(m.interrupted.is_none());
    }

    #[test]
    fn outcomes_round_trip_on_the_wire() {
        for o in [
            StepOutcome::Committed(json!({"result": 1})),
            StepOutcome::Failed(json!({"error": 1})),
            StepOutcome::NotSent,
            StepOutcome::Unknown,
        ] {
            let body = match &o {
                StepOutcome::Committed(v) | StepOutcome::Failed(v) => v.to_string(),
                _ => String::new(),
            };
            assert_eq!(StepOutcome::from_wire(o.wire(), &body), Some(o));
        }
        assert_eq!(StepOutcome::from_wire("maybe", ""), None);
        // A body access cannot read keeps the outcome: still a failure.
        assert_eq!(
            StepOutcome::from_wire("failed", "{"),
            Some(StepOutcome::Failed(Value::Null))
        );
        assert_eq!(OUTCOME_FAILED, "failed");
        assert_eq!(OUTCOME_COMMITTED, "committed");
        assert_eq!(OUTCOME_NOT_SENT, "not_sent");
        assert_eq!(OUTCOME_UNKNOWN, "unknown");
    }

    /// Rows written before `interrupted` existed still load.
    #[test]
    fn a_mandate_stored_before_interruption_existed_loads() {
        let m = backup_then_drop();
        let mut v = serde_json::to_value(&m).unwrap();
        v.as_object_mut().unwrap().remove("interrupted");
        let back: MandateState = serde_json::from_value(v).unwrap();
        assert!(back.interrupted.is_none());
    }

    #[test]
    fn legacy_settles_act_on_the_step_in_flight() {
        let mut m = backup_then_drop();
        rollback_inflight(&mut m);
        assert!(
            !settle_inflight(&mut m, StepOutcome::Unknown),
            "nothing in flight"
        );
        allow(&mut m, "backup");
        rollback_inflight(&mut m);
        allow(&mut m, "backup");
        assert!(settle_inflight(&mut m, StepOutcome::Unknown));
    }

    fn run_of(m: &mut MandateState, run: &str, tool: &str) -> String {
        let id = m.mandate_id.clone();
        match check_run(m, &id, run, tool, None) {
            CheckStepOutcome::Allow { call_digest, .. } => call_digest,
            other => panic!("{tool}: {other:?}"),
        }
    }

    /// A settle delivered twice: the second one lands while the next run of
    /// the same call is in flight, and frees nothing.
    #[test]
    fn a_settle_delivered_twice_never_frees_the_next_run() {
        let mut m = plan_of(&[("1", "echo")], &[]);
        let digest = run_of(&mut m, "r1", "echo");
        let settle = |m: &mut MandateState, run: &str| {
            settle_run(m, "m1", run, &digest, StepOutcome::NotSent)
        };
        settle(&mut m, "r1");
        assert!(m.inflight.is_none(), "given back");
        run_of(&mut m, "r2", "echo");
        settle(&mut m, "r1");
        assert_eq!(
            m.inflight,
            Some(("1".into(), digest.clone())),
            "still in flight"
        );
        assert!(m.steps[0].consumed);
        settle(&mut m, "r2");
        assert!(m.inflight.is_none());
    }

    /// The answer of a mission that ended names it: the next mission, with
    /// the same call in flight, is left alone.
    #[test]
    fn a_late_answer_never_touches_the_next_mission() {
        let mut next = plan_of(&[("1", "echo")], &[]);
        next.mandate_id = "m2".into();
        let digest = run_of(&mut next, "r", "echo");
        for outcome in [StepOutcome::Unknown, StepOutcome::NotSent] {
            assert!(!settle_run(&mut next, "m1", "r", &digest, outcome));
            assert!(next.inflight.is_some() && next.interrupted.is_none());
        }
        assert_eq!(
            check_run(&mut next, "m1", "r2", "echo", None),
            CheckStepOutcome::Deny {
                reason: "mission_changed"
            }
        );
    }

    /// A call that arrives as the last step ends is no drift: the mission
    /// is over, and a step of it is still answered from memory.
    #[test]
    fn a_call_after_the_last_step_is_no_drift() {
        let mut m = plan_of(&[("1", "echo")], &[]);
        run(&mut m, "echo", "said");
        let CheckStepOutcome::Deny { reason } = check_step(&mut m, "other", None) else {
            panic!("never planned");
        };
        assert_eq!(reason, "mission_done");
        assert!(!is_perimeter_drift(reason) && !is_perimeter_drift("mission_changed"));
        assert!(matches!(
            check_step(&mut m, "echo", None),
            CheckStepOutcome::Replay { .. }
        ));
    }

    /// A mission stored before runs were named still loads, and settles.
    #[test]
    fn a_mission_stored_before_runs_were_named_loads() {
        let mut m = plan_of(&[("1", "echo")], &[]);
        let digest = run_of(&mut m, "", "echo");
        let mut stored = serde_json::to_value(&m).unwrap();
        stored.as_object_mut().unwrap().remove("inflight_run");
        let mut m: MandateState = serde_json::from_value(stored).unwrap();
        settle_run(
            &mut m,
            "m1",
            "",
            &digest,
            StepOutcome::Committed(json!("ok")),
        );
        assert!(all_steps_done(&m));
    }
}
