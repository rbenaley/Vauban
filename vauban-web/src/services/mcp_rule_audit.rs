//! A change of an access rule is in the audit log before it is made, whatever
//! its protocols: a rule gives a person, or an agent, what they reach. What
//! the audit does not confirm is not written, and a write that then fails is
//! corrected. A deletion is announced too: the rules that cover an asset add
//! up, so without the strictest one somebody may get more, or the same
//! without an approval. A group deleted takes its rules with it, and an asset
//! that joins or leaves a group changes the rules that cover it: both are
//! announced the same way. So are the asset itself and its edits.

use crate::AppState;
use crate::error::AppError;
use crate::ipc::AuditEvent;
use crate::services::audit::{announce, correct, correct_apart};
use crate::services::mcp_lost_answer::{Fate, Seen, answer_lost, edit_seen, look};
use crate::services::rule_revoke::RuleCohort;
use serde_json::Value;
use shared::messages::{AccessRuleData, AccessRuleInfo, AuditEventType};

/// What the administrator reads when the audit did not confirm the change.
pub const RULE_AUDIT_REFUSED: &str =
    "Nothing was saved: the audit log did not confirm this action. Try again.";

/// `reason` of the correction of a change the audit confirmed too late.
pub const NOT_APPLIED_AUDIT: &str = "audit_not_confirmed";
/// `reason` of the correction of a change vauban-access did not make.
pub const NOT_APPLIED_REFUSED: &str = "not_written";
/// `reason`, with `applied` null, of a change nobody can tell was made.
pub const OUTCOME_UNKNOWN: &str = "outcome_unknown";

/// What the administrator reads when the rules of a group cannot be read.
pub const RULES_UNREADABLE: &str =
    "The access rules of this group could not be read: nothing was changed. Try again.";

/// Shown when nobody can tell whether a group is gone.
pub const GROUP_DELETION_UNKNOWN: &str = "The answer was lost: the group may have been deleted. Look at the groups before you try again.";

/// A change of a rule, announced; [`Self::failed`] when it fails.
pub struct RuleChange {
    event_type: AuditEventType,
    details: Value,
    actor: String,
    made: Made,
    /// The rule it is about, and the visits it covers, before and after.
    covers: (String, Vec<RuleCohort>),
}

/// What tells, once a change failed, whether it was made all the same: the
/// answer of vauban-access may be lost after its write.
enum Made {
    /// A rule with these settings exists.
    Created(Box<AccessRuleData>),
    /// The rule has these settings, or is still the version `held`.
    Edited {
        uuid: String,
        held: String,
        data: Box<AccessRuleData>,
    },
    /// The rule is gone; `held` is the version announced.
    Deleted {
        uuid: String,
        held: String,
    },
    /// The rule of secrets is gone.
    SecretRuleGone(String),
    /// The user is in the group.
    Joined {
        group_id: i32,
        member_id: i32,
    },
    /// The user is no more in the group.
    Left {
        group_id: i32,
        member_id: i32,
    },
    /// The user group, or asset group, of this uuid is gone.
    UserGroupGone(String),
    AssetGroupGone(String),
    /// The MCP server is in the group (`true`), or no more.
    ServerGroup(bool),
    /// The asset names the server the line says.
    ServerMoved,
    /// The row of the MCP server, stamped `.1`, has the stamp `.2`.
    ServerEdited(
        uuid::Uuid,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ),
    /// The MCP server exists.
    ServerCreated(uuid::Uuid),
}

fn parsed(details: &str) -> Value {
    serde_json::from_str(details).unwrap_or(Value::Null)
}

const fn cohort(user_group_id: i32, asset_group_id: i32) -> RuleCohort {
    RuleCohort {
        user_group_id,
        asset_group_id,
    }
}

impl RuleChange {
    /// A rule about to be created. It has no identifier yet (`rule` null,
    /// `requested`): the line that follows its creation names it.
    #[must_use]
    pub fn creation(data: &AccessRuleData, actor: &str) -> Self {
        let whole = super::mcp_attribute_diff::mcp_rule_whole_details("", data);
        let mut details = parsed(&whole);
        details["rule"] = Value::Null;
        details["requested"] = true.into();
        Self {
            event_type: AuditEventType::AccessRuleCreated,
            details,
            actor: actor.to_string(),
            made: Made::Created(Box::new(data.clone())),
            covers: (
                data.name.clone(),
                vec![cohort(data.user_group_id, data.asset_group_id)],
            ),
        }
    }

    /// An edit of `before`: every setting it changes.
    #[must_use]
    pub fn edit(before: &AccessRuleInfo, data: &AccessRuleData, actor: &str) -> Self {
        use super::mcp_attribute_diff::{access_rule_updated_details, mcp_rule_changes, rule_data};
        let changes = mcp_rule_changes(&rule_data(before), data);
        let details = access_rule_updated_details(&before.uuid, &data.name, &changes);
        Self {
            event_type: AuditEventType::AccessRuleUpdated,
            details: parsed(&details),
            actor: actor.to_string(),
            made: Made::Edited {
                uuid: before.uuid.clone(),
                held: before.updated_at.clone(),
                data: Box::new(data.clone()),
            },
            covers: (
                data.name.clone(),
                vec![
                    cohort(before.user_group_id, before.asset_group_id),
                    cohort(data.user_group_id, data.asset_group_id),
                ],
            ),
        }
    }

    /// The deletion of `rule`, with all it said.
    #[must_use]
    pub fn deletion(rule: &AccessRuleInfo, actor: &str) -> Self {
        use super::mcp_attribute_diff::{mcp_rule_whole_details, rule_data};
        Self {
            event_type: AuditEventType::AccessRuleDeleted,
            details: parsed(&mcp_rule_whole_details(&rule.uuid, &rule_data(rule))),
            actor: actor.to_string(),
            made: Made::Deleted {
                uuid: rule.uuid.clone(),
                held: rule.updated_at.clone(),
            },
            covers: (
                rule.name.clone(),
                vec![cohort(rule.user_group_id, rule.asset_group_id)],
            ),
        }
    }

    /// The deletion of a rule of secrets, with all it said.
    #[must_use]
    pub fn secret_rule_deletion(
        rule: &shared::messages::SecretAccessRuleInfo,
        actor: &str,
    ) -> Self {
        Self {
            event_type: AuditEventType::SecretAccessRuleDeleted,
            details: serde_json::json!({"rule": rule.uuid, "rule_says": rule}),
            actor: actor.to_string(),
            made: Made::SecretRuleGone(rule.uuid.clone()),
            covers: Default::default(),
        }
    }

    /// The MCP server `asset` joins (`true`) or leaves the asset group.
    #[must_use]
    pub fn server_group(joins: bool, asset_group: &str, asset: &str, actor: &str) -> Self {
        Self {
            event_type: if joins {
                AuditEventType::AssetGroupMemberAdded
            } else {
                AuditEventType::AssetGroupMemberRemoved
            },
            details: serde_json::json!({"asset_group": asset_group, "asset": asset}),
            actor: actor.to_string(),
            made: Made::ServerGroup(joins),
            covers: Default::default(),
        }
    }

    /// The server behind an MCP asset changes; `details` of
    /// [`super::mcp_session::mcp_upstream_change_details`].
    #[must_use]
    pub fn server_moved(details: &str, actor: &str) -> Self {
        Self {
            event_type: AuditEventType::AssetUpdated,
            details: parsed(details),
            actor: actor.to_string(),
            made: Made::ServerMoved,
            covers: Default::default(),
        }
    }

    /// An edit of an MCP server that names the same one: its secret may be
    /// another. `before` and `now` are the stamps of its row.
    #[must_use]
    pub fn server_edited(
        asset: uuid::Uuid,
        (before, now): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
        actor: &str,
    ) -> Self {
        Self {
            event_type: AuditEventType::AssetUpdated,
            details: serde_json::json!({"asset": asset}),
            actor: actor.to_string(),
            made: Made::ServerEdited(asset, before, now),
            covers: Default::default(),
        }
    }

    /// The edit keeps a stored secret while the route or the identity of its
    /// server changes, and the user confirmed it: the line says so.
    #[must_use]
    pub fn route_change_confirmed(mut self, changed: &[&str]) -> Self {
        if !changed.is_empty() {
            self.details["secret_kept_over"] = serde_json::json!(changed);
        }
        self
    }

    /// An MCP server about to be created.
    #[must_use]
    pub fn server_created(asset: uuid::Uuid, name: &str, actor: &str) -> Self {
        Self {
            event_type: AuditEventType::AssetCreated,
            details: serde_json::json!({"asset": asset, "name": name}),
            actor: actor.to_string(),
            made: Made::ServerCreated(asset),
            covers: Default::default(),
        }
    }

    /// Asked through the API, with this key when it was a key: the line
    /// says so, like that of any other asset.
    #[must_use]
    pub fn over_the_api(mut self, key: Option<uuid::Uuid>) -> Self {
        self.details["via"] = "api".into();
        self.details["api_key_id"] = key.map(|k| k.to_string()).into();
        self
    }

    /// A user joins a user group.
    #[must_use]
    pub fn group_join(join: &GroupJoin<'_>) -> Self {
        let mut details = serde_json::json!({"group": join.group_uuid, "member": join.member_uuid});
        if let Some(cause) = join.cause {
            details["cause"] = cause.into();
        }
        Self {
            event_type: AuditEventType::GroupMemberAdded,
            details,
            actor: join.actor.to_string(),
            made: Made::Joined {
                group_id: join.group_id,
                member_id: join.member_id,
            },
            covers: Default::default(),
        }
    }

    /// A user leaves a user group.
    #[must_use]
    pub fn group_leave(left: &GroupJoin<'_>) -> Self {
        Self {
            event_type: AuditEventType::GroupMemberRemoved,
            details: serde_json::json!({"group": left.group_uuid, "member": left.member_uuid}),
            actor: left.actor.to_string(),
            made: Made::Left {
                group_id: left.group_id,
                member_id: left.member_id,
            },
            covers: Default::default(),
        }
    }

    /// The user group `group` is deleted, its rules with it.
    #[must_use]
    pub fn user_group_gone(group: &str, actor: &str) -> Self {
        Self {
            event_type: AuditEventType::GroupDeleted,
            details: serde_json::json!({"group": group}),
            actor: actor.to_string(),
            made: Made::UserGroupGone(group.to_string()),
            covers: Default::default(),
        }
    }

    /// The asset group `group` is deleted, its rules with it.
    #[must_use]
    pub fn asset_group_gone(group: &str, name: &str, actor: &str) -> Self {
        Self {
            event_type: AuditEventType::AssetGroupDeleted,
            details: serde_json::json!({"asset_group": group, "name": name}),
            actor: actor.to_string(),
            made: Made::AssetGroupGone(group.to_string()),
            covers: Default::default(),
        }
    }

    /// What names the deleted rule and its version to vauban-access.
    #[must_use]
    pub fn announced_rule(&self) -> Option<shared::messages::AnnouncedRule> {
        match &self.made {
            Made::Deleted { uuid, held } => Some(shared::messages::AnnouncedRule {
                uuid: uuid.clone(),
                updated_at: held.clone(),
            }),
            _ => None,
        }
    }

    fn line(&self) -> AuditEvent {
        AuditEvent::new(self.event_type, self.details.to_string()).user(self.actor.clone())
    }

    fn correction(&self, reason: &str) -> AuditEvent {
        let mut details = self.details.clone();
        details["applied"] = false.into();
        details["reason"] = reason.into();
        AuditEvent::new(self.event_type, details.to_string()).user(self.actor.clone())
    }

    /// `Err`: the audit did not confirm the change, which must not be made.
    pub async fn announce(&self, state: &AppState) -> Result<(), &'static str> {
        announce(state, self.line(), || self.correction(NOT_APPLIED_AUDIT))
            .await
            .map_err(|e| {
                tracing::error!(error = %e, details = %self.details, "action not changed: the audit did not confirm it");
                RULE_AUDIT_REFUSED
            })
    }

    /// The announced change was refused: it was not made.
    pub async fn not_written(&self, state: &AppState) {
        correct(state, self.correction(NOT_APPLIED_REFUSED)).await;
    }

    /// The announced change ended with `error`. A refusal is corrected. Any
    /// other error may be a lost answer: the rule is read again, and the log
    /// says "not applied" only of a change that was not made. `true`: the
    /// change was made, or may have been, and the visits must be looked at.
    pub async fn failed(&self, state: &AppState, error: &AppError) -> bool {
        self.fate(state, error).await != Fate::NotMade
    }

    /// [`Self::failed`], and the visits the rule covers end as after a change
    /// that was answered. The rest is looked at again.
    pub async fn failed_rule(&self, state: &AppState, error: &AppError, actor: &str) -> bool {
        let maybe_made = self.failed(state, error).await;
        if maybe_made {
            self.end_covered(state, actor).await;
        }
        maybe_made
    }

    /// End the MCP visits the changed rule covers, as `actor`'s decision, and
    /// look at the others again.
    pub async fn end_covered(&self, state: &AppState, actor: &str) {
        let by = super::session_termination::decided_by(state, actor).await;
        let (name, cohorts) = &self.covers;
        super::rule_revoke::revoke_sessions_for_rule_change(state, name, cohorts, by).await;
        super::mcp_recheck::notify_policy_changed(state, by).await;
    }

    /// [`Self::failed`], of a write of vauban-web's own.
    pub async fn write_failed(&self, state: &AppState, error: &diesel::result::Error) -> Fate<()> {
        self.told(state, !answer_lost(error)).await
    }

    /// [`Self::failed`], and what became of the change.
    pub async fn fate(&self, state: &AppState, error: &AppError) -> Fate<()> {
        self.told(state, Self::is_refusal(error)).await
    }

    fn is_refusal(error: &AppError) -> bool {
        match error {
            AppError::Conflict(_) | AppError::NotFound(_) => true,
            AppError::Ipc(said) => {
                said.contains(shared::mcp_policy::RULE_TOOLS_NOT_APPROVED)
                    || is_pair_taken(said)
                    || is_not_found(error)
            }
            AppError::Database(e) => !answer_lost(e),
            _ => false,
        }
    }

    /// The line of a change nobody can tell was made.
    fn doubt(&self) -> AuditEvent {
        let mut details = parsed(&self.correction(OUTCOME_UNKNOWN).details);
        details["applied"] = Value::Null;
        AuditEvent::new(self.event_type, details.to_string()).user(self.actor.clone())
    }

    async fn told(&self, state: &AppState, refused: bool) -> Fate<()> {
        let made = if refused {
            Some(false)
        } else {
            self.was_made(state).await
        };
        match made {
            Some(false) => self.not_written(state).await,
            Some(true) => {
                tracing::warn!(details = %self.details, "action changed although its answer was lost");
            }
            // The visits it may take away end next, and wait for nobody.
            None => correct_apart(state, self.doubt()),
        }
        match made {
            Some(true) => Fate::Made(()),
            Some(false) => Fate::NotMade,
            None => Fate::Unknown,
        }
    }

    /// `None`: it cannot be told.
    async fn was_made(&self, state: &AppState) -> Option<bool> {
        use super::mcp_attribute_diff::rule_data;
        let access = &state.access_client;
        match &self.made {
            Made::ServerGroup(joins) => {
                let said = |key: &str| self.details[key].as_str().unwrap_or_default();
                let (group, asset) = (said("asset_group"), said("asset"));
                settled("server in a group", || async {
                    let is_in = server_in(state, group, asset).await?;
                    Ok(Seen::made_or_before((is_in == *joins).then_some(())))
                })
                .await
            }
            Made::ServerMoved => {
                let asset = self.details["asset"].as_str().unwrap_or_default();
                let change = &self.details["changes"]["mcp_upstream"];
                settled("server of an asset", || async {
                    let now = server_of(state, asset).await?;
                    Ok(if now == change["after"] {
                        Seen::Made(())
                    } else if now == change["before"] {
                        Seen::Before
                    } else {
                        Seen::Other
                    })
                })
                .await
            }
            Made::ServerEdited(asset, before, now) => {
                settled("edit of a server", || {
                    edit_seen(state, *asset, (*before, *now))
                })
                .await
            }
            Made::ServerCreated(asset) => {
                settled("creation of a server", || async {
                    let made = server_exists(state, *asset).await?;
                    Ok(Seen::made_or_before(made.then_some(())))
                })
                .await
            }
            Made::Joined {
                group_id,
                member_id,
            } => {
                settled("member of a group", || async {
                    let groups = access.list_user_groups(*member_id).await;
                    let groups = groups.map_err(|e| e.to_string())?;
                    let is_in = groups.iter().any(|g| g.id == *group_id);
                    Ok(Seen::made_or_before(is_in.then_some(())))
                })
                .await
            }
            Made::Left {
                group_id,
                member_id,
            } => {
                settled("member out of a group", || async {
                    let groups = access.list_user_groups(*member_id).await;
                    let groups = groups.map_err(|e| e.to_string())?;
                    let is_out = !groups.iter().any(|g| g.id == *group_id);
                    Ok(Seen::made_or_before(is_out.then_some(())))
                })
                .await
            }
            Made::UserGroupGone(uuid) => {
                settled("deletion of a group", || async {
                    gone(access.get_vauban_group(uuid).await)
                })
                .await
            }
            Made::AssetGroupGone(uuid) => {
                settled("deletion of an asset group", || async {
                    gone(access.get_asset_group(uuid).await)
                })
                .await
            }
            Made::Deleted { uuid, .. } => {
                settled("deletion of a rule", || async {
                    gone(access.get_access_rule(uuid).await)
                })
                .await
            }
            Made::SecretRuleGone(uuid) => {
                settled("deletion of a rule of secrets", || async {
                    gone(access.get_secret_access_rule(uuid).await)
                })
                .await
            }
            Made::Edited { uuid, held, data } => {
                settled("edit of a rule", || async {
                    let now = access.get_access_rule(uuid).await;
                    let now = now.map_err(|e| e.to_string())?;
                    Ok(if now.updated_at == *held {
                        Seen::Before
                    } else if rule_data(&now) == **data {
                        Seen::Made(())
                    } else {
                        Seen::Other
                    })
                })
                .await
            }
            Made::Created(data) => {
                settled("creation of a rule", || async {
                    let rules = access.list_access_rules().await;
                    let rules = rules.map_err(|e| e.to_string())?;
                    let made = rules.iter().any(|r| rule_data(r) == **data);
                    Ok(Seen::made_or_before(made.then_some(())))
                })
                .await
            }
        }
    }
}

/// Whether a deletion was made, from a reading of what it deletes.
fn gone<T>(read: Result<T, AppError>) -> Result<Seen<()>, String> {
    match read {
        Ok(_) => Ok(Seen::Before),
        Err(e) if is_not_found(&e) => Ok(Seen::Made(())),
        Err(e) => Err(e.to_string()),
    }
}

/// Whether what `read` looks for was made; `None`: it cannot be told.
async fn settled<F, Fut>(what: &str, read: F) -> Option<bool>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<Seen<()>, String>>,
{
    match look(what, read).await {
        Fate::Made(()) => Some(true),
        Fate::NotMade => Some(false),
        Fate::Unknown => None,
    }
}

/// Whether the asset is in the group, by its row.
async fn server_in(state: &AppState, group: &str, asset: &str) -> Result<bool, String> {
    use crate::schema::{asset_asset_groups, asset_groups, assets};
    use diesel::dsl::{exists, select};
    use diesel::{ExpressionMethods, JoinOnDsl, QueryDsl};
    use diesel_async::RunQueryDsl;
    let id = |text: &str| uuid::Uuid::parse_str(text).map_err(|e| e.to_string());
    let (group, asset) = (id(group)?, id(asset)?);
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    select(exists(
        asset_asset_groups::table
            .inner_join(assets::table.on(assets::id.eq(asset_asset_groups::asset_id)))
            .inner_join(
                asset_groups::table.on(asset_groups::id.eq(asset_asset_groups::asset_group_id)),
            )
            .filter(assets::uuid.eq(asset))
            .filter(asset_groups::uuid.eq(group)),
    ))
    .get_result(&mut conn)
    .await
    .map_err(|e| e.to_string())
}

async fn server_exists(state: &AppState, asset: uuid::Uuid) -> Result<bool, String> {
    use crate::schema::assets;
    use diesel::dsl::{exists, select};
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    select(exists(assets::table.filter(assets::uuid.eq(asset))))
        .get_result(&mut conn)
        .await
        .map_err(|e| e.to_string())
}

/// The server the asset names now, as its audit line writes it.
async fn server_of(state: &AppState, asset: &str) -> Result<Value, String> {
    use crate::schema::assets;
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;
    let asset = uuid::Uuid::parse_str(asset).map_err(|e| e.to_string())?;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let (host, port, config): (String, i32, Value) = assets::table
        .filter(assets::uuid.eq(asset))
        .select((assets::hostname, assets::port, assets::connection_config))
        .first(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    Ok(super::mcp_session::upstream_said(&host, port, &config))
}

/// The refusal says a rule is already on these two groups.
#[must_use]
pub fn is_pair_taken(said: &str) -> bool {
    let said = said.to_lowercase();
    ["unique", "duplicate", "already exists"]
        .iter()
        .any(|word| said.contains(word))
}

/// Whether vauban-access said that it is not there, and not that it could
/// not look.
pub(crate) fn is_not_found(e: &AppError) -> bool {
    matches!(e, AppError::Ipc(said) if said.to_lowercase().contains("not found"))
}

/// Whether the user is in the group, by its row: for a change of member
/// whose answer from vauban-access was lost. `None`: it cannot be read.
pub async fn is_member(state: &AppState, group: i32, user: i32) -> Option<bool> {
    use crate::schema::user_groups;
    use diesel::dsl::{exists, select};
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;
    let mut conn = state.db_pool.get().await.ok()?;
    select(exists(
        user_groups::table
            .filter(user_groups::group_id.eq(group))
            .filter(user_groups::user_id.eq(user)),
    ))
    .get_result(&mut conn)
    .await
    .ok()
}

/// Whether the user joined the group, asked of a change whose answer was
/// lost and that may still be under way. `None`: it cannot be read.
pub async fn joined(state: &AppState, group: i32, user: i32) -> Option<bool> {
    settled("member given back", || async {
        let is_in = is_member(state, group, user).await;
        let is_in = is_in.ok_or("the members cannot be read")?;
        Ok(Seen::made_or_before(is_in.then_some(())))
    })
    .await
}

/// A user about to join a user group.
pub struct GroupJoin<'a> {
    pub group_uuid: &'a str,
    pub group_id: i32,
    pub member_uuid: &'a str,
    pub member_id: i32,
    /// Why, when no administrator asked for it.
    pub cause: Option<&'a str>,
    pub actor: &'a str,
}

/// Announce that a user joins a group. `Err`: the user must not be added.
pub async fn announce_group_join(
    state: &AppState,
    join: &GroupJoin<'_>,
) -> Result<RuleChange, &'static str> {
    let change = RuleChange::group_join(join);
    change.announce(state).await?;
    Ok(change)
}

/// The deletion of a group, in the audit log with that of each of its rules.
pub struct GroupDeletion {
    group: RuleChange,
    rules: Vec<RuleChange>,
}

impl GroupDeletion {
    /// Announce the deletion of `group` and of every rule that names
    /// `uuid`, and goes with it. `Err`: nothing may be deleted.
    pub async fn announce(
        state: &AppState,
        group: RuleChange,
        uuid: &str,
        actor: &str,
    ) -> Result<Self, &'static str> {
        // Every spelling of the uuid names the same group; one that is no
        // uuid names none, and vauban-access refuses it.
        let uuid = uuid::Uuid::parse_str(uuid).map_or_else(|_| uuid.to_string(), |g| g.to_string());
        let rules = state.access_client.list_access_rules().await.map_err(|e| {
            tracing::error!(error = %e, group = uuid, "group not deleted: its rules could not be read");
            RULES_UNREADABLE
        })?;
        let mut going = vec![];
        for rule in rules
            .iter()
            .filter(|r| r.asset_group_uuid == uuid || r.user_group_uuid == uuid)
        {
            going.push(RuleChange::deletion(rule, actor));
        }
        let secrets = state.access_client.list_secret_access_rules().await.map_err(|e| {
            tracing::error!(error = %e, group = uuid, "group not deleted: its rules of secrets could not be read");
            RULES_UNREADABLE
        })?;
        for rule in secrets
            .iter()
            .filter(|r| r.asset_group_uuid == uuid || r.user_group_uuid == uuid)
        {
            going.push(RuleChange::secret_rule_deletion(rule, actor));
        }
        for (n, change) in going.iter().chain([&group]).enumerate() {
            if let Err(said) = change.announce(state).await {
                for earlier in &going[..n] {
                    earlier.not_written(state).await;
                }
                return Err(said);
            }
        }
        Ok(Self {
            group,
            rules: going,
        })
    }

    /// The rules announced, for vauban-access, which refuses to delete any
    /// other.
    #[must_use]
    pub fn rules(&self) -> Vec<shared::messages::AnnouncedRule> {
        self.rules
            .iter()
            .filter_map(RuleChange::announced_rule)
            .collect()
    }

    /// Nothing was deleted.
    pub async fn not_written(&self, state: &AppState) {
        for change in self.rules.iter().chain([&self.group]) {
            change.not_written(state).await;
        }
    }

    /// What became of a deletion that ended with `error`: the line of each
    /// rule, and of the group, says so.
    pub async fn fate(&self, state: &AppState, error: &AppError) -> Fate<()> {
        let of_rules = async {
            for rule in &self.rules {
                rule.failed(state, error).await;
            }
        };
        let (fate, ()) = tokio::join!(self.group.fate(state, error), of_rules);
        fate
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Attack: a rule access could not read is not a rule that is gone: the
    /// log would call it deleted, or never made, while it gives its rights.
    #[test]
    fn attack_a_rule_that_could_not_be_read_is_not_gone() {
        let said = |s: &str| AppError::Ipc(s.into());
        assert!(is_not_found(&said(
            "Access rule not found: Record not found"
        )));
        assert!(!is_not_found(&said(
            "Access rule could not be read: server closed the connection"
        )));
    }

    /// Wire: the two lines of a creation that was not made.
    #[test]
    fn wire_a_requested_rule_and_its_correction_are_frozen() {
        let data = AccessRuleData {
            name: "ops".into(),
            description: None,
            user_group_id: 1,
            asset_group_id: 2,
            allowed_protocols: vec!["mcp".into()],
            valid_from: None,
            valid_until: None,
            require_mfa: false,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            mcp_allowed_tools: Some(vec!["echo".into()]),
            mcp_hitl_tools: None,
            mcp_require_plan_tools: None,
            mcp_drift_iam: "suspend_group".into(),
        };
        let change = RuleChange::creation(&data, "admin");
        let line = change.line();
        assert_eq!(line.event_type, AuditEventType::AccessRuleCreated);
        let said = parsed(&line.details);
        assert_eq!(said["rule"], Value::Null);
        assert_eq!(said["requested"], true);
        assert_eq!(said["mcp_allowed_tools"], serde_json::json!(["echo"]));
        assert_eq!(said.get("applied"), None);
        let back = parsed(&change.correction(NOT_APPLIED_REFUSED).details);
        assert_eq!(back["applied"], false);
        assert_eq!(back["reason"], "not_written");
        assert_eq!(back["name"], "ops");
        assert_eq!(NOT_APPLIED_AUDIT, "audit_not_confirmed");
        assert_eq!(OUTCOME_UNKNOWN, "outcome_unknown");
    }
}
