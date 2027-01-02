//! The deletion of an access rule, or of a group its rules go with, never
//! takes a rule the audit log did not announce: the versions it has are
//! compared with the rules that would go, in the transaction that deletes.

use diesel::prelude::*;
use diesel_async::scoped_futures::ScopedFutureExt;
use diesel_async::{AsyncConnection, RunQueryDsl};
use shared::messages::AnnouncedRule;
use uuid::Uuid;

use crate::db::DbConnection;
use crate::mcp_rule_tools::{RuleToolsError, lock_rule_tools};
use crate::schema::{access_rules, asset_groups, vauban_groups};

/// What is deleted, by its uuid.
#[derive(Debug, Clone, Copy)]
pub enum Going {
    Rule(Uuid),
    UserGroup(Uuid),
    AssetGroup(Uuid),
}

/// A rule that would go: its uuid and its version.
type GoingRule = (Uuid, chrono::DateTime<chrono::Utc>);

/// Whether every rule that would go is in `announced`, in that version.
fn all_announced(going: &[GoingRule], announced: &[AnnouncedRule]) -> bool {
    going.iter().all(|(uuid, version)| {
        announced
            .iter()
            .any(|a| a.uuid == uuid.to_string() && a.updated_at == version.to_rfc3339())
    })
}

/// Delete `going`; how many rows it was. [`RuleToolsError::Changed`], and
/// nothing deleted, when a rule that is not in `announced` would go.
/// The rule writes wait: none appears in between.
pub async fn delete_announced(
    conn: &mut DbConnection,
    going: Going,
    announced: &[AnnouncedRule],
) -> Result<usize, RuleToolsError> {
    let announced = announced.to_vec();
    conn.transaction::<usize, RuleToolsError, _>(|conn| {
        async move {
            lock_rule_tools(conn).await?;
            let mut rules = access_rules::table
                .select((access_rules::uuid, access_rules::updated_at))
                .into_boxed();
            rules = match going {
                Going::Rule(uuid) => rules.filter(access_rules::uuid.eq(uuid)),
                Going::UserGroup(uuid) => rules.filter(
                    access_rules::user_group_id.eq_any(
                        vauban_groups::table
                            .filter(vauban_groups::uuid.eq(uuid))
                            .select(vauban_groups::id),
                    ),
                ),
                Going::AssetGroup(uuid) => rules.filter(
                    access_rules::asset_group_id.eq_any(
                        asset_groups::table
                            .filter(asset_groups::uuid.eq(uuid))
                            .select(asset_groups::id),
                    ),
                ),
            };
            if !all_announced(&rules.load(conn).await?, &announced) {
                return Err(RuleToolsError::Changed);
            }
            if let Going::UserGroup(uuid) = going {
                // Adding a member locks the group's row against this: one is
                // either counted here, or refused because the group is gone.
                let group: Option<i32> = vauban_groups::table
                    .filter(vauban_groups::uuid.eq(uuid))
                    .select(vauban_groups::id)
                    .for_update()
                    .first(conn)
                    .await
                    .optional()?;
                let members = match group {
                    Some(group) => crate::handlers::visible_member_count(conn, group).await?,
                    None => 0,
                };
                if members > 0 {
                    return Err(RuleToolsError::HasMembers(members));
                }
            }
            let deleted = match going {
                Going::Rule(uuid) => {
                    diesel::delete(access_rules::table.filter(access_rules::uuid.eq(uuid)))
                        .execute(conn)
                        .await?
                }
                Going::UserGroup(uuid) => {
                    diesel::delete(vauban_groups::table.filter(vauban_groups::uuid.eq(uuid)))
                        .execute(conn)
                        .await?
                }
                Going::AssetGroup(uuid) => {
                    diesel::delete(asset_groups::table.filter(asset_groups::uuid.eq(uuid)))
                        .execute(conn)
                        .await?
                }
            };
            Ok(deleted)
        }
        .scope_boxed()
    })
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn attack_a_rule_not_announced_in_its_version_is_rejected() {
        let at = chrono::Utc::now();
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let said = |uuid: Uuid, at: chrono::DateTime<chrono::Utc>| AnnouncedRule {
            uuid: uuid.to_string(),
            updated_at: at.to_rfc3339(),
        };
        let going = [(one, at), (two, at)];
        assert!(all_announced(&[], &[]));
        assert!(all_announced(&going, &[said(two, at), said(one, at)]));
        assert!(!all_announced(&going, &[]), "not announced");
        assert!(!all_announced(&going, &[said(one, at)]), "one of two");
        let before = at - chrono::Duration::milliseconds(1);
        assert!(
            !all_announced(&going[..1], &[said(one, before)]),
            "changed since"
        );
    }
}
