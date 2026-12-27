//! The deletion of an access rule, or of a group its rules go with, never
//! takes an MCP rule the audit log did not announce: the versions it has are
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

/// A rule that would go: its uuid, its version and its protocols.
type GoingRule = (Uuid, chrono::DateTime<chrono::Utc>, Vec<Option<String>>);

/// Whether every rule that would go and grants MCP is in `announced`, in that version. The other rules do not count.
fn all_announced(going: &[GoingRule], announced: &[AnnouncedRule]) -> bool {
    going
        .iter()
        .filter(|(_, _, protocols)| protocols.iter().flatten().any(|p| p == "mcp"))
        .all(|(uuid, version, _)| {
            announced
                .iter()
                .any(|a| a.uuid == uuid.to_string() && a.updated_at == version.to_rfc3339())
        })
}

/// Delete `going`; how many rows it was. [`RuleToolsError::Changed`], and
/// nothing deleted, when an MCP rule that is not in `announced` would go.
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
                .select((
                    access_rules::uuid,
                    access_rules::updated_at,
                    access_rules::allowed_protocols,
                ))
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
    fn only_an_mcp_rule_announced_in_its_version_may_go() {
        let at = chrono::Utc::now();
        let (mcp, ssh) = (Uuid::new_v4(), Uuid::new_v4());
        let rule = |uuid, p: &str| (uuid, at, vec![Some(p.to_string())]);
        let said = |uuid: Uuid, at: chrono::DateTime<chrono::Utc>| AnnouncedRule {
            uuid: uuid.to_string(),
            updated_at: at.to_rfc3339(),
        };
        let going = [rule(mcp, "mcp"), rule(ssh, "ssh")];
        assert!(all_announced(&[], &[]));
        assert!(all_announced(&going[1..], &[]), "no MCP rule goes");
        assert!(all_announced(&going, &[said(mcp, at)]));
        assert!(!all_announced(&going, &[]), "not announced");
        assert!(!all_announced(&going, &[said(ssh, at)]), "another one");
        let before = at - chrono::Duration::milliseconds(1);
        assert!(
            !all_announced(&going, &[said(mcp, before)]),
            "changed since"
        );
    }
}
