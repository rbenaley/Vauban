//! The page of access rules when their MCP tool lists are long: a page too
//! large for one message would never be answered, and the reader waits.
use diesel::prelude::*;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use shared::messages::{AccessRequest, AccessResponse, IpcPageParams, Message};
use uuid::Uuid;

use crate::handlers::handle_access_request;
use crate::schema::{access_rules, asset_groups, vauban_groups};

/// Rules with the longest lists an administrator can store: every page goes
/// through the pipe, and page after page each rule comes once.
#[tokio::test]
async fn limit_rules_with_long_tool_lists_come_page_after_page() {
    let _shared = crate::test_isolation::RULE_CATALOGUE.read().await;
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgresql://vauban_test:vauban_test@localhost/vauban_test".to_string()
    });
    let pool = Pool::builder(AsyncDieselConnectionManager::<AsyncPgConnection>::new(&url))
        .max_size(2)
        .build()
        .unwrap();
    let mut conn = pool.get().await.unwrap();
    let name = format!("page_{}", Uuid::new_v4().simple());
    let users: i32 = diesel::insert_into(vauban_groups::table)
        .values(vauban_groups::name.eq(&name))
        .returning(vauban_groups::id)
        .get_result(&mut conn)
        .await
        .unwrap();
    let mut wanted = Vec::new();
    let mut groups = Vec::new();
    let tools: Vec<Option<String>> = (0..500).map(|n| Some(format!("{n:0>128}"))).collect();
    for n in 0..4 {
        let group = format!("{name}_{n}");
        let assets: i32 = diesel::insert_into(asset_groups::table)
            .values((
                asset_groups::name.eq(&group),
                asset_groups::slug.eq(&group),
                asset_groups::color.eq("#000000"),
                asset_groups::icon.eq("server"),
            ))
            .returning(asset_groups::id)
            .get_result(&mut conn)
            .await
            .unwrap();
        groups.push(assets);
        let rule: Uuid = diesel::insert_into(access_rules::table)
            .values((
                access_rules::name.eq(&group),
                access_rules::user_group_id.eq(users),
                access_rules::asset_group_id.eq(assets),
                access_rules::allowed_protocols.eq(vec![Some("mcp".to_string())]),
                access_rules::require_mfa.eq(false),
                access_rules::require_approval.eq(false),
                access_rules::is_active.eq(false),
                access_rules::priority.eq(1000),
                access_rules::mcp_allowed_tools.eq(Some(&tools)),
                access_rules::mcp_hitl_tools.eq(Some(&tools)),
            ))
            .returning(access_rules::uuid)
            .get_result(&mut conn)
            .await
            .unwrap();
        wanted.push(rule.to_string());
    }

    let (here, there) = shared::ipc::IpcChannel::pair().unwrap();
    let reader = std::thread::spawn(move || {
        let mut pages = Vec::new();
        while let Ok(Message::AccessResponse { response, .. }) = there.recv() {
            pages.push(response);
        }
        pages
    });
    let (mut seen, mut pages, mut failed) = (Vec::new(), 0, None);
    loop {
        let offset = seen.len() as u32;
        let page = IpcPageParams { limit: 0, offset };
        let response = handle_access_request(&pool, AccessRequest::ListAccessRules { page }).await;
        let AccessResponse::AccessRulePage(got) = &response else {
            failed = Some(format!("{response:?}"));
            break;
        };
        seen.extend(got.items.iter().map(|r| r.uuid.clone()));
        let more = got.has_more && !got.items.is_empty();
        pages += 1;
        let sent = here.send(&Message::AccessResponse {
            request_id: 1,
            response,
        });
        if let Err(e) = sent {
            failed = Some(e.to_string());
            break;
        }
        if !more {
            break;
        }
    }
    drop(here);
    let received = reader.join().unwrap().len();

    diesel::delete(access_rules::table.filter(access_rules::user_group_id.eq(users)))
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::delete(asset_groups::table.filter(asset_groups::id.eq_any(groups)))
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::delete(vauban_groups::table.filter(vauban_groups::id.eq(users)))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(failed, None);
    assert_eq!(received, pages);
    for rule in &wanted {
        assert_eq!(seen.iter().filter(|s| *s == rule).count(), 1, "{rule}");
    }
}
