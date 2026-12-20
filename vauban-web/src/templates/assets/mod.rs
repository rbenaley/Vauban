pub mod access_list;
pub mod access_rule_create;
pub mod access_rule_detail;
pub mod access_rule_edit;
pub mod asset_connect;
pub mod asset_create;
pub mod asset_deleted_list;
pub mod asset_edit;
/// VAUBAN Web - Assets templates.
pub mod asset_list;
pub mod group_add_asset;
pub mod group_create;
pub mod group_detail;
pub mod group_edit;
pub mod group_list;
pub mod manage;
pub mod mcp_tool_option;

pub use access_list::AccessListTemplate;
pub use access_rule_create::{AccessRuleCreateForm, AccessRuleCreateTemplate, GroupOption};
pub use access_rule_detail::{AccessRuleDetailData, AccessRuleDetailTemplate};
pub use access_rule_edit::{AccessRuleEdit, AccessRuleEditTemplate};
pub use asset_connect::AssetConnectTemplate;
pub use asset_create::{AssetCreateForm, AssetCreateTemplate};
pub use asset_deleted_list::{AssetDeletedListTemplate, DeletedAssetItem};
pub use asset_edit::AssetEditTemplate;
pub use asset_list::AssetListTemplate;
pub use group_add_asset::AssetGroupAddAssetTemplate;
pub use group_create::{AssetGroupCreateForm, AssetGroupCreateTemplate};
pub use group_detail::AssetGroupDetailTemplate;
pub use group_edit::AssetGroupEditTemplate;
pub use group_list::AssetGroupListTemplate;

#[cfg(test)]
mod mcp_color_pins {
    #[test]
    fn mcp_asset_badges_are_orange_and_iacs_stays_purple() {
        let identity = include_str!("../../../templates/assets/_list_identity.html");
        assert!(
            identity.contains("asset_type == \"mcp\"") && identity.contains("bg-orange-100"),
            "MCP asset badges must use orange"
        );
        assert!(
            identity.contains("bg-purple-100"),
            "IACS asset badges stay purple"
        );
        for list in [
            include_str!("../../../templates/assets/asset_list.html"),
            include_str!("../../../templates/assets/manage/list.html"),
        ] {
            assert!(
                list.contains("{% include \"assets/_list_identity.html\" %}"),
                "asset lists must render identity through the shared partial"
            );
        }
        let detail = include_str!("../../../templates/assets/manage/detail.html");
        assert!(
            detail.contains("asset_type == \"mcp\"") && detail.contains("bg-orange-100"),
            "MCP asset badges must use orange"
        );
        assert!(
            detail.contains("bg-purple-100"),
            "IACS asset badges stay purple"
        );
    }
}
