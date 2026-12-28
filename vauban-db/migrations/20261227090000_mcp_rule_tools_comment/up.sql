-- The first comment said that NULL meant every tool. A rule that names no
-- tool grants none (shared::mcp_policy). Text only: no row changes.
COMMENT ON COLUMN access_rules.mcp_allowed_tools IS
    'MCP tools this rule names. One also in mcp_hitl_tools needs an approval, one also in mcp_require_plan_tools an approved plan. A tool is callable only when every applicable rule names it, here or in mcp_hitl_tools or mcp_require_plan_tools, and the asset catalogue approves it. NULL = none named here.';
