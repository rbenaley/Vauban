COMMENT ON COLUMN access_rules.mcp_allowed_tools IS
    'MCP tools granted by this rule. NULL = unrestricted (asset catalog); empty = deny-all; else allow-list. Intersected across applicable rules at session open.';
