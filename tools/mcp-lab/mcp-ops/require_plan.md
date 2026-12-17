# Require plan: what Vauban sends to the agent

For a tool set to **Require plan**, this is the entry the agent receives in
the `tools/list` response. The example is the `delete_task` tool of the
`mcp-ops` server.

Vauban adds two things: the last sentence of `description`
("Vauban Require plan: ...") and the `vauban` argument, with its schema.

```json
{
  "name": "delete_task",
  "description": "Delete a single task by id. Vauban Require plan: first call must include arguments.vauban.story and arguments.vauban.contract. After human Approve, call again with tool args only.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "id": {
        "type": "string"
      },
      "vauban": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "story",
          "contract"
        ],
        "description": "Vauban Mission Seal. A human Approves the Contract; Vauban verifies the Contract only.",
        "properties": {
          "story": {
            "type": "object",
            "additionalProperties": false,
            "required": [
              "summary",
              "context",
              "objective",
              "risks"
            ],
            "description": "Why this mission. A human supervisor reads this before Approve.",
            "properties": {
              "summary": {
                "type": "string",
                "minLength": 10,
                "maxLength": 200,
                "description": "One sentence: what will this mission do?"
              },
              "context": {
                "type": "string",
                "minLength": 10,
                "maxLength": 500,
                "description": "Why now / which system."
              },
              "objective": {
                "type": "string",
                "minLength": 10,
                "maxLength": 500,
                "description": "Expected outcome for the operator."
              },
              "risks": {
                "type": "string",
                "minLength": 10,
                "maxLength": 500,
                "description": "What Approve does and does not permit."
              }
            }
          },
          "contract": {
            "type": "object",
            "additionalProperties": false,
            "required": [
              "approval",
              "steps"
            ],
            "description": "What will run. After Approve, only these steps pass.",
            "properties": {
              "approval": {
                "type": "string",
                "enum": [
                  "mission"
                ],
                "description": "One Approve seals the whole Contract."
              },
              "edges": {
                "type": "array",
                "items": {
                  "type": "array",
                  "minItems": 2,
                  "maxItems": 2,
                  "items": {
                    "type": "string"
                  }
                },
                "description": "Optional [from, to] step_id pairs (to depends on from)."
              },
              "steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": 64,
                "items": {
                  "type": "object",
                  "additionalProperties": false,
                  "required": [
                    "step_id",
                    "operation",
                    "intent",
                    "mode",
                    "arguments"
                  ],
                  "properties": {
                    "step_id": {
                      "type": "string",
                      "minLength": 1
                    },
                    "operation": {
                      "type": "string",
                      "minLength": 1,
                      "description": "Tool name for this step."
                    },
                    "intent": {
                      "type": "string",
                      "minLength": 10,
                      "maxLength": 500
                    },
                    "mode": {
                      "type": "string",
                      "enum": [
                        "literal"
                      ],
                      "description": "Call args must match the sealed arguments bit-for-bit."
                    },
                    "arguments": {
                      "type": "object"
                    }
                  }
                }
              }
            }
          }
        }
      }
    },
    "required": [
      "id",
      "vauban"
    ]
  }
}
```

## What the agent sends when it calls `delete_task`

It calls the tool as usual and adds the `vauban` block: the Story for the
human, the Contract for Vauban.

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "delete_task",
    "arguments": {
      "id": "T-5",
      "vauban": {
        "story": {
          "summary": "Delete the obsolete task T-5 from the task list.",
          "context": "T-5 was created by mistake during a lab test.",
          "objective": "The task list no longer contains T-5.",
          "risks": "Approve allows one deletion of T-5 and nothing else."
        },
        "contract": {
          "approval": "mission",
          "steps": [
            {
              "step_id": "s1",
              "operation": "delete_task",
              "intent": "Remove the task created by mistake.",
              "mode": "literal",
              "arguments": {
                "id": "T-5"
              }
            }
          ]
        }
      }
    }
  }
}
```

After a human approves, the agent makes the call again with `id` only,
without `vauban`.

Source: `vauban_plan_schema` and `enrich_one_tool` in
[`vauban-proxy-mcp/src/agent_view.rs`](../../../vauban-proxy-mcp/src/agent_view.rs).
