import { issueChallenge } from "./pow.ts";
import { TIP_SCHEMA_V1 } from "./schema.ts";
import { getPublicTipReceipt } from "./storage.ts";
import type { Env } from "./types.ts";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "get_intake_schema",
    description: "Return the EyeEh Public Breach Tip v1 JSON Schema and allowed enums.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_pow_challenge",
    description: "Issue an HMAC-SHA256 Hashcash Proof-of-Work challenge for submit_breach_tip.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "submit_breach_tip",
    description:
      "Submit a sanitized, PII-free Canadian breach tip into EyeEh's private triage queue.",
    inputSchema: TIP_SCHEMA_V1,
  },
  {
    name: "get_tip_status",
    description: "Check non-sensitive receipt status and corroboration count for a tip ID.",
    inputSchema: {
      type: "object",
      required: ["id"],
      additionalProperties: false,
      properties: { id: { type: "string", pattern: "^tip_[0-9a-f]{16}$" } },
    },
  },
] as const;

export async function handleMcpJsonRpc(
  rawBody: unknown,
  env: Env,
  ctx: {
    submitTip: (payload: unknown) => Promise<{ httpStatus: number; body: Record<string, unknown> }>;
    powDifficultyBits: number;
    powTtlSeconds: number;
    nowMs: number;
  },
): Promise<{ status: number; body: Record<string, unknown> | null }> {
  if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
    return {
      status: 400,
      body: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request." } },
    };
  }
  const req = rawBody as JsonRpcRequest;
  const id = req.id ?? null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      status: 400,
      body: { jsonrpc: "2.0", id, error: { code: -32600, message: "Expected jsonrpc 2.0 and method." } },
    };
  }

  // Notifications carry no id and expect 202 with empty body
  if (req.method === "notifications/initialized" || req.method.startsWith("notifications/")) {
    return { status: 202, body: null };
  }

  if (req.method === "ping") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
  }

  if (req.method === "initialize") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "eyeeh-breach-intake", version: "1.0.0" },
        },
      },
    };
  }

  if (req.method === "tools/list") {
    return {
      status: 200,
      body: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } },
    };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const name = typeof params.name === "string" ? params.name : "";
    const args = params.arguments;

    if (name === "get_intake_schema") {
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(TIP_SCHEMA_V1, null, 2) }] },
        },
      };
    }

    if (name === "get_pow_challenge") {
      const challenge = await issueChallenge(
        env.POW_SECRET,
        ctx.powDifficultyBits,
        ctx.powTtlSeconds,
        ctx.nowMs,
      );
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(challenge, null, 2) }] },
        },
      };
    }

    if (name === "submit_breach_tip") {
      const outcome = await ctx.submitTip(args);
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: outcome.httpStatus >= 400,
            content: [{ type: "text", text: JSON.stringify(outcome.body, null, 2) }],
          },
        },
      };
    }

    if (name === "get_tip_status") {
      const tipId =
        typeof args === "object" && args !== null && typeof (args as Record<string, unknown>).id === "string"
          ? ((args as Record<string, unknown>).id as string).trim()
          : "";
      const receipt = await getPublicTipReceipt(env.DB, tipId);
      if (!receipt) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: JSON.stringify({ error: "not_found" }) }],
            },
          },
        };
      }
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(receipt, null, 2) }] },
        },
      };
    }

    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown MCP tool: ${name}` },
      },
    };
  }

  return {
    status: 200,
    body: {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    },
  };
}
