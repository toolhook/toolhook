'use strict';

function normalizeBaseUrl(rawUrl) {
  return String(rawUrl || '').trim().replace(/\/+$/, '');
}

function buildHeaders(creds) {
  const headers = {
    'Content-Type': 'application/json',
    'X-ToolHook-Agent-Platform': creds.agentPlatform || 'n8n',
  };
  if (creds.bearerToken) {
    headers.Authorization = `Bearer ${creds.bearerToken}`;
  }
  return headers;
}

function parseJsonOrText(rawText) {
  try {
    return JSON.parse(rawText);
  } catch {
    return { raw: rawText };
  }
}

function normalizeHitlResponse(statusCode, body, traceId) {
  const status = body?.status || body?.result?.status;
  const isPendingHitl =
    statusCode === 202 ||
    status === 'pending_human_approval' ||
    body?.error?.data?.code === 'HITL_PENDING';
  const isDeniedHitl =
    body?.error?.data?.code === 'HITL_DENIED' || status === 'hitl_denied';

  if (isPendingHitl) {
    return {
      ok: false,
      hitl_status: 'pending_human_approval',
      status_code: statusCode,
      trace_id: traceId || body?.trace_id || null,
      approval_request_id: body?.request_id || body?.approval_request_id || body?.result?.request_id || null,
      message: body?.message || 'Action held awaiting human approval via Telegram/Slack/Console.',
      raw: body,
    };
  }
  if (isDeniedHitl) {
    return {
      ok: false,
      hitl_status: 'denied',
      status_code: statusCode,
      trace_id: traceId || body?.trace_id || null,
      message: body?.error?.message || body?.message || 'Action denied by human approver.',
      raw: body,
    };
  }
  return null;
}

class ToolHook {
  constructor() {
    this.description = {
      displayName: 'ToolHook',
      name: 'toolHook',
      group: ['transform'],
      version: 1,
      subtitle: '={{$parameter["operation"]}}',
      description: 'Invoke private MCP tools and OpenAPI actions through ToolHook guardrails and HITL approvals.',
      defaults: { name: 'ToolHook' },
      inputs: ['main'],
      outputs: ['main'],
      credentials: [{ name: 'toolHookApi', required: true }],
      properties: [
        {
          displayName: 'Operation',
          name: 'operation',
          type: 'options',
          noDataExpression: true,
          options: [
            { name: 'List MCP Tools', value: 'listTools' },
            { name: 'Call MCP Tool', value: 'callMcpTool' },
            { name: 'Call OpenAPI Action', value: 'callOpenApiAction' },
          ],
          default: 'listTools',
        },
        {
          displayName: 'Tool Name',
          name: 'toolName',
          type: 'string',
          default: '',
          required: true,
          displayOptions: {
            show: { operation: ['callMcpTool', 'callOpenApiAction'] },
          },
          description: 'Name of the MCP tool or OpenAPI actionId exposed by the tunnel.',
        },
        {
          displayName: 'Arguments (JSON)',
          name: 'argumentsJson',
          type: 'json',
          default: '{}',
          displayOptions: {
            show: { operation: ['callMcpTool', 'callOpenApiAction'] },
          },
          description: 'JSON object passed to the target tool or action.',
        },
      ],
    };
  }

  async execute() {
    const items = this.getInputData();
    const creds = await this.getCredentials('toolHookApi');
    const baseUrl = normalizeBaseUrl(creds.endpointUrl);
    if (!baseUrl) {
      throw new Error('ToolHook endpointUrl is required.');
    }
    const headers = buildHeaders(creds);
    const returnData = [];

    for (let i = 0; i < items.length; i++) {
      const operation = this.getNodeParameter('operation', i);

      if (operation === 'listTools') {
        const res = await fetch(`${baseUrl}/mcp`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'tools/list', params: {} }),
        });
        const body = parseJsonOrText(await res.text());
        const traceId = res.headers.get('x-toolhook-trace-id');
        returnData.push({
          json: {
            ok: res.ok && !body?.error,
            status_code: res.status,
            trace_id: traceId,
            tools: body?.result?.tools || [],
            raw: body,
          },
        });
        continue;
      }

      const toolName = String(this.getNodeParameter('toolName', i) || '').trim();
      if (!toolName) {
        throw new Error(`ToolHook toolName is required for operation ${operation}.`);
      }
      const rawArgs = this.getNodeParameter('argumentsJson', i, '{}');
      const argsObj = typeof rawArgs === 'string' ? JSON.parse(rawArgs || '{}') : rawArgs;

      if (operation === 'callMcpTool') {
        const res = await fetch(`${baseUrl}/mcp`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: i + 1,
            method: 'tools/call',
            params: { name: toolName, arguments: argsObj },
          }),
        });
        const body = parseJsonOrText(await res.text());
        const traceId = res.headers.get('x-toolhook-trace-id');
        const hitl = normalizeHitlResponse(res.status, body, traceId);
        if (hitl) {
          returnData.push({ json: hitl });
          continue;
        }
        returnData.push({
          json: {
            ok: res.ok && !body?.error,
            status_code: res.status,
            trace_id: traceId,
            result: body?.result ?? null,
            error: body?.error ?? null,
          },
        });
        continue;
      }

      if (operation === 'callOpenApiAction') {
        const res = await fetch(`${baseUrl}/actions/${encodeURIComponent(toolName)}`, {
          method: 'POST',
          headers,
          body: JSON.stringify(argsObj),
        });
        const body = parseJsonOrText(await res.text());
        const traceId = res.headers.get('x-toolhook-trace-id');
        const hitl = normalizeHitlResponse(res.status, body, traceId);
        if (hitl) {
          returnData.push({ json: hitl });
          continue;
        }
        returnData.push({
          json: {
            ok: res.ok,
            status_code: res.status,
            trace_id: traceId,
            result: body,
          },
        });
        continue;
      }

      throw new Error(`Unsupported ToolHook operation: ${operation}`);
    }

    return [returnData];
  }
}

module.exports = { ToolHook };
