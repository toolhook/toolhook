import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { ToolHookApi } = require('../dist/credentials/ToolHookApi.credentials.js');
const { ToolHook } = require('../dist/nodes/ToolHook/ToolHook.node.js');

function startMockDp() {
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const body = bodyText ? JSON.parse(bodyText) : {};
    seen.push({ method: req.method, url: req.url, headers: req.headers, body });

    res.setHeader('Content-Type', 'application/json');
    res.setHeader('x-toolhook-trace-id', 'tr_n8n_mock_1');

    if (req.url === '/mcp' && body.method === 'tools/list') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { tools: [{ name: 'query_orders', description: 'Read-only order lookup' }] },
        }),
      );
      return;
    }

    if (req.url === '/mcp' && body.method === 'tools/call') {
      if (body.params?.name === 'refund_order') {
        res.writeHead(202);
        res.end(
          JSON.stringify({
            status: 'pending_human_approval',
            request_id: 'hitl_req_42',
            message: 'Waiting for Telegram/Slack approval.',
          }),
        );
        return;
      }
      res.writeHead(200);
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { rows: [{ id: 101, email: '[REDACTED:EMAIL]' }] },
        }),
      );
      return;
    }

    if (req.url === '/actions/get_invoice') {
      res.writeHead(200);
      res.end(JSON.stringify({ invoice_id: body.invoice_id, total: 149 }));
      return;
    }

    res.writeHead(404);
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}`, seen });
    });
  });
}

function makeCtx(endpointUrl, params) {
  return {
    getInputData: () => [{ json: {} }],
    getCredentials: async (name) => {
      assert.equal(name, 'toolHookApi');
      return {
        endpointUrl,
        bearerToken: 'th_live_n8n_secret_token',
        agentPlatform: 'n8n',
      };
    },
    getNodeParameter: (key, _idx, fallback) =>
      Object.prototype.hasOwnProperty.call(params, key) ? params[key] : fallback,
  };
}

test('ToolHookApi credential metadata is valid', () => {
  const creds = new ToolHookApi();
  assert.equal(creds.name, 'toolHookApi');
  assert.equal(creds.authenticate.type, 'generic');
  assert.ok(creds.properties.some((p) => p.name === 'endpointUrl'));
  assert.ok(creds.properties.some((p) => p.name === 'bearerToken'));
});

test('ToolHook node handles listTools, callMcpTool, HITL 202, and OpenAPI action', async () => {
  const { server, url, seen } = await startMockDp();
  try {
    const node = new ToolHook();

    const listOut = await node.execute.call(makeCtx(url, { operation: 'listTools' }));
    assert.equal(listOut[0][0].json.ok, true);
    assert.equal(listOut[0][0].json.trace_id, 'tr_n8n_mock_1');
    assert.equal(listOut[0][0].json.tools[0].name, 'query_orders');

    const callOut = await node.execute.call(
      makeCtx(url, {
        operation: 'callMcpTool',
        toolName: 'query_orders',
        argumentsJson: '{"limit":10}',
      }),
    );
    assert.equal(callOut[0][0].json.ok, true);
    assert.equal(callOut[0][0].json.result.rows[0].email, '[REDACTED:EMAIL]');

    const hitlOut = await node.execute.call(
      makeCtx(url, {
        operation: 'callMcpTool',
        toolName: 'refund_order',
        argumentsJson: { order_id: 99, amount: 250 },
      }),
    );
    assert.equal(hitlOut[0][0].json.ok, false);
    assert.equal(hitlOut[0][0].json.hitl_status, 'pending_human_approval');
    assert.equal(hitlOut[0][0].json.approval_request_id, 'hitl_req_42');

    const actionOut = await node.execute.call(
      makeCtx(url, {
        operation: 'callOpenApiAction',
        toolName: 'get_invoice',
        argumentsJson: '{"invoice_id":"inv_1"}',
      }),
    );
    assert.equal(actionOut[0][0].json.ok, true);
    assert.equal(actionOut[0][0].json.result.total, 149);

    for (const req of seen) {
      assert.equal(req.headers.authorization, 'Bearer th_live_n8n_secret_token');
      assert.equal(req.headers['x-toolhook-agent-platform'], 'n8n');
    }
  } finally {
    server.close();
  }
});
