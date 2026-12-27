'use strict';

class ToolHookApi {
  constructor() {
    this.name = 'toolHookApi';
    this.displayName = 'ToolHook API';
    this.documentationUrl = 'https://toolhook.dev/docs/quickstart/';
    this.properties = [
      {
        displayName: 'Tunnel Endpoint URL',
        name: 'endpointUrl',
        type: 'string',
        default: 'https://demo.run.toolhook.dev',
        placeholder: 'https://your-slug.run.toolhook.dev',
        required: true,
        description: 'Base URL of your ToolHook tunnel endpoint (without trailing slash).',
      },
      {
        displayName: 'Scoped Bearer Token',
        name: 'bearerToken',
        type: 'string',
        typeOptions: { password: true },
        default: '',
        placeholder: 'th_live_...',
        required: true,
        description: 'Least-privilege scoped bearer token created for this n8n workflow.',
      },
      {
        displayName: 'Agent Platform Header',
        name: 'agentPlatform',
        type: 'string',
        default: 'n8n',
        required: false,
        description: 'Value sent in X-ToolHook-Agent-Platform for audit attribution.',
      },
    ];
    this.authenticate = {
      type: 'generic',
      properties: {
        headers: {
          Authorization: '=Bearer {{$credentials.bearerToken}}',
          'X-ToolHook-Agent-Platform': '={{$credentials.agentPlatform || "n8n"}}',
        },
      },
    };
  }
}

module.exports = { ToolHookApi };
