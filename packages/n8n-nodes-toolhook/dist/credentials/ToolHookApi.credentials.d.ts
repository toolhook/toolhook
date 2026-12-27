export declare class ToolHookApi {
  name: string;
  displayName: string;
  documentationUrl: string;
  properties: Array<Record<string, unknown>>;
  authenticate: {
    type: string;
    properties: {
      headers: Record<string, string>;
    };
  };
}
