export declare class ToolHook {
  description: Record<string, unknown>;
  execute(this: unknown): Promise<Array<Array<{ json: Record<string, unknown> }>>>;
}
