# ToolHook Official Vertical Starter Packs

Ready-to-run `toolhook.yaml` configurations for common AI Agent and Agency delivery workflows.

## Available Packs

| Pack | Target Workflow | Guardrails Included |
|---|---|---|
| [`dental-clinic-vapi-readonly`](./dental-clinic-vapi-readonly/toolhook.yaml) | Vapi / Retell voice agent querying a private clinic database | `READ ONLY` lock, SSN/phone/email masking, `cancel_appointment` HITL approval, white-label CNAME |
| [`ecommerce-refund-guard`](./ecommerce-refund-guard/toolhook.yaml) | Storefront assistant looking up orders and issuing refunds | `refund_order` HITL brake, anomaly auto-freeze, `sql_commenter` tracing |
| [`n8n-onprem-erp-bridge`](./n8n-onprem-erp-bridge/toolhook.yaml) | n8n Cloud workflows calling an internal ERP OpenAPI service | Origin-pinned anti-SSRF, zero redirects, multi-region failover, cleanroom isolation |

## Quickstart

```bash
# Run any starter pack with declarative YAML guardrails
npx toolhook up --config ./examples/dental-clinic-vapi-readonly/toolhook.yaml

# Or spin up the zero-setup synthetic dental sandbox in 3 seconds
npx toolhook demo --preset dental-clinic
```
