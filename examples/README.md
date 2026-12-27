# ToolHook Official Vertical Starter Packs

Ready-to-run `toolhook.yaml` configurations for common AI Agent, Self-Hosted, VPC, and Agency delivery workflows.

## Available Packs

| Pack | Target Workflow | Guardrails Included |
|---|---|---|
| [`dental-clinic-vapi-readonly`](./dental-clinic-vapi-readonly/toolhook.yaml) | Vapi / Retell voice agent querying a private clinic database | `READ ONLY` lock, SSN/phone/email masking, `cancel_appointment` HITL approval, white-label CNAME |
| [`ecommerce-refund-guard`](./ecommerce-refund-guard/toolhook.yaml) | Storefront assistant looking up orders and issuing refunds | `refund_order` HITL brake, anomaly auto-freeze, `sql_commenter` tracing |
| [`n8n-onprem-erp-bridge`](./n8n-onprem-erp-bridge/toolhook.yaml) | n8n Cloud workflows calling an internal ERP OpenAPI service | Origin-pinned anti-SSRF, zero redirects, multi-region failover, cleanroom isolation |
| [`aws-private-rds-claude-ios`](./aws-private-rds-claude-ios/toolhook.yaml) | Zero-bastion VPC sidecar bridging private AWS RDS to Claude Web/iOS | `docker-compose.sidecar.yml` read-only container, `sql_commenter`, table allowlist, PII masking |
| [`home-assistant-mobile-approval`](./home-assistant-mobile-approval/toolhook.yaml) | Self-hosted Home Assistant control with mobile Telegram/Slack approvals | OS-level `--isolate` sandbox, coordinate/PIN masking, HITL approvals for doors/garage/alarm |

## Quickstart

```bash
# Run any starter pack with declarative YAML guardrails
npx toolhook up --config ./examples/dental-clinic-vapi-readonly/toolhook.yaml

# Run the AWS private RDS sidecar inside a VPC subnet (zero inbound rules)
docker compose -f ./examples/aws-private-rds-claude-ios/docker-compose.sidecar.yml up -d

# Or spin up the zero-setup synthetic dental sandbox in 3 seconds
npx toolhook demo --preset dental-clinic
```
