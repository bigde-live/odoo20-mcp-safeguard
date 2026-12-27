# Odoo AI & MCP SafeGuard — Human-in-the-Loop Firewall (`odoo20_mcp_safeguard`)

[![AgentTrustLabs Verified](https://agenttrustlabs.com/api/v1/badge/safeguard-bigde-live-mcp.svg)](https://agenttrustlabs.com/verify/safeguard-bigde-live-mcp)
[![Live Sandbox](https://img.shields.io/badge/Live_Demo-safeguard.bigde.live-0f172a)](https://safeguard.bigde.live)
[![Odoo Compatibility](https://img.shields.io/badge/Odoo-18.0_%7C_19.0_%7C_20.0-714B67)](https://safeguard.bigde.live)

**Human-in-the-Loop (HITL) approval firewall**, immutable **SHA-256 hash-chained audit log**, and **HMAC-SHA256** webhook executor for **Odoo 18.0, 19.0, and 20.0** AI Agent & Model Context Protocol (`/mcp`) endpoints.

- **Interactive Live Sandbox & Pricing:** [https://safeguard.bigde.live](https://safeguard.bigde.live)
- **Independent Cryptographic Audit (Grade A):** [https://agenttrustlabs.com/verify/safeguard-bigde-live-mcp](https://agenttrustlabs.com/verify/safeguard-bigde-live-mcp)

---

## Key Capabilities

- **Real-Time Read Pass-Through (`ALLOW_READ`)**: Non-destructive MCP read queries pass through with zero friction.
- **Critical ERP Write Freeze (`FREEZE_CRITICAL`)**: Intercepts and holds AI-initiated invoice validations (`account.move`), outbound payments (`account.payment`), catalog price changes (`product.template`), record deletions (`unlink`), and high-value purchase orders (`purchase.order`) until a human CFO/approver signs off.
- **Interactive Slack, Microsoft Teams & Telegram Approvals**: Outbound approval cards with two-step `POST` confirmation (immune to corporate email link-scanner pre-fetching), HMAC-SHA256 signatures, and single-use nonce anti-replay protection (`403` on tamper, `409` on replay).
- **Immutable Audit Chain (EU AI Act Art. 14 Oversight)**: Cryptographic `prev_hash -> entry_hash` ledger verifiable directly inside Odoo (`18.0` / `19.0` / `20.0`).

---

## Related BIGDE & AgentTrustLabs Security Tools

- **AgentTrustLabs MCP Security Registry (667+ Servers):** [https://agenttrustlabs.com](https://agenttrustlabs.com)
- **MCP Rug-Pull & Tool-Poisoning Sentinel:** [https://rugpull.bigde.live](https://rugpull.bigde.live)
- **EU AI Act Article 50 Provenance & C2PA Engine:** [https://aiact.bigde.live](https://aiact.bigde.live)
- **EU GPSR & Digital Product Passport Suite:** [https://bigde.live](https://bigde.live)

## License

Licensed under **LGPL-3.0** (see `LICENSE`).
