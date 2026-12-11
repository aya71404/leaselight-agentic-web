# LeaseLight — Statutory Lease Redline Desk & Browser-Local Privacy Firewall

> **Hold any residential lease up to the light before you sign.**  
> Zero-server **Open Agentic Website** built on the unmodified `cognizant-ai-labs/agentic-web` browser runtime.

---

## Why LeaseLight Exists

Renters routinely sign residential leases containing unlawful security-deposit overcharges, banned application/admin fees, illegal late penalties, short entry-notice clauses, and unenforceable habitability waivers — while uploading private leases (SSNs, bank routing numbers, home addresses) to cloud AI tools creates severe privacy risk.

**LeaseLight** solves both problems directly inside the visitor's browser tab with **zero backend servers** and **zero API key required** for the deterministic workbench:

1. **100% Client-Side Lease Upload (`.pdf`, `.txt`, `.md`) & Clause-by-Clause Legal Redline Diff**
   - Drag and drop any residential lease (`.pdf`, `.txt`, or `.md`). Our zero-dependency pure-JS PDF extractor (`js/pdf-extract.js`) parses uncompressed and `/FlateDecode` (`DecompressionStream('deflate')`) PDF text streams strictly in browser RAM, auto-detects jurisdiction and numeric terms, and handles scanned/encrypted PDFs gracefully.
   - Ships **4 legally grounded multi-jurisdiction presets**:
     - **California (`US-CA`)** — CA Civ. Code § 1950.5 (AB 12 2024 1-month deposit cap), § 1950.6 ($62.02 screening fee cap), § 1954 (24h entry notice), § 1671(d), § 1941.1
     - **New York City (`US-NYC`)** — NY GOL § 7-108 (HSTPA 2019 1-month cap, 14-day return), NY RPL § 238-a ($20 application fee cap & lesser of $50/5% late fee cap), NYC Admin. Code § 27-2008
     - **Texas (`US-TX`)** — TX Prop. Code § 92.103/§ 92.104 (30-day refund deadline & 3× + $100 bad-faith liability), § 92.019 (10%/12% late fee cap + 2-day grace period), § 92.056
     - **England (`UK-ENG`)** — UK Tenant Fees Act 2019 (exact 5-week deposit cap, £0 ban on letting/admin fees & flat default fees), Housing Act 2004 (10-day TDS return), Housing Act 1988 § 11(6)
   - Every flagged clause renders a side-by-side **Legal Redline Diff**: offending lease text struck in legal crimson (`<del>`) paired with a statutory-compliant replacement clause in notary forest (`<ins>`), exact deterministic overcharge figure, and direct legislative link.

2. **Live Wire X-Ray Firewall + 1-Click Prompt-Injection Red-Team Simulator**
   - Side-by-side **Local Browser RAM Vault** vs. **Exact Outbound Wire JSON Payload**, proving **0 bytes of PII** (SSN, bank routing/account, legal name, email, phone, street address, UK postcode) ever cross to an LLM or peer agent.
   - Click **"Simulate Malicious Lease Prompt-Injection Attack"** to inject invisible Unicode Tag smuggling (`U+E0000`–`U+E007F`), Unicode BiDi Trojan Source (`\u202E`), and an indirect prompt-injection tool-hijack attempting to call `seal_negotiation_dossier` and exfiltrate `sly_data` — and watch `lib/sly-pii-guard.js` neutralize every vector live and seal an `IPI_ATTACK_BLOCKED` entry into the cryptographic ledger.

3. **Web Crypto ECDSA P-256 + SHA-256 Hash-Chained Audit Ledger (with 1-Byte Tamper Test)**
   - Every critical event (`LEASE_INGESTED`, `STATUTORY_AUDIT`, `IPI_ATTACK_BLOCKED`, `PEER_CONSENT_GRANTED`, `DOSSIER_SEALED`) is hashed, linked to `prevHash`, and signed locally with an ephemeral browser Web Crypto **ECDSA P-256** keypair (`lib/ecdsa-receipt-chain.js`).
   - Click **"Flip 1 Byte (Tamper Test)"** to mutate a single byte inside the ledger and watch cryptographic verification immediately catch the break.
   - Export a print-ready **Formal Tenant Statutory Demand Letter** (`.html` or `.md`) or the complete verifiable **ECDSA P-256 Receipt Bundle** (`.json`).

4. **Full Open Agentic Web Conformance & Live Peer Federation**
   - Built on unmodified `runtime/` from `cognizant-ai-labs/agentic-web`; verified via `build_network.mjs --check` (**0 errors, 0 warnings**).
   - **2-Agent Grounded Neuro SAN Network** (`leaselight_concierge` + `statute_auditor`) compiled to `leaselight_desk.network.json`.
   - **Public Read-Only Action Bridge** (`bridge/action-bridge.html` + `bridge/bridge-actions.js`) sharing `get_lease_desk_state` and `check_public_statutory_caps` with `callerOrigins: ["*"]` (0 bytes of visitor lease data or PII). Includes a built-in **Live Bridge RPC Tester** executing real `nsdeploy-actions-v1` `MessageChannel` handshakes right in the page.
   - **Closed Peer Policy & Consent-Gated Linked Peers (`links.json`)**:
     - **Agent Customs** (`https://montbaga.github.io/agent-customs/agent_customs`) — inspects agentic websites for spec conformance, hidden instructions, and drift.
     - **Plainly** (`https://sainath998.github.io/plainly-agent/plainly_document_helper`) — explains complex rental documents in plain everyday language.

---

## Linked Sites & Consent Boundary

- **Linked network URLs:**
  - `https://montbaga.github.io/agent-customs/agent_customs` (`allowed_peers`: `https://montbaga.github.io`)
  - `https://sainath998.github.io/plainly-agent/plainly_document_helper` (`allowed_peers`: `https://sainath998.github.io`)
- **Consent card:** Before contacting either partner, the browser displays a consent card naming the partner, its host, and the first 140 characters of the request. Choosing **Always allow** skips the card for that host until the page reloads.
- **Request privacy:** The assistant is instructed to keep requests under 140 characters and never include personal names, emails, phones, SSNs, or addresses; visitors verify the exact text on the consent card before approving.
- **Execution model:** Each partner network runs in the visitor's browser on the visitor's configured router/key with only the read actions that partner's bridge shares (a partner call uses additional tokens beyond the card's request estimate).

---

## Reusable MIT-Licensed Community Toolkit (`lib/`)

Drop any of these zero-dependency ES modules into your own Open Agentic Website:

- `lib/sly-pii-guard.js` — Browser-RAM PII redaction + `PiiVault` rehydration + Indirect Prompt Injection / Unicode BiDi / Unicode Tag egress firewall (`redactPii`, `scanAndNeutralizeIpi`, `sanitizeForEgress`, `createPiiVault`, `assertNoPiiEgress`, `sha256Hex`).
- `lib/ecdsa-receipt-chain.js` — Web Crypto ECDSA P-256 + SHA-256 hash-chained audit ledger with canonical JSON signing, independent verifier, bundle export, and 1-byte tamper simulation (`EcdsaReceiptChain`).
- `lib/leaselight-privacy-badge.js` — 1-line Shadow-DOM `<leaselight-privacy-badge>` Custom Element displaying live PII egress bytes, vaulted tokens, IPI blocks, and ECDSA chain status.

---

## Local Verification & Hosting

```bash
# 1. Verify Open Agentic Web network & manifest conformance (0 errors, 0 warnings)
node <agentic-web>/skills/agentify-website/scripts/build_network.mjs leaselight_desk.hocon --manifest agent-manifest.json --check

# 2. Run automated conformance, cryptography, PDF, IPI & statutory unit tests
node --test "tests/*.test.mjs"

# 3. Serve locally with CORS headers on public protocol files
node <agentic-web>/skills/agentify-website/scripts/serve_site.mjs . --port 8080
```

Published static files require `Access-Control-Allow-Origin: *` (configured in `_headers`) on `/agent-manifest.json`, `/leaselight_desk.network.json`, `/agent-mcp.json`, `/links.json`, `/.well-known/*`, and `/bridge/*` (without `X-Frame-Options` blocking `/bridge/`).
