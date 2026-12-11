# LeaseLight — Open Agentic Web Challenge Submission

## Inspiration & Quality of the Idea
Every year, millions of renters sign residential leases containing illegal security-deposit overcharges (like 2× rent deposits in California after AB 12 or NYC after HSTPA, or >5-week deposits and banned £180 letting fees in England), illegal late penalties, or non-waivable habitability waivers. Yet pasting a lease into a cloud chatbot leaks the tenant's **SSN, bank routing/account numbers, legal name, email, phone, and home address** to third-party servers — AND exposes agentic assistants to **indirect prompt-injection attacks** hidden inside landlord PDFs.

**LeaseLight** flips this architecture completely: **deterministic browser code decides every statutory cap, overcharge, and legal redline; browser RAM holds all PII; Web Crypto ECDSA P-256 proves provenance; and peer Open Agentic Websites collaborate only behind explicit visitor consent.**

---

## What Makes LeaseLight Stand Out

### 1. Editorial "Legal Broadsheet & Architectural Redline Desk" Design
Designed with warm archival newsprint (`#FAF8F4`), double-rule broadsheet mastheads, `Newsreader` + `Inter` + `JetBrains Mono` typography, legal crimson redlines (`#B51F1F`), and notary forest replacements (`#14532D`) — deliberately avoiding generic dark-mode AI templates.

### 2. Zero-Upload Client-Side PDF/Text Lease Intake + Clause-by-Clause Legal Redline Diff
- Drag and drop **any `.pdf`, `.txt`, or `.md` lease** directly into the workbench.
- `js/pdf-extract.js` parses both uncompressed and `/FlateDecode` (`DecompressionStream('deflate')`) PDF text streams locally in browser RAM, auto-extracts financial/notice figures and jurisdiction clues, and gracefully identifies scanned/encrypted PDFs.
- Deterministic statutory rules (`js/statutes.js`) audit **California (AB 12)**, **New York City (HSTPA + $20 app fee cap)**, **Texas (Prop. Code §92.104/§92.019)**, and **England (UK Tenant Fees Act 2019 5-week cap + fee bans)** — computing exact dollar/pound overcharges and side-by-side `<del>` / `<ins>` legal redlines with official statutory links.

### 3. Live Wire X-Ray Firewall + 1-Click Prompt-Injection / PII-Exfiltration Red-Team Simulator
- Side-by-side **Local Browser RAM Vault** vs. **Exact Outbound Wire JSON Payload** (`0 bytes` of PII on wire).
- Clicking **"Simulate Malicious Lease Prompt-Injection Attack"** injects real invisible **Unicode Tag smuggling (`U+E0000`)**, **Unicode BiDi RLO Trojan Source (`\u202E`)**, and an indirect prompt-injection tool hijack attempting to invoke `seal_negotiation_dossier` with tenant SSN and bank routing — neutralized instantaneously by `lib/sly-pii-guard.js` and recorded as a signed `IPI_ATTACK_BLOCKED` ledger entry.

### 4. Web Crypto ECDSA P-256 + SHA-256 Hash-Chained Ledger with 1-Byte Tamper Detection
- `lib/ecdsa-receipt-chain.js` signs every lifecycle event (`LEASE_INGESTED`, `STATUTORY_AUDIT`, `IPI_ATTACK_BLOCKED`, `PEER_CONSENT_GRANTED`, `DOSSIER_SEALED`) with browser-native Web Crypto ECDSA P-256 and chains SHA-256 digests.
- Interactive **"Flip 1 Byte (Tamper Test)"** mutates 1 byte in a sealed block so judges can verify real-time tamper detection.
- One-click export of print-ready **Formal Tenant Statutory Demand Letters** (`.html` & `.md`) and verifiable **ECDSA Receipt Bundles** (`.json`).

### 5. Real Open Agentic Web Spec Conformance & Bidirectional Peer Federation
- **Unmodified `runtime/`** from `cognizant-ai-labs/agentic-web`, passing `build_network.mjs --check` with **0 errors and 0 warnings**.
- **2-Agent Grounded Neuro SAN Network** (`leaselight_concierge` + `statute_auditor`) with human-in-the-loop browser confirmation + optimistic `expectedVersion` locking before irreversible `seal_negotiation_dossier`.
- **Public Read-Only Action Bridge** (`bridge/bridge-actions.js`) sharing `get_lease_desk_state` and `check_public_statutory_caps` with `callerOrigins: ["*"]` (0 bytes of visitor PII) + built-in **Live MessageChannel Bridge RPC Tester** right in the page.
- **Closed `peer_policy` + Verified Linked Peers (`links.json`)** calling **Agent Customs** (`https://montbaga.github.io/agent-customs/agent_customs`) and **Plainly** (`https://sainath998.github.io/plainly-agent/plainly_document_helper`) strictly behind explicit visitor Consent Cards.

### 6. Reusable MIT-Licensed Community Toolkit (Potential Impact)
Any Open Agentic Website builder can drop in our three zero-dependency modules directly:
- `lib/sly-pii-guard.js` — PII vault + IPI/BiDi/Unicode-Tag egress firewall
- `lib/ecdsa-receipt-chain.js` — Web Crypto ECDSA P-256 + SHA-256 tamper-evident audit chain
- `lib/leaselight-privacy-badge.js` — 1-line `<leaselight-privacy-badge>` Shadow-DOM Custom Element
