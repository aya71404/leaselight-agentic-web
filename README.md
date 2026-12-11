# LeaseLight — Statutory Lease Redline Desk & Browser-Local Privacy Firewall

> **Hold any residential lease up to the light before you sign.**  
> Zero-server **Open Agentic Website** built on the unmodified `cognizant-ai-labs/agentic-web` browser runtime.

---

## Why LeaseLight Exists

Renters routinely sign residential leases containing unlawful security-deposit overcharges, banned application/admin fees, illegal late penalties, short entry-notice clauses, and unenforceable habitability waivers — while uploading private leases (SSNs, bank routing numbers, home addresses) to cloud AI tools creates severe privacy risk.

**LeaseLight** solves both problems directly inside the visitor's browser tab with **zero backend servers** and **zero API key required** for the deterministic workbench:

1. **100% Client-Side Lease Upload (`.pdf`, `.txt`, `.md`), Binary `%PDF-1.4` Generator & Bi-Directional Legal Redline Diff**
   - Drag and drop any residential lease (`.pdf`, `.txt`, or `.md`) — or click **`Test Real PDF`** to synthesize a genuine binary `%PDF-1.4` file in browser RAM (`generateSamplePdfBlob()`) and watch live zero-upload extraction run in 1 click. Our zero-dependency pure-JS PDF extractor (`js/pdf-extract.js`) parses uncompressed and `/FlateDecode` (`DecompressionStream('deflate')`) PDF text streams strictly in browser RAM, auto-detects jurisdiction and numeric terms, and handles scanned/encrypted PDFs gracefully.
   - Ships **6 legally grounded multi-jurisdiction presets** (4 flagship pills + compact `+2 States (MA / WA)` selector):
     - **California (`US-CA`)** — CA Civ. Code § 1950.5 (AB 12 2024 1-month deposit cap), § 1950.6 ($62.02 screening fee cap), § 1954 (24h entry notice), § 1671(d), § 1941.1
     - **New York City (`US-NYC`)** — NY GOL § 7-108 (HSTPA 2019 1-month cap, 14-day return), NY RPL § 238-a ($20 application fee cap & lesser of $50/5% late fee cap), NYC Admin. Code § 27-2008
     - **Texas (`US-TX`)** — TX Prop. Code § 92.103/§ 92.104 (30-day refund deadline & 3× + $100 bad-faith liability), § 92.019 (10%/12% late fee cap + 2-day grace period), § 92.056
     - **Massachusetts (`US-MA`)** — M.G.L. c. 186 § 15B (1-month security deposit cap, prohibited $0 landlord application fees, 30-day return & 30-day late-fee grace period, **treble-damages 3× exposure** under § 15B(7)), M.G.L. c. 111 § 127A
     - **Washington (`US-WA`)** — RCW 59.18.280 (30-day itemized deposit return with repair receipts & up to 2× penalty), RCW 59.18.150(6) (**48-hour** entry notice minimum), RCW 59.18.170(2) (5-day late grace), RCW 59.18.060 / .230 (non-waivable habitability)
     - **England (`UK-ENG`)** — UK Tenant Fees Act 2019 (exact 5-week deposit cap, £0 ban on letting/admin fees & flat default fees), Housing Act 2004 (10-day TDS return), Housing Act 1988 § 11(6)
   - **Bi-Directional Clause-to-Lease Highlighting & Per-Clause Demand Checkboxes**: Hovering or clicking any Redline Card smoothly scrolls and pulses a warm crimson highlight on that exact offending sentence inside the cotton-paper lease sheet (while keeping personal PII masked in black bars), and per-clause checkboxes let the tenant choose exactly which violations to include — live-updating the Formal Demand Letter and claimed recovery total.

2. **Animated SVG Privacy Firewall Pipeline, Custom Adversarial Attack Tester & Byte-Level Unicode Telemetry**
   - Tab 2 renders an **animated SVG Privacy Firewall Pipeline** (`Local RAM Vault` -> `sly-pii-guard Firewall` -> `0-PII LLM Wire`) pulsing forest green (`0 B PII`) or crimson (`ATTACK BLOCKED`), paired with side-by-side **Local Browser RAM Vault** vs. **Exact Outbound Wire JSON Payload**.
   - Use the **Custom Adversarial Attack Tester** to fire 3 real attack vectors (`Unicode Tag U+E0000`, `BiDi Trojan \u202E`, `Tool Hijack`) or type any custom string, and inspect live **byte-level invisible Unicode code-point telemetry** (`U+202E`, `U+E0041`, UTF-8 hex bytes, and `CVE-2021-42574` BiDi Trojan detection) from `lib/sly-pii-guard.js`.

3. **Web Crypto ECDSA P-256 + SHA-256 Ledger, Dynamic Notary Seal Stamp, Offline Verifier & `@media print` Letter**
   - Every critical event (`LEASE_INGESTED`, `STATUTORY_AUDIT`, `IPI_ATTACK_BLOCKED`, `PEER_CONSENT_GRANTED`, `PEER_MANIFEST_PINNED`, `PEER_MANIFEST_DRIFT_DETECTED`, `DOSSIER_SEALED`) is hashed, linked to `prevHash`, and signed locally with Web Crypto **ECDSA P-256** (`lib/ecdsa-receipt-chain.js`).
   - An embossed **Cryptographic Notary Seal Stamp** dynamically flips between archival slate `UNSEALED DRAFT` -> crisp forest `ECDSA P-256 SEALED` -> crimson `TAMPER DETECTED` on 1-byte tamper tests.
   - **Offline Third-Party Receipt Verifier Dropzone** (`verifyExportedReceiptBundle()`): drop or select any exported `.json` receipt bundle to verify its P-256 signatures, public-key fingerprint binding, and SHA-256 chain links completely offline.
   - Clean `@media print` CSS and one-click **Print / `.html` / `.md`** export print ONLY the crisp Formal Statutory Demand Letter.

4. **Full Open Agentic Web Conformance & SHA-256 Pinned Cross-Origin Peer Federation**
   - Built on unmodified `runtime/` from `cognizant-ai-labs/agentic-web`; verified via `build_network.mjs --check` (**0 errors, 0 warnings**) and **24 automated unit tests**.
   - **2-Agent Grounded Neuro SAN Network** (`leaselight_concierge` + `statute_auditor`) compiled to `leaselight_desk.network.json`.
   - **Public Read-Only Action Bridge** (`bridge/action-bridge.html` + `bridge/bridge-actions.js`) sharing `get_lease_desk_state` and `check_public_statutory_caps` with `callerOrigins: ["*"]` (0 bytes of visitor lease data or PII) + built-in **Live Bridge RPC Tester**.
   - **Closed Peer Policy & SHA-256 Pinned Peer Manifests (`links.json`)**: Cross-Origin Consent Cards for **Agent Customs** and **Plainly** compute & pin the live SHA-256 digest of each peer's `agent-manifest.json` on approval and flag 1-byte remote drift on re-check (logged in the ECDSA chain).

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

- `lib/sly-pii-guard.js` — Browser-RAM PII redaction + `PiiVault` rehydration + Indirect Prompt Injection / Unicode BiDi (`CVE-2021-42574`) / Unicode Tag egress firewall with byte-level hex code-point telemetry (`redactPii`, `scanAndNeutralizeIpi`, `sanitizeForEgress`, `createPiiVault`, `assertNoPiiEgress`, `sha256Hex`).
- `lib/ecdsa-receipt-chain.js` — Web Crypto ECDSA P-256 + SHA-256 hash-chained audit ledger with canonical JSON signing, independent offline bundle verifier (`verifyExportedReceiptBundle`), bundle export, and 1-byte tamper simulation (`EcdsaReceiptChain`).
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
