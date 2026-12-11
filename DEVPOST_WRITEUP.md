# LeaseLight — Open Agentic Web Challenge Submission

## Inspiration & Quality of the Idea
Every year, millions of renters sign residential leases containing illegal security-deposit overcharges (like 2× rent deposits in California after AB 12 or NYC after HSTPA, or >5-week deposits and banned £180 letting fees in England), illegal late penalties, or non-waivable habitability waivers. Yet pasting a lease into a cloud chatbot leaks the tenant's **SSN, bank routing/account numbers, legal name, email, phone, and home address** to third-party servers — AND exposes agentic assistants to **indirect prompt-injection attacks** hidden inside landlord PDFs.

**LeaseLight** flips this architecture completely: **deterministic browser code decides every statutory cap, overcharge, and legal redline; browser RAM holds all PII; Web Crypto ECDSA P-256 proves provenance; and peer Open Agentic Websites collaborate only behind explicit visitor consent.**

---

## What Makes LeaseLight Stand Out

### 1. Editorial "Legal Broadsheet & Architectural Redline Desk" Design
Designed with warm archival newsprint (`#FAF8F4`), double-rule broadsheet mastheads, `Newsreader` + `Inter` + `JetBrains Mono` typography, legal crimson redlines (`#B51F1F`), and notary forest replacements (`#14532D`) — deliberately avoiding generic dark-mode AI templates.

### 2. Zero-Upload Client-Side PDF/Text Intake, 1-Click Binary `%PDF-1.4` Generator & 6 Real Jurisdictions
- Drag and drop **any `.pdf`, `.txt`, or `.md` lease** directly into the workbench — or click **`Test Real PDF`** to synthesize a valid binary `%PDF-1.4` file in browser RAM (`generateSamplePdfBlob()`) and watch zero-upload extraction run live in 1 click.
- `js/pdf-extract.js` parses both uncompressed and `/FlateDecode` (`DecompressionStream('deflate')`) PDF text streams locally in browser RAM, safely handling PDF literal strings, auto-extracting financial/notice figures and jurisdiction clues, and gracefully identifying scanned/encrypted PDFs.
- Deterministic statutory rules (`js/statutes.js`) audit **6 real jurisdictions**: **California (AB 12)**, **New York City (HSTPA + $20 app fee cap)**, **Texas (Prop. Code §92.104/§92.019)**, **Massachusetts (M.G.L. c. 186 § 15B 1-month cap, 30-day return & 3× treble-damages exposure)**, **Washington (RCW 59.18.280 30-day itemized return, RCW 59.18.150 48-hour entry notice & non-waivable habitability)**, and **England (UK Tenant Fees Act 2019 5-week cap + fee bans)**.
- **Bi-Directional Clause-to-Lease Highlighting & Per-Clause Demand Checkboxes**: Hovering or clicking any Redline Card smoothly scrolls and pulses a warm crimson highlight on that exact offending sentence inside the cotton-paper lease sheet (while keeping personal PII masked in black bars), and per-clause checkboxes live-update the Formal Demand Letter and claimed recovery total.

### 3. Animated SVG Privacy Firewall Pipeline, Custom Adversarial Attack Tester & Byte-Level Unicode Telemetry
- Tab 2 showcases an **animated SVG Privacy Firewall Pipeline** (`Local RAM Vault` -> `sly-pii-guard Firewall` -> `0-PII LLM Wire`) pulsing forest green (`0 B PII`) or crimson (`ATTACK BLOCKED`), paired with side-by-side **Local Browser RAM Vault** vs. **Exact Outbound Wire JSON Payload** (`0 bytes` of PII on wire).
- The **Custom Adversarial Attack Tester** lets judges fire 3 real attack vectors (`Unicode Tag U+E0000`, `BiDi Trojan \u202E`, `Tool Hijack`) or enter any custom adversarial string — surfacing live **byte-level invisible Unicode hex code-point telemetry** (`U+202E`, `U+E0041`, UTF-8 byte encodings, and `CVE-2021-42574` BiDi Trojan detection) from `lib/sly-pii-guard.js`.

### 4. Web Crypto ECDSA P-256 Ledger, Dynamic Notary Seal Stamp, Offline Verifier & `@media print` Letter
- `lib/ecdsa-receipt-chain.js` signs every lifecycle event (`LEASE_INGESTED`, `STATUTORY_AUDIT`, `IPI_ATTACK_BLOCKED`, `PEER_CONSENT_GRANTED`, `PEER_MANIFEST_PINNED`, `PEER_MANIFEST_DRIFT_DETECTED`, `DOSSIER_SEALED`) with browser-native Web Crypto ECDSA P-256 and chains SHA-256 digests.
- An embossed **Cryptographic Notary Seal Stamp** dynamically flips between archival slate `UNSEALED DRAFT` -> crisp forest `ECDSA P-256 SEALED` -> crimson `TAMPER DETECTED` when judges run the interactive **"Flip 1 Byte (Tamper Test)"**.
- **Offline Third-Party Receipt Verifier Dropzone** (`verifyExportedReceiptBundle()`): judges can drop any exported `.json` receipt bundle to verify every P-256 signature, public-key fingerprint binding, and SHA-256 chain link independently offline.
- Clean `@media print` CSS and one-click **Print / `.html` / `.md`** export print ONLY the crisp Formal Statutory Demand Letter.

### 5. Real Open Agentic Web Spec Conformance & SHA-256 Pinned Cross-Origin Peer Federation
- **Unmodified `runtime/`** from `cognizant-ai-labs/agentic-web`, passing `build_network.mjs --check` with **0 errors and 0 warnings**, backed by **24 automated unit tests**.
- **2-Agent Grounded Neuro SAN Network** (`leaselight_concierge` + `statute_auditor`) with human-in-the-loop browser confirmation + optimistic `expectedVersion` locking before irreversible `seal_negotiation_dossier`.
- **Public Read-Only Action Bridge** (`bridge/bridge-actions.js`) sharing `get_lease_desk_state` and `check_public_statutory_caps` across all 6 jurisdictions with `callerOrigins: ["*"]` (0 bytes of visitor PII) + built-in **Live MessageChannel Bridge RPC Tester**.
- **Closed `peer_policy` + SHA-256 Pinned Linked Peers (`links.json`)**: Cross-Origin Consent Cards for **Agent Customs** (`https://montbaga.github.io/agent-customs/agent_customs`) and **Plainly** (`https://sainath998.github.io/plainly-agent/plainly_document_helper`) compute and pin the live SHA-256 digest of fetched peer manifests and flag 1-byte remote drift on re-check.

### 6. Reusable MIT-Licensed Community Toolkit (Potential Impact)
Any Open Agentic Website builder can drop in our three zero-dependency modules directly:
- `lib/sly-pii-guard.js` — PII vault + IPI/BiDi (`CVE-2021-42574`)/Unicode-Tag egress firewall with byte-level code-point telemetry
- `lib/ecdsa-receipt-chain.js` — Web Crypto ECDSA P-256 + SHA-256 tamper-evident audit chain & offline bundle verifier (`verifyExportedReceiptBundle`)
- `lib/leaselight-privacy-badge.js` — 1-line `<leaselight-privacy-badge>` Shadow-DOM Custom Element
