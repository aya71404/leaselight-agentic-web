# LeaseLight — Open Agentic Web Challenge Submission Write-Up

## What It Is
**LeaseLight** is a zero-server, privacy-first **Open Agentic Website** that helps renters audit residential lease terms (security deposits, refund windows, landlord entry notices, late fees, and illegal habitability waivers) against published statutory tenant codes across California, New York City, Texas, and England.

## Full Conformance to the Open Agentic Web MVP Specification
- Built directly on the official `cognizant-ai-labs/agentic-web` browser runtime (`runtime/` unmodified).
- Compiled and verified with `build_network.mjs --check` (0 errors, 0 warnings), publishing:
  - `agent-manifest.json`
  - `leaselight_desk.network.json` (2-agent grounded Neuro SAN network: `leaselight_concierge` + `statute_auditor`)
  - `agent-mcp.json`, `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`
  - `bridge/action-bridge.html` & `bridge/bridge-actions.js` (public read-only statutory lookup callable by any peer Open Agentic Website with `callerOrigins: ["*"]`, never exposing visitor private leases).
- **BYOK Browser Execution:** Visitors choose their own provider/key (hosted Otari, OpenRouter, OpenAI, or Gemini) in ⚙ AI model settings — zero server-side LLM costs — AND the full deterministic statutory workbench works with zero API key.
- **Human-in-the-Loop Irreversible Gate:** Generating and sealing a Web Crypto SHA-256 negotiation dossier (`seal_negotiation_dossier`) requires an optimistic `expectedVersion` match and triggers a custom confirmation dialog listing exact recipient, jurisdiction, violation count, and PII redactions.

## Reusable Open-Source Community Tool (`lib/sly-pii-guard.js`)
Included under MIT license in `lib/sly-pii-guard.js`: a zero-dependency ES module (`redactPii`, `assertNoPiiEgress`, `sha256Hex`) that any Open Agentic Website builder can drop in to automatically scrub emails, phone numbers, street addresses, SSNs, and party names locally in the browser before messages ever reach an LLM provider or peer site.
