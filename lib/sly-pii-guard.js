/**
 * sly-pii-guard.js — Reusable Zero-Dependency Browser PII Firewall & SHA-256 Receipt Module
 * Shared for the Open Agentic Web community (MIT License).
 *
 * Prevents tenant names, emails, phone numbers, street addresses, or government IDs
 * from leaving the browser to an LLM provider or peer agentic website.
 */

const PII_PATTERNS = [
  { tag: "EMAIL", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { tag: "PHONE", re: /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g },
  { tag: "SSN", re: /\b\d{3}-\d{2}-\d{4}\b/g },
  { tag: "IBAN_OR_ACCT", re: /\b(?:acct|account|routing|iban)\s*[:#]?\s*[A-Z0-9-]{6,24}\b/gi },
  { tag: "ADDRESS", re: /\b\d{1,5}\s+[A-Z][a-zA-Z0-9.\s]{2,28}\s(?:St|Street|Ave|Avenue|Blvd|Boulevard|Rd|Road|Dr|Drive|Ln|Lane|Way|Apt|Suite)\b\.?/g },
  { tag: "NAMED_PARTY", re: /\b(?:Tenant|Landlord|Lessor|Lessee|Name)\s*:\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})/g },
];

export function redactPii(rawText) {
  const text = String(rawText || "");
  const redactions = [];
  let sanitized = text;

  for (const { tag, re } of PII_PATTERNS) {
    sanitized = sanitized.replace(re, (match, group1) => {
      if (tag === "NAMED_PARTY" && group1) {
        const token = `[REDACTED_${tag}_${redactions.length + 1}]`;
        redactions.push({ tag, placeholder: token, length: group1.length });
        return match.replace(group1, token);
      }
      const token = `[REDACTED_${tag}_${redactions.length + 1}]`;
      redactions.push({ tag, placeholder: token, length: match.length });
      return token;
    });
  }

  return {
    sanitized,
    redactionCount: redactions.length,
    redactions,
  };
}

export function assertNoPiiEgress(outboundText) {
  const { redactionCount, redactions } = redactPii(outboundText);
  return {
    safe: redactionCount === 0,
    blockedTags: [...new Set(redactions.map((r) => r.tag))],
  };
}

export async function sha256Hex(payload) {
  const serialized = typeof payload === "string" ? payload : JSON.stringify(payload);
  const bytes = new TextEncoder().encode(serialized);
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const hashBuf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  // Fallback deterministic FNV-1a hex if run in non-subtle environment
  let h = 0x811c9dc5;
  for (const b of bytes) {
    h ^= b;
    h = Math.imul(h, 0x01000193);
  }
  return `fallback-${(h >>> 0).toString(16).padStart(8, "0")}`;
}
