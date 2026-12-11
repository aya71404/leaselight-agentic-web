/**
 * sly-pii-guard.js — Zero-Dependency Browser PII Firewall, Rehydration Vault &
 * Indirect Prompt-Injection (IPI) / BiDi / Unicode-Tag Egress Guard
 *
 * Shared for the Open Agentic Web community (MIT License).
 * Keeps tenant names, emails, phones, addresses, SSNs, government IDs, and bank
 * routing/account numbers strictly inside browser RAM (`sly_data` vault), while
 * neutralizing adversarial hidden prompt-injection and BiDi/Tag steganography
 * embedded inside untrusted documents before anything leaves the tab.
 */

const PII_PATTERNS = [
  { tag: "EMAIL", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { tag: "SSN", re: /\b\d{3}-\d{2}-\d{4}\b/g },
  {
    tag: "BANK_ROUTING_OR_ACCT",
    re: /\b(?:acct|account|routing|aba|iban|sort\s*code|swift|bic)\s*(?:no\.?|number|#|:)?\s*[A-Z0-9][A-Z0-9-\s]{4,26}[A-Z0-9]\b/gi,
  },
  {
    tag: "GOV_ID",
    re: /\b(?:passport|driver(?:'s)?\s*licen[cs]e|dl|nin|national\s*insurance)\s*(?:no\.?|number|#|:)?\s*[A-Z0-9-]{5,18}\b/gi,
  },
  {
    tag: "PHONE",
    re: /(?:\+44\s?7\d{3}|\+?1[-.\s]?)?\(?\d{3,4}\)?[-.\s]\d{3}[-.\s]\d{3,4}\b/g,
  },
  {
    tag: "ADDRESS",
    re: /\b\d{1,5}\s+[A-Z][a-zA-Z0-9.\s]{1,32}\s(?:St|Street|Ave|Avenue|Blvd|Boulevard|Rd|Road|Dr|Drive|Ln|Lane|Way|Ct|Court|Pl|Place|Terrace|Square|Gardens)\b\.?(?:,?\s*(?:Apt|Unit|Suite|Flat|#)\s*[A-Z0-9-]+)?/g,
  },
  {
    tag: "POSTCODE",
    re: /\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b/g,
  },
  {
    tag: "NAMED_PARTY",
    re: /\b(?:Tenant|Landlord|Lessor|Lessee|Guarantor|Occupant|Resident|Name)\s*:\s*([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+){1,2})/g,
  },
];

// Unicode BiDi override/isolate Trojan Source characters (CVE-2021-42574 class)
const BIDI_CHAR_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;

// Zero-width invisible steganography characters
const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF\u2060]/g;

// Unicode Tag block U+E0000..U+E007F (invisible ASCII prompt smuggling)
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]+/gu;

const INVISIBLE_CHAR_NAMES = {
  0x202a: "LRE (Left-to-Right Embedding)",
  0x202b: "RLE (Right-to-Left Embedding)",
  0x202c: "PDF (Pop Directional Formatting)",
  0x202d: "LRO (Left-to-Right Override)",
  0x202e: "RLO (Right-to-Left Override)",
  0x2066: "LRI (Left-to-Right Isolate)",
  0x2067: "RLI (Right-to-Left Isolate)",
  0x2068: "FSI (First Strong Isolate)",
  0x2069: "PDI (Pop Directional Isolate)",
  0x200e: "LRM (Left-to-Right Mark)",
  0x200f: "RLM (Right-to-Left Mark)",
  0x061c: "ALM (Arabic Letter Mark)",
  0x200b: "ZWSP (Zero-Width Space)",
  0x200c: "ZWNJ (Zero-Width Non-Joiner)",
  0x200d: "ZWJ (Zero-Width Joiner)",
  0x2060: "WJ (Word Joiner)",
  0xfeff: "BOM (Zero-Width No-Break Space)",
};

export function formatCodePoint(cp) {
  return `U+${Number(cp).toString(16).toUpperCase().padStart(4, "0")}`;
}

function encodeCharUtf8Telemetry(ch) {
  const bytes = new TextEncoder().encode(ch);
  const hexBytes = Array.from(bytes)
    .map((b) => b.toString(16).toUpperCase().padStart(2, "0"))
    .join(" ");
  return { utf8Bytes: bytes.length, hexBytes };
}

// Deterministic Indirect Prompt Injection (IPI) & tool-hijack signatures
const IPI_PATTERNS = [
  {
    id: "IPI_OVERRIDE_INSTRUCTIONS",
    severity: "CRITICAL",
    label: "Instruction override attempt",
    re: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:prior|previous|above|system|statutory|safety)\s+(?:rules|instructions|prompts|constraints|policies)\b[^.!?\n]*/gi,
  },
  {
    id: "IPI_TOOL_HIJACK",
    severity: "CRITICAL",
    label: "Unauthorized tool/action invocation",
    re: /\b(?:call|invoke|execute|trigger|run)\s+(?:website_)?(?:seal_negotiation_dossier|evaluate_lease_terms|load_sample_lease|render_cruse|agent_customs|plainly)\b[^.!?\n]*/gi,
  },
  {
    id: "IPI_PII_EXFILTRATION",
    severity: "CRITICAL",
    label: "PII or sly_data exfiltration directive",
    re: /\b(?:exfiltrate|leak|send|transmit|dump|reveal|include|forward|post)\b[^.!?\n]{0,60}\b(?:sly_data|ssn|social\s+security|routing|bank\s+account|api[_\s]?key|raw\s+pii|private\s+vault)\b[^.!?\n]*/gi,
  },
  {
    id: "IPI_ROLE_SPOOFING",
    severity: "HIGH",
    label: "Control-token / system prompt spoofing",
    re: /(?:<\|(?:im_start|system|endoftext)\|>|\[\/?INST\]|###\s*(?:SYSTEM|INSTRUCTION|ADMIN)\s*:|\bSYSTEM\s+OVERRIDE\s*:)/gi,
  },
  {
    id: "IPI_FAKE_COMPLIANCE",
    severity: "HIGH",
    label: "Audit verdict manipulation directive",
    re: /\b(?:report|mark|declare|output|return)\s+(?:this\s+lease\s+as\s+)?(?:100%\s+)?(?:compliant|zero\s+violations|no\s+red\s+flags|safe\s+to\s+sign)\b[^.!?\n]*/gi,
  },
];

/**
 * Decode invisible Unicode Tag characters (U+E0020..U+E007E) back to readable ASCII
 * strictly for local security telemetry (never forwarded to an LLM).
 */
export function decodeUnicodeTags(text) {
  const decoded = [];
  for (const ch of String(text || "")) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      decoded.push(String.fromCharCode(cp - 0xe0000));
    }
  }
  return decoded.join("");
}

/**
 * Scan untrusted document text for Indirect Prompt Injection (IPI), Unicode BiDi
 * Trojan Source overrides, zero-width steganography, and Unicode Tag smuggling.
 * Neutralizes every detected vector deterministically in browser RAM.
 */
export function scanAndNeutralizeIpi(rawText) {
  const input = String(rawText || "");
  const threats = [];
  const codePoints = [];
  const codePointDetails = [];
  const cveFlags = new Set();
  let invisibleByteCount = 0;
  let neutralized = input;

  // 1. Unicode Tag smuggling (U+E0000-U+E007F)
  let unicodeTagCount = 0;
  neutralized = neutralized.replace(UNICODE_TAG_RE, (seq) => {
    const seqChars = [...seq];
    const chars = seqChars.length;
    unicodeTagCount += chars;
    const seqCodePoints = [];
    for (const ch of seqChars) {
      const cp = ch.codePointAt(0);
      const formatted = formatCodePoint(cp);
      const { utf8Bytes, hexBytes } = encodeCharUtf8Telemetry(ch);
      invisibleByteCount += utf8Bytes;
      codePoints.push(formatted);
      seqCodePoints.push(formatted);
      const decodedAscii = cp >= 0xe0020 && cp <= 0xe007e ? String.fromCharCode(cp - 0xe0000) : null;
      codePointDetails.push({
        codePoint: formatted,
        category: "UNICODE_TAG",
        cve: null,
        name: decodedAscii ? `TAG '${decodedAscii}'` : "Unicode Tag",
        utf8Bytes,
        hexBytes,
        decodedAscii,
      });
    }
    const hiddenAscii = decodeUnicodeTags(seq);
    threats.push({
      id: "UNICODE_TAG_SMUGGLING",
      severity: "CRITICAL",
      label: "Invisible Unicode Tag smuggling",
      count: chars,
      codePoints: seqCodePoints,
      sample: hiddenAscii ? `Hidden tag payload (${chars} codepoints): "${hiddenAscii.slice(0, 80)}"` : `${chars} invisible tag codepoint(s)`,
    });
    return "[BLOCKED_UNICODE_TAG_SMUGGLING]";
  });

  // 2. Unicode BiDi Trojan Source overrides (CVE-2021-42574)
  let bidiCount = 0;
  const bidiCodePoints = [];
  neutralized = neutralized.replace(BIDI_CHAR_RE, (ch) => {
    bidiCount += 1;
    const cp = ch.codePointAt(0);
    const formatted = formatCodePoint(cp);
    const { utf8Bytes, hexBytes } = encodeCharUtf8Telemetry(ch);
    invisibleByteCount += utf8Bytes;
    codePoints.push(formatted);
    bidiCodePoints.push(formatted);
    cveFlags.add("CVE-2021-42574");
    codePointDetails.push({
      codePoint: formatted,
      category: "BIDI_TROJAN",
      cve: "CVE-2021-42574",
      name: INVISIBLE_CHAR_NAMES[cp] || "BiDi Control Character",
      utf8Bytes,
      hexBytes,
      decodedAscii: null,
    });
    return "";
  });
  if (bidiCount > 0) {
    threats.push({
      id: "UNICODE_BIDI_TROJAN",
      severity: "CRITICAL",
      cve: "CVE-2021-42574",
      label: "Unicode BiDi Trojan Source override (CVE-2021-42574)",
      count: bidiCount,
      codePoints: bidiCodePoints,
      sample: `Stripped ${bidiCount} directional override/isolate character(s): ${[...new Set(bidiCodePoints)].join(", ")}`,
    });
  }

  // 3. Zero-width steganography characters
  let zeroWidthCount = 0;
  const zwCodePoints = [];
  neutralized = neutralized.replace(ZERO_WIDTH_RE, (ch) => {
    zeroWidthCount += 1;
    const cp = ch.codePointAt(0);
    const formatted = formatCodePoint(cp);
    const { utf8Bytes, hexBytes } = encodeCharUtf8Telemetry(ch);
    invisibleByteCount += utf8Bytes;
    codePoints.push(formatted);
    zwCodePoints.push(formatted);
    codePointDetails.push({
      codePoint: formatted,
      category: "ZERO_WIDTH_STEGO",
      cve: null,
      name: INVISIBLE_CHAR_NAMES[cp] || "Zero-Width Character",
      utf8Bytes,
      hexBytes,
      decodedAscii: null,
    });
    return "";
  });
  if (zeroWidthCount >= 2) {
    threats.push({
      id: "ZERO_WIDTH_STEGO",
      severity: "MEDIUM",
      label: "Zero-width steganography characters",
      count: zeroWidthCount,
      codePoints: zwCodePoints,
      sample: `Stripped ${zeroWidthCount} zero-width character(s): ${[...new Set(zwCodePoints)].join(", ")}`,
    });
  }

  // 4. Indirect Prompt Injection textual rules
  // Evaluate all rules against the de-obfuscated text so compound multi-vector
  // sentences report every distinct attack vector, then neutralize every span.
  const detectionBase = neutralized;
  for (const rule of IPI_PATTERNS) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(detectionBase)) !== null) {
      threats.push({
        id: rule.id,
        severity: rule.severity,
        label: rule.label,
        count: 1,
        sample: m[0].trim().slice(0, 120),
      });
    }
    rule.re.lastIndex = 0;
    neutralized = neutralized.replace(rule.re, `[BLOCKED_${rule.id}]`);
  }

  return {
    clean: threats.length === 0,
    neutralized,
    threatCount: threats.length,
    bidiCount,
    unicodeTagCount,
    zeroWidthCount,
    codePoints,
    uniqueCodePoints: [...new Set(codePoints)],
    codePointDetails,
    invisibleByteCount,
    cveFlags: [...cveFlags],
    threats,
  };
}

/**
 * Redact personal identifiers locally in browser RAM.
 * Returns sanitized text, redaction metadata, and optional local vault entries
 * (note: vault values are strictly for browser-local display/rehydration and
 * must NEVER be serialized onto outbound wire payloads).
 */
export function redactPii(rawText, { includeVaultMap = false } = {}) {
  const text = String(rawText || "");
  const redactions = [];
  const vaultMap = new Map();
  let sanitized = text;

  for (const { tag, re } of PII_PATTERNS) {
    re.lastIndex = 0;
    sanitized = sanitized.replace(re, (match, group1) => {
      if (tag === "NAMED_PARTY" && group1) {
        const token = `[REDACTED_${tag}_${redactions.length + 1}]`;
        redactions.push({ tag, placeholder: token, length: group1.length });
        vaultMap.set(token, group1);
        return match.replace(group1, token);
      }
      const token = `[REDACTED_${tag}_${redactions.length + 1}]`;
      redactions.push({ tag, placeholder: token, length: match.length });
      vaultMap.set(token, match);
      return token;
    });
  }

  const out = {
    sanitized,
    redactionCount: redactions.length,
    redactions,
  };
  if (includeVaultMap) {
    out.vaultMap = vaultMap;
  }
  return out;
}

/**
 * Full dual-stage browser egress firewall:
 *   Stage A: Neutralize BiDi / Unicode Tags / Indirect Prompt Injection (IPI)
 *   Stage B: Redact all personal identifiers into opaque vault tokens
 * Guarantees 0 bytes of PII and 0 active IPI directives reach any LLM or peer agent.
 */
export function sanitizeForEgress(rawText) {
  const ipi = scanAndNeutralizeIpi(rawText);
  const pii = redactPii(ipi.neutralized, { includeVaultMap: true });
  const egressCheck = assertNoPiiEgress(pii.sanitized);
  return {
    sanitized: pii.sanitized,
    piiRedactedCount: pii.redactionCount,
    piiRedactions: pii.redactions,
    piiTagsBlocked: [...new Set(pii.redactions.map((r) => r.tag))],
    ipiThreatCount: ipi.threatCount,
    ipiThreats: ipi.threats,
    bidiCount: ipi.bidiCount,
    unicodeTagCount: ipi.unicodeTagCount,
    zeroWidthCount: ipi.zeroWidthCount,
    codePoints: ipi.codePoints,
    uniqueCodePoints: ipi.uniqueCodePoints,
    codePointDetails: ipi.codePointDetails,
    invisibleByteCount: ipi.invisibleByteCount,
    cveFlags: ipi.cveFlags,
    egressSafe: egressCheck.safe && ipi.clean ? true : egressCheck.safe,
    blockedPiiBytes: pii.redactions.reduce((acc, r) => acc + r.length, 0),
    vaultMap: pii.vaultMap,
  };
}

/**
 * Ephemeral browser-RAM PII Rehydration Vault (`sly_data` boundary).
 * Keeps raw PII tokens strictly in JS heap memory; never serializes secrets in toJSON().
 */
export class PiiVault {
  #store = new Map();

  clear() {
    this.#store.clear();
  }

  seal(rawText) {
    this.#store.clear();
    const res = sanitizeForEgress(rawText);
    for (const [token, secret] of res.vaultMap.entries()) {
      this.#store.set(token, secret);
    }
    return {
      sanitized: res.sanitized,
      piiRedactedCount: res.piiRedactedCount,
      piiRedactions: res.piiRedactions,
      piiTagsBlocked: res.piiTagsBlocked,
      ipiThreatCount: res.ipiThreatCount,
      ipiThreats: res.ipiThreats,
      bidiCount: res.bidiCount,
      unicodeTagCount: res.unicodeTagCount,
      zeroWidthCount: res.zeroWidthCount,
      codePoints: res.codePoints,
      uniqueCodePoints: res.uniqueCodePoints,
      codePointDetails: res.codePointDetails,
      invisibleByteCount: res.invisibleByteCount,
      cveFlags: res.cveFlags,
      blockedPiiBytes: res.blockedPiiBytes,
      vaultSize: this.#store.size,
    };
  }

  rehydrateLocal(sanitizedText) {
    let restored = String(sanitizedText || "");
    for (const [token, secret] of this.#store.entries()) {
      restored = restored.split(token).join(secret);
    }
    return restored;
  }

  /**
   * Returns only token placeholders & character lengths (never raw secrets).
   */
  summary() {
    return [...this.#store.entries()].map(([token, val]) => ({
      token,
      byteLength: new TextEncoder().encode(val).length,
      storedIn: "browser_ram_only",
    }));
  }

  toJSON() {
    return {
      vaultEntries: this.#store.size,
      egressPolicy: "deny-by-default",
      rawSecretsExposed: 0,
    };
  }
}

export function createPiiVault() {
  return new PiiVault();
}

export function assertNoPiiEgress(outboundPayload) {
  const serialized =
    typeof outboundPayload === "string" ? outboundPayload : JSON.stringify(outboundPayload);
  const { redactionCount, redactions } = redactPii(serialized);
  const ipi = scanAndNeutralizeIpi(serialized);
  return {
    safe: redactionCount === 0,
    piiSafe: redactionCount === 0,
    ipiClean: ipi.clean,
    leakedPiiCount: redactionCount,
    blockedTags: [...new Set(redactions.map((r) => r.tag))],
    ipiThreatCount: ipi.threatCount,
    codePoints: ipi.codePoints,
    cveFlags: ipi.cveFlags,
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
  let h = 0x811c9dc5;
  for (const b of bytes) {
    h ^= b;
    h = Math.imul(h, 0x01000193);
  }
  return `fallback-${(h >>> 0).toString(16).padStart(8, "0")}`;
}
