/**
 * ecdsa-receipt-chain.js — Zero-Dependency Web Crypto ECDSA P-256 + SHA-256
 * Hash-Chained Audit Ledger for Open Agentic Websites (MIT License).
 *
 * Works identically in modern browsers and Node 22+ via `globalThis.crypto.subtle`.
 * Every security-critical event (local lease ingestion, PII scrub, IPI attack block,
 * peer-consent grant, or human-confirmed dossier seal) is hashed, linked to the
 * previous entry's digest, and signed with an ephemeral browser-local ECDSA P-256 key.
 * Mutating even 1 byte anywhere in the chain is deterministically caught on verify().
 */

const GENESIS_HASH = "0".repeat(64);

/**
 * Deterministic recursive key-sorted canonical JSON stringifier so hashes and
 * ECDSA signatures verify identically regardless of JS property insertion order.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    .join(",")}}`;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 =
    typeof btoa === "function"
      ? btoa(binary)
      : Buffer.from(bytes).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(str) {
  const padded = String(str).replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (String(str).length % 4)) % 4);
  if (typeof atob === "function") {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(padded, "base64"));
}

async function digestSha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  const buf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(buf));
}

export class EcdsaReceiptChain {
  constructor() {
    this.entries = [];
    this._keyPair = null;
    this.publicKeyJwk = null;
    this.keyFingerprint = null;
  }

  async ensureKeyPair() {
    if (this._keyPair && this.publicKeyJwk) return this._keyPair;
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
      throw new Error("Web Crypto subtle API is required for ECDSA P-256 receipt signing.");
    }
    this._keyPair = await subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const rawJwk = await subtle.exportKey("jwk", this._keyPair.publicKey);
    // Keep only canonical public EC JWK fields
    this.publicKeyJwk = {
      kty: rawJwk.kty,
      crv: rawJwk.crv,
      x: rawJwk.x,
      y: rawJwk.y,
    };
    this.keyFingerprint = (await digestSha256Hex(canonicalJson(this.publicKeyJwk))).slice(0, 16);
    return this._keyPair;
  }

  async append(eventType, payload = {}) {
    const keyPair = await this.ensureKeyPair();
    const index = this.entries.length;
    const prevHash = index === 0 ? GENESIS_HASH : this.entries[index - 1].entryHash;
    const timestamp = new Date().toISOString();
    const clonedPayload = JSON.parse(canonicalJson(payload));
    const payloadHash = await digestSha256Hex(canonicalJson(clonedPayload));

    const headerObj = {
      index,
      eventType: String(eventType),
      timestamp,
      prevHash,
      payloadHash,
    };
    const entryHash = await digestSha256Hex(canonicalJson(headerObj));
    const sigBuf = await globalThis.crypto.subtle.sign(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      keyPair.privateKey,
      new TextEncoder().encode(entryHash)
    );
    const signature = bytesToBase64Url(new Uint8Array(sigBuf));

    const entry = {
      index,
      eventType: String(eventType),
      timestamp,
      prevHash,
      payload: clonedPayload,
      payloadHash,
      entryHash,
      signature,
      algorithm: "ECDSA-P256-SHA256",
      keyFingerprint: this.keyFingerprint,
      publicKeyJwk: { ...this.publicKeyJwk },
    };
    this.entries.push(entry);
    return entry;
  }

  getEntries() {
    return this.entries.map((e) => JSON.parse(JSON.stringify(e)));
  }

  async verify() {
    return EcdsaReceiptChain.verifyEntries(this.entries);
  }

  exportBundle(meta = {}) {
    return {
      schema: "leaselight-ecdsa-chain/v1",
      algorithm: "ECDSA-P256-SHA256",
      exportedAt: new Date().toISOString(),
      keyFingerprint: this.keyFingerprint,
      publicKeyJwk: this.publicKeyJwk ? { ...this.publicKeyJwk } : null,
      entryCount: this.entries.length,
      meta,
      entries: this.getEntries(),
    };
  }

  /**
   * Independently verify a chain of ECDSA P-256 + SHA-256 receipt entries.
   * Catches 1-byte payload tampering, broken prevHash links, modified headers,
   * or forged/corrupted ECDSA P-256 signatures.
   */
  static async verifyEntries(entries) {
    if (!Array.isArray(entries)) {
      return {
        valid: false,
        checkedCount: 0,
        failedAtIndex: 0,
        failureReason: "Receipt chain is not an array.",
        details: [],
      };
    }
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
      return {
        valid: false,
        checkedCount: 0,
        failedAtIndex: 0,
        failureReason: "Web Crypto subtle API unavailable.",
        details: [],
      };
    }

    const details = [];
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      const expectedPrev = i === 0 ? GENESIS_HASH : entries[i - 1].entryHash;

      if (entry.index !== i) {
        return {
          valid: false,
          checkedCount: i + 1,
          failedAtIndex: i,
          failureReason: `Entry #${i}: index mismatch (found ${entry.index}).`,
          details,
        };
      }
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          checkedCount: i + 1,
          failedAtIndex: i,
          failureReason: `Entry #${i} (${entry.eventType}): prevHash chain link broken.`,
          details,
        };
      }

      const recomputedPayloadHash = await digestSha256Hex(canonicalJson(entry.payload));
      if (recomputedPayloadHash !== entry.payloadHash) {
        return {
          valid: false,
          checkedCount: i + 1,
          failedAtIndex: i,
          failureReason: `Entry #${i} (${entry.eventType}): SHA-256 payload digest mismatch (1-byte tamper detected!).`,
          details,
        };
      }

      const recomputedEntryHash = await digestSha256Hex(
        canonicalJson({
          index: entry.index,
          eventType: entry.eventType,
          timestamp: entry.timestamp,
          prevHash: entry.prevHash,
          payloadHash: entry.payloadHash,
        })
      );
      if (recomputedEntryHash !== entry.entryHash) {
        return {
          valid: false,
          checkedCount: i + 1,
          failedAtIndex: i,
          failureReason: `Entry #${i} (${entry.eventType}): entryHash header digest mismatch.`,
          details,
        };
      }

      let sigValid = false;
      try {
        const pubKey = await subtle.importKey(
          "jwk",
          entry.publicKeyJwk,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"]
        );
        sigValid = await subtle.verify(
          { name: "ECDSA", hash: { name: "SHA-256" } },
          pubKey,
          base64UrlToBytes(entry.signature),
          new TextEncoder().encode(entry.entryHash)
        );
      } catch {
        sigValid = false;
      }

      if (!sigValid) {
        return {
          valid: false,
          checkedCount: i + 1,
          failedAtIndex: i,
          failureReason: `Entry #${i} (${entry.eventType}): ECDSA P-256 cryptographic signature INVALID.`,
          details,
        };
      }

      details.push({
        index: i,
        eventType: entry.eventType,
        entryHashPrefix: entry.entryHash.slice(0, 16),
        signatureValid: true,
      });
    }

    return {
      valid: true,
      checkedCount: entries.length,
      failedAtIndex: -1,
      failureReason: null,
      details,
    };
  }

  /**
   * Returns a shallow-cloned copy of entries with 1 byte mutated in the chosen
   * entry's payload, allowing interactive live 1-byte tamper testing.
   */
  static tamperOneByte(entries, targetIndex = -1) {
    const copy = entries.map((e) => JSON.parse(JSON.stringify(e)));
    if (!copy.length) return { mutated: copy, index: -1, field: null };
    const idx = targetIndex >= 0 && targetIndex < copy.length ? targetIndex : copy.length - 1;
    const entry = copy[idx];
    const keys = Object.keys(entry.payload || {});
    const targetKey = keys.find((k) => typeof entry.payload[k] === "string" || typeof entry.payload[k] === "number") || keys[0];

    if (!targetKey) {
      entry.payload = { ...(entry.payload || {}), tamperedByte: 1 };
      return { mutated: copy, index: idx, field: "tamperedByte" };
    }
    const val = entry.payload[targetKey];
    if (typeof val === "number") {
      entry.payload[targetKey] = val + 1;
    } else if (typeof val === "string" && val.length > 0) {
      const lastChar = val.charCodeAt(val.length - 1);
      const flipped = String.fromCharCode(lastChar === 88 ? 89 : 88);
      entry.payload[targetKey] = val.slice(0, -1) + flipped;
    } else {
      entry.payload[targetKey] = `${String(val)}!`;
    }
    return { mutated: copy, index: idx, field: targetKey };
  }

  /**
   * Independently verify a downloaded / third-party exported ECDSA receipt bundle
   * (.json string or parsed object) strictly offline via Web Crypto.
   */
  static async verifyExportedReceiptBundle(bundleInput) {
    return verifyExportedReceiptBundle(bundleInput);
  }
}

/**
 * Offline third-party verifier for exported LeaseLight ECDSA P-256 receipt bundles.
 * Accepts either a raw JSON string or a parsed bundle object, checks schema,
 * entryCount integrity, publicKeyJwk <-> keyFingerprint binding, SHA-256 payload
 * & prevHash chain linkage, and every Web Crypto ECDSA P-256 signature.
 */
export async function verifyExportedReceiptBundle(bundleInput) {
  let bundle = bundleInput;
  if (typeof bundleInput === "string") {
    try {
      bundle = JSON.parse(bundleInput);
    } catch (err) {
      return {
        valid: false,
        schema: null,
        algorithm: null,
        exportedAt: null,
        keyFingerprint: null,
        checkedCount: 0,
        entryCount: 0,
        failedAtIndex: 0,
        failureReason: `Invalid JSON receipt bundle: ${err.message}`,
        eventTypes: [],
        meta: null,
        details: [],
      };
    }
  }

  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
    return {
      valid: false,
      schema: null,
      algorithm: null,
      exportedAt: null,
      keyFingerprint: null,
      checkedCount: 0,
      entryCount: 0,
      failedAtIndex: 0,
      failureReason: "Receipt bundle must be a JSON object.",
      eventTypes: [],
      meta: null,
      details: [],
    };
  }

  if (bundle.schema !== "leaselight-ecdsa-chain/v1") {
    return {
      valid: false,
      schema: bundle.schema || null,
      algorithm: bundle.algorithm || null,
      exportedAt: bundle.exportedAt || null,
      keyFingerprint: bundle.keyFingerprint || null,
      checkedCount: 0,
      entryCount: Array.isArray(bundle.entries) ? bundle.entries.length : 0,
      failedAtIndex: 0,
      failureReason: `Unsupported or missing bundle schema (expected "leaselight-ecdsa-chain/v1", found "${bundle.schema || "none"}").`,
      eventTypes: [],
      meta: bundle.meta || null,
      details: [],
    };
  }

  if (!Array.isArray(bundle.entries) || bundle.entries.length === 0) {
    return {
      valid: false,
      schema: bundle.schema,
      algorithm: bundle.algorithm || "ECDSA-P256-SHA256",
      exportedAt: bundle.exportedAt || null,
      keyFingerprint: bundle.keyFingerprint || null,
      checkedCount: 0,
      entryCount: 0,
      failedAtIndex: 0,
      failureReason: "Receipt bundle contains no verifiable ledger entries.",
      eventTypes: [],
      meta: bundle.meta || null,
      details: [],
    };
  }

  const eventTypes = bundle.entries.map((e) => String(e?.eventType || "UNKNOWN"));

  if (typeof bundle.entryCount === "number" && bundle.entryCount !== bundle.entries.length) {
    return {
      valid: false,
      schema: bundle.schema,
      algorithm: bundle.algorithm || "ECDSA-P256-SHA256",
      exportedAt: bundle.exportedAt || null,
      keyFingerprint: bundle.keyFingerprint || null,
      checkedCount: 0,
      entryCount: bundle.entries.length,
      failedAtIndex: 0,
      failureReason: `Bundle entryCount mismatch (header declares ${bundle.entryCount}, found ${bundle.entries.length} entries — possible truncation).`,
      eventTypes,
      meta: bundle.meta || null,
      details: [],
    };
  }

  let computedFingerprint = bundle.keyFingerprint || null;
  if (bundle.publicKeyJwk && typeof bundle.publicKeyJwk === "object") {
    const canonicalPub = {
      kty: bundle.publicKeyJwk.kty,
      crv: bundle.publicKeyJwk.crv,
      x: bundle.publicKeyJwk.x,
      y: bundle.publicKeyJwk.y,
    };
    computedFingerprint = (await digestSha256Hex(canonicalJson(canonicalPub))).slice(0, 16);
    if (bundle.keyFingerprint && computedFingerprint !== bundle.keyFingerprint) {
      return {
        valid: false,
        schema: bundle.schema,
        algorithm: bundle.algorithm || "ECDSA-P256-SHA256",
        exportedAt: bundle.exportedAt || null,
        keyFingerprint: computedFingerprint,
        checkedCount: 0,
        entryCount: bundle.entries.length,
        failedAtIndex: 0,
        failureReason: `Public key fingerprint mismatch (expected ${bundle.keyFingerprint}, computed ${computedFingerprint}).`,
        eventTypes,
        meta: bundle.meta || null,
        details: [],
      };
    }

    // Ensure every entry uses the bundle's pinned public key (blocks key-substitution tampering)
    const expectedPubCanonical = canonicalJson(canonicalPub);
    for (let i = 0; i < bundle.entries.length; i += 1) {
      const entryPub = bundle.entries[i]?.publicKeyJwk;
      if (!entryPub || typeof entryPub !== "object") {
        return {
          valid: false,
          schema: bundle.schema,
          algorithm: bundle.algorithm || "ECDSA-P256-SHA256",
          exportedAt: bundle.exportedAt || null,
          keyFingerprint: computedFingerprint,
          checkedCount: i + 1,
          entryCount: bundle.entries.length,
          failedAtIndex: i,
          failureReason: `Entry #${i}: missing publicKeyJwk.`,
          eventTypes,
          meta: bundle.meta || null,
          details: [],
        };
      }
      const entryCanonical = canonicalJson({
        kty: entryPub.kty,
        crv: entryPub.crv,
        x: entryPub.x,
        y: entryPub.y,
      });
      if (entryCanonical !== expectedPubCanonical) {
        return {
          valid: false,
          schema: bundle.schema,
          algorithm: bundle.algorithm || "ECDSA-P256-SHA256",
          exportedAt: bundle.exportedAt || null,
          keyFingerprint: computedFingerprint,
          checkedCount: i + 1,
          entryCount: bundle.entries.length,
          failedAtIndex: i,
          failureReason: `Entry #${i}: public key does not match bundle key fingerprint (key substitution detected!).`,
          eventTypes,
          meta: bundle.meta || null,
          details: [],
        };
      }
    }
  }

  const chainResult = await EcdsaReceiptChain.verifyEntries(bundle.entries);
  return {
    valid: chainResult.valid,
    schema: bundle.schema,
    algorithm: bundle.algorithm || "ECDSA-P256-SHA256",
    exportedAt: bundle.exportedAt || null,
    keyFingerprint: computedFingerprint,
    checkedCount: chainResult.checkedCount,
    entryCount: bundle.entries.length,
    failedAtIndex: chainResult.failedAtIndex,
    failureReason: chainResult.failureReason,
    eventTypes,
    meta: bundle.meta || null,
    details: chainResult.details,
  };
}
