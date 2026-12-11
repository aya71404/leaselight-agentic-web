import { App } from "./js/script.js";
import { LeaseStatutes } from "./js/statutes.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.readStateAction());
    actions.register(SiteActions.checkPublicCapsAction());
    actions.register(SiteActions.loadSampleAction());
    actions.register(SiteActions.evaluateLeaseAction());
    actions.register(SiteActions.sealDossierAction());
  }

  static readStateAction() {
    return {
      name: "get_lease_desk_state",
      description:
        "Read the supported jurisdictions, statutory caps, linked Open Agentic Web peers (with links), current anonymized lease terms, clause redline diffs, PII/IPI firewall stats, ECDSA P-256 chain summary, version counter, and sealed negotiation receipts on LeaseLight. Call before answering any question about statutes, peers, or the visitor's lease, and again in each turn that needs fresh state.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static checkPublicCapsAction() {
    return {
      name: "check_public_statutory_caps",
      description:
        "Run a pure read-only deterministic statutory compliance check on anonymous numeric residential lease terms (jurisdiction, rent, deposit, return days, entry notice hours, late fee, application fee) without modifying the page or accepting personal text. Returns exact overcharge figures, statute citations, and compliant replacement clauses.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["jurisdiction", "monthlyRent", "securityDeposit"],
        properties: {
          jurisdiction: {
            type: "string",
            enum: LeaseStatutes.jurisdictionCodes(),
            description: "Jurisdiction code: US-CA, US-NYC, US-TX, US-MA, US-WA, or UK-ENG.",
          },
          monthlyRent: { type: "number", minimum: 1, maximum: 500000 },
          securityDeposit: { type: "number", minimum: 0, maximum: 2000000 },
          depositReturnDays: { type: "integer", minimum: 0, maximum: 365 },
          entryNoticeHours: { type: "integer", minimum: 0, maximum: 720 },
          lateFeeAmount: { type: "number", minimum: 0, maximum: 50000 },
          applicationFeeAmount: { type: "number", minimum: 0, maximum: 10000 },
        },
      },
      execute: (args) =>
        LeaseStatutes.auditTerms({
          jurisdiction: args.jurisdiction,
          monthlyRent: Number(args.monthlyRent),
          securityDeposit: Number(args.securityDeposit),
          depositReturnDays: Number(args.depositReturnDays ?? 21),
          entryNoticeHours: Number(args.entryNoticeHours ?? 24),
          lateFeeAmount: Number(args.lateFeeAmount ?? 0),
          applicationFeeAmount: Number(args.applicationFeeAmount ?? 0),
          leaseExcerpt: "",
        }),
    };
  }

  static loadSampleAction() {
    return {
      name: "load_sample_lease",
      description:
        "Load one of the built-in residential lease test scenarios (sf_overcharge, nyc_hstpa, tx_austin, london_tfa, boston_ma_15b, or seattle_wa_rcw) into the workbench, scrub PII and IPI locally, and run the deterministic statutory check. Reversible change. Call only when the visitor asks.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["sampleId"],
        properties: {
          sampleId: {
            type: "string",
            enum: App.page.sampleIds(),
            description: "Built-in sample lease identifier.",
          },
        },
      },
      execute: (args) => App.page.loadSample(args.sampleId),
    };
  }

  static evaluateLeaseAction() {
    return {
      name: "evaluate_lease_terms",
      description:
        "Update lease numeric parameters and/or excerpt on the workbench, automatically redact personal identifiers and neutralize prompt-injection payloads locally via sly-pii-guard, and run deterministic statutory compliance screening with clause redlines. Reversible change. Call only when the visitor asks.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["jurisdiction", "monthlyRent", "securityDeposit"],
        properties: {
          jurisdiction: {
            type: "string",
            enum: App.page.jurisdictionCodes(),
            description: "Jurisdiction code from website_get_lease_desk_state.",
          },
          monthlyRent: { type: "number", minimum: 1, maximum: 500000 },
          securityDeposit: { type: "number", minimum: 0, maximum: 2000000 },
          depositReturnDays: { type: "integer", minimum: 0, maximum: 365 },
          entryNoticeHours: { type: "integer", minimum: 0, maximum: 720 },
          lateFeeAmount: { type: "number", minimum: 0, maximum: 50000 },
          applicationFeeAmount: { type: "number", minimum: 0, maximum: 10000 },
          leaseExcerpt: { type: "string", maxLength: 6000 },
        },
      },
      execute: (args) => App.page.evaluateLease(args),
    };
  }

  static sealDossierAction() {
    return {
      name: "seal_negotiation_dossier",
      description:
        "Generate and cryptographically seal (Web Crypto ECDSA P-256 + SHA-256 hash chain) a tamper-evident landlord counter-proposal demand letter and receipt for the current audited lease. Call website_get_lease_desk_state first in the same turn to obtain expectedVersion. The browser asks the visitor to confirm before sealing.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["recipientLabel", "expectedVersion"],
        properties: {
          recipientLabel: {
            type: "string",
            minLength: 2,
            maxLength: 80,
            description: "Generic recipient label such as 'Property Management Office' (no personal PII).",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Current state version from website_get_lease_desk_state in this turn.",
          },
        },
      },
      execute: (args) => App.page.sealDossier(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
