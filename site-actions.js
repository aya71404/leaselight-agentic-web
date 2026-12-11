import { App } from "./js/script.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.readStateAction());
    actions.register(SiteActions.loadSampleAction());
    actions.register(SiteActions.evaluateLeaseAction());
    actions.register(SiteActions.sealDossierAction());
  }

  static readStateAction() {
    return {
      name: "get_lease_desk_state",
      description:
        "Read the supported jurisdictions, statutory caps, current anonymized lease terms, latest audit findings, version counter, and sealed negotiation receipts on LeaseLight. Call before answering any question about statutes or the visitor's lease, and again in each turn that needs fresh state.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static loadSampleAction() {
    return {
      name: "load_sample_lease",
      description:
        "Load one of the built-in residential lease test scenarios (sf_overcharge, nyc_hstpa, or london_tfa) into the workbench, scrub PII locally, and run the deterministic statutory check. Reversible change.",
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
        "Update lease numeric parameters and/or excerpt on the workbench, automatically redact personal identifiers locally via sly-pii-guard, and run deterministic statutory compliance screening. Reversible change.",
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
          leaseExcerpt: { type: "string", maxLength: 4000 },
        },
      },
      execute: (args) => App.page.evaluateLease(args),
    };
  }

  static sealDossierAction() {
    return {
      name: "seal_negotiation_dossier",
      description:
        "Generate and cryptographically seal (Web Crypto SHA-256) a tamper-evident landlord counter-proposal dossier for the current audited lease. Call website_get_lease_desk_state first in the same turn to obtain expectedVersion. The browser asks the visitor to confirm before sealing.",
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
