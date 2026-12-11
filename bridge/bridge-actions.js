import { LeaseStatutes } from "../js/statutes.js";

/**
 * Public read-only bridge actions shared with any peer Open Agentic Website.
 * Exposes ONLY published statutory tenant caps and deterministic anonymous numeric
 * screening (never visitor-private lease text, DOM state, or PII).
 */
class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_lease_desk_state",
      description:
        "Read LeaseLight's published residential tenant-rights statutory limits (deposit caps, application fee limits, refund windows, entry notice hours, late-fee rules, linked peers, and official legislative links) across US-CA, US-NYC, US-TX, US-MA, US-WA, and UK-ENG. Read-only; never exposes any visitor's private lease.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => ({
        siteName: "LeaseLight",
        mode: "public_statutes_only",
        protocol: "nsdeploy-actions-v1",
        piiExposedBytes: 0,
        disclaimer:
          "Unofficial deterministic statutory tenant-rights lookup — informational only, not legal advice.",
        supportedJurisdictions: Object.values(LeaseStatutes.JURISDICTIONS),
        linkedPeers: LeaseStatutes.LINKED_PEERS.map((p) => ({
          id: p.id,
          name: p.name,
          pageUrl: p.pageUrl,
          networkUrl: p.networkUrl,
          role: p.role,
        })),
      }),
    });

    actions.register({
      name: "check_public_statutory_caps",
      description:
        "Run a pure read-only deterministic statutory compliance check on anonymous numeric residential lease terms across US-CA, US-NYC, US-TX, US-MA, US-WA, or UK-ENG. Returns exact overcharge figures, statute citations, and compliant replacement clauses with zero PII.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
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
      execute: async (args) =>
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
    });
  }
}

export const registerActions = BridgeActions.registerActions;
