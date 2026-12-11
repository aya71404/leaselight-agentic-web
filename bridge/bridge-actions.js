import { LeaseStatutes } from "../js/statutes.js";

/**
 * Public read-only bridge actions shared with any peer Open Agentic Website.
 * Exposes ONLY published statutory tenant caps (never visitor-private lease text or PII).
 */
class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_lease_desk_state",
      description:
        "Read LeaseLight's published residential tenant-rights statutory limits (deposit caps, refund windows, entry notice hours, late-fee rules, and official legislative links) across US-CA, US-NYC, US-TX, and UK-ENG. Read-only; never exposes any visitor's private lease.",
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
        disclaimer:
          "Unofficial statutory tenant-rights lookup — informational only, not legal advice.",
        supportedJurisdictions: Object.values(LeaseStatutes.JURISDICTIONS),
      }),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
