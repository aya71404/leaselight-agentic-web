import test from "node:test";
import assert from "node:assert/strict";
import { redactPii, assertNoPiiEgress } from "../lib/sly-pii-guard.js";
import { LeaseStatutes } from "../js/statutes.js";
import { App } from "../js/script.js";
import { AssistantMount } from "../site.js";
import { registerActions as registerSiteActions } from "../site-actions.js";
import { registerActions as registerBridgeActions } from "../bridge/bridge-actions.js";

test("sly-pii-guard scrubs emails, phones, addresses, SSNs, and named parties", () => {
  const raw = "Tenant: Maya Chen (maya.chen@example.com, 415-555-0192, SSN 123-45-6789) at 742 Valencia Street.";
  const res = redactPii(raw);
  assert.ok(res.redactionCount >= 4);
  assert.equal(res.sanitized.includes("maya.chen@example.com"), false);
  assert.equal(res.sanitized.includes("415-555-0192"), false);
  assert.equal(res.sanitized.includes("123-45-6789"), false);
  assert.equal(assertNoPiiEgress(res.sanitized).safe, true);
});

test("deterministic California AB 12 deposit cap & habitability check flags violations accurately", () => {
  const out = LeaseStatutes.auditTerms(LeaseStatutes.SAMPLES.sf_overcharge);
  assert.equal(out.ok, true);
  assert.equal(out.verdict, "STATUTORY_RED_FLAGS");
  const ids = out.findings.map((f) => f.id);
  assert.ok(ids.includes("DEPOSIT_OVER_CAP"));
  assert.ok(ids.includes("RETURN_WINDOW_TOO_LONG"));
  assert.ok(ids.includes("ENTRY_NOTICE_TOO_SHORT"));
  assert.ok(ids.includes("ILLEGAL_HABITABILITY_WAIVER"));
});

test("optimistic version guard refuses stale expectedVersion before sealing dossier", async () => {
  App.page.loadSample("nyc_hstpa");
  const currentV = App.page.version;
  const staleCheck = App.page.checkSealDossier({ recipientLabel: "Management", expectedVersion: currentV - 1 });
  assert.equal(staleCheck.ok, false);

  const dialog = AssistantMount.reviewDetails("seal_negotiation_dossier", {
    recipientLabel: "Property Management Office",
    expectedVersion: currentV,
  });
  assert.equal(dialog.Recipient, "Property Management Office");
  assert.ok(dialog["Flagged Clauses"] >= 3);

  const sealed = await App.page.sealDossier({
    recipientLabel: "Property Management Office",
    expectedVersion: currentV,
  });
  assert.equal(sealed.ok, true);
  assert.ok(sealed.receipt.sha256.length >= 16);
});

test("site-actions and bridge-actions register expected read/write/irreversible contracts", async () => {
  const siteReg = [];
  registerSiteActions({ register: (d) => siteReg.push(d) });
  assert.deepEqual(
    siteReg.map((d) => [d.name, d.effect]),
    [
      ["get_lease_desk_state", "read"],
      ["load_sample_lease", "write"],
      ["evaluate_lease_terms", "write"],
      ["seal_negotiation_dossier", "irreversible"],
    ]
  );

  const bridgeReg = [];
  registerBridgeActions({ register: (d) => bridgeReg.push(d) });
  assert.equal(bridgeReg.length, 1);
  assert.equal(bridgeReg[0].name, "get_lease_desk_state");
  assert.deepEqual(bridgeReg[0].callerOrigins, ["*"]);
  const publicState = await bridgeReg[0].execute();
  assert.equal(publicState.mode, "public_statutes_only");
  assert.equal(publicState.supportedJurisdictions.length, 4);
});
