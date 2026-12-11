/**
 * LeaseLight Page Application Controller (shared by manual UI and Open Agentic Web actions).
 * Zero server required — PII never leaves browser memory; Web Crypto SHA-256 seals dossiers.
 */
import { LeaseStatutes } from "./statutes.js";
import { sha256Hex } from "../lib/sly-pii-guard.js";

export class LeaseLightPage {
  constructor() {
    this.version = 0;
    this.currentInput = { ...LeaseStatutes.SAMPLES.sf_overcharge };
    this.lastAudit = LeaseStatutes.auditTerms(this.currentInput);
    this.sealedDossiers = [];
    this.listeners = new Set();
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  notify() {
    for (const fn of this.listeners) fn(this.getState());
  }

  jurisdictionCodes() {
    return LeaseStatutes.jurisdictionCodes();
  }

  sampleIds() {
    return LeaseStatutes.sampleIds();
  }

  getState() {
    return {
      siteName: "LeaseLight",
      version: this.version,
      disclaimer:
        "Unofficial statutory lease screening — not legal representation. Personal identifiers stay redacted inside your browser.",
      supportedJurisdictions: Object.values(LeaseStatutes.JURISDICTIONS).map((j) => ({
        code: j.code,
        name: j.name,
        maxDepositMonths: j.maxDepositMonths,
        depositReturnDays: j.depositReturnDays,
        minEntryNoticeHours: j.minEntryNoticeHours,
        sourceUrl: j.sourceUrl,
      })),
      availableSamples: Object.values(LeaseStatutes.SAMPLES).map((s) => ({
        id: s.id,
        title: s.title,
        jurisdiction: s.jurisdiction,
      })),
      currentTerms: {
        jurisdiction: this.currentInput.jurisdiction,
        monthlyRent: this.currentInput.monthlyRent,
        securityDeposit: this.currentInput.securityDeposit,
        depositReturnDays: this.currentInput.depositReturnDays,
        entryNoticeHours: this.currentInput.entryNoticeHours,
        lateFeeAmount: this.currentInput.lateFeeAmount,
        sanitizedExcerpt: this.lastAudit?.sanitizedExcerpt || "",
      },
      latestAudit: this.lastAudit,
      sealedDossierCount: this.sealedDossiers.length,
      latestReceipt: this.sealedDossiers[this.sealedDossiers.length - 1] || null,
    };
  }

  loadSample(sampleId) {
    const sample = LeaseStatutes.SAMPLES[sampleId];
    if (!sample) {
      return { ok: false, field: "sampleId", reason: `Unknown sample "${sampleId}".` };
    }
    this.currentInput = { ...sample };
    this.lastAudit = LeaseStatutes.auditTerms(this.currentInput);
    this.version += 1;
    this.notify();
    return { ok: true, loadedSample: sample.title, version: this.version, audit: this.lastAudit };
  }

  evaluateLease(args) {
    const nextInput = {
      jurisdiction: args.jurisdiction ?? this.currentInput.jurisdiction,
      monthlyRent: Number(args.monthlyRent ?? this.currentInput.monthlyRent),
      securityDeposit: Number(args.securityDeposit ?? this.currentInput.securityDeposit),
      depositReturnDays: Number(args.depositReturnDays ?? this.currentInput.depositReturnDays),
      entryNoticeHours: Number(args.entryNoticeHours ?? this.currentInput.entryNoticeHours),
      lateFeeAmount: Number(args.lateFeeAmount ?? this.currentInput.lateFeeAmount ?? 0),
      leaseExcerpt: args.leaseExcerpt ?? this.currentInput.leaseExcerpt ?? "",
    };
    const res = LeaseStatutes.auditTerms(nextInput);
    if (!res.ok) return res;
    this.currentInput = nextInput;
    this.lastAudit = res;
    this.version += 1;
    this.notify();
    return { ok: true, version: this.version, audit: res };
  }

  checkSealDossier({ recipientLabel, expectedVersion }) {
    if (!this.lastAudit || !this.lastAudit.ok) {
      return { ok: false, reason: "Run a lease audit first before sealing a negotiation dossier." };
    }
    if (expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Lease audit changed (expected version ${expectedVersion}, current version ${this.version}). Read current state first.`,
      };
    }
    const cleanLabel = String(recipientLabel || "").trim();
    if (cleanLabel.length < 2 || cleanLabel.length > 80) {
      return { ok: false, reason: "Recipient label (e.g., 'Property Management Office') must be 2–80 characters." };
    }
    return {
      ok: true,
      recipientLabel: cleanLabel,
      jurisdiction: this.lastAudit.jurisdictionName,
      findingsCount: this.lastAudit.totalFindings,
      verdict: this.lastAudit.verdict,
      piiBlocked: this.lastAudit.piiRedactedCount,
    };
  }

  async sealDossier({ recipientLabel, expectedVersion }) {
    const check = this.checkSealDossier({ recipientLabel, expectedVersion });
    if (!check.ok) return check;

    const asks = this.lastAudit.findings
      .map((f, i) => `${i + 1}. ${f.clause}: ${f.negotiationAsk} [Ref: ${f.citation}]`)
      .join("\n");

    const letter = [
      `Dear ${check.recipientLabel},`,
      "",
      `Before signing the residential lease (${this.lastAudit.jurisdictionName}), I reviewed key terms against published local tenant statutes and would like to align the following items:`,
      "",
      asks || "No statutory cap discrepancies were flagged in the checked numeric terms.",
      "",
      "Please send a revised draft reflecting these statutory limits so we can finalize promptly.",
      "",
      "[Generated locally by LeaseLight — zero personal identifiers transmitted]",
    ].join("\n");

    const receiptBody = {
      receiptId: `LL-${Date.now().toString(36).toUpperCase()}`,
      sealedAt: new Date().toISOString(),
      recipientLabel: check.recipientLabel,
      jurisdiction: this.lastAudit.jurisdiction,
      verdict: this.lastAudit.verdict,
      findingsCount: this.lastAudit.totalFindings,
      piiRedactedCount: this.lastAudit.piiRedactedCount,
      letter,
    };
    const digest = await sha256Hex(receiptBody);
    const fullReceipt = { ...receiptBody, sha256: digest };

    this.sealedDossiers.push(fullReceipt);
    this.version += 1;
    this.notify();
    return { ok: true, version: this.version, receipt: fullReceipt };
  }
}

export class App {
  static page = new LeaseLightPage();

  static mountUI() {
    if (typeof document === "undefined") return;
    const form = document.querySelector("#lease-form");
    if (!form) return;

    let xrayMode = "redacted";

    const renderRedactedHtml = (text) => {
      const escaped = String(text || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
      return escaped.replace(/(\[REDACTED_[A-Z0-9_]+\])/g, '<span class="redact-bar">$1</span>');
    };

    const syncForm = (state) => {
      const t = state.currentTerms;
      const setVal = (sel, val) => {
        const el = document.querySelector(sel);
        if (el && document.activeElement !== el) el.value = String(val);
      };
      setVal("#f-jurisdiction", t.jurisdiction);
      setVal("#f-rent", t.monthlyRent);
      setVal("#f-deposit", t.securityDeposit);
      setVal("#f-return-days", t.depositReturnDays);
      setVal("#f-entry-hours", t.entryNoticeHours);
      setVal("#f-late-fee", t.lateFeeAmount);
      setVal("#f-excerpt", App.page.currentInput.leaseExcerpt || "");

      const audit = state.latestAudit;
      const verdictEl = document.querySelector("#audit-verdict");
      const piiEl = document.querySelector("#pii-preview");
      const metaEl = document.querySelector("#sheet-meta");
      const badgeEl = document.querySelector("#pii-badge-count");
      const listEl = document.querySelector("#findings-list");
      const receiptEl = document.querySelector("#sealed-receipt");

      if (verdictEl && audit) {
        verdictEl.textContent = `${audit.verdict} · ${audit.totalFindings} finding(s) · ${audit.piiRedactedCount} PII item(s) scrubbed locally`;
        verdictEl.className = `verdict-banner ${audit.highCount > 0 ? "high" : "clean"}`;
      }
      if (metaEl && audit) {
        metaEl.textContent = `${audit.jurisdictionName} · Rent ${t.monthlyRent} · Deposit ${t.securityDeposit} (${audit.depositRatio}×) · Refund ${t.depositReturnDays}d · Entry Notice ${t.entryNoticeHours}h`;
      }
      if (badgeEl && audit) {
        badgeEl.textContent =
          xrayMode === "redacted"
            ? `${audit.piiRedactedCount} PII tokens blocked by sly-pii-guard.js`
            : "LOCAL TAB ONLY — RAW PII VISIBLE TO YOU ONLY";
      }
      if (piiEl && audit) {
        if (xrayMode === "redacted") {
          piiEl.innerHTML = renderRedactedHtml(audit.sanitizedExcerpt || "(No lease excerpt pasted yet)");
        } else {
          piiEl.textContent = App.page.currentInput.leaseExcerpt || "(No lease excerpt pasted yet)";
        }
      }
      if (listEl && audit) {
        listEl.innerHTML = "";
        if (audit.findings.length === 0) {
          const li = document.createElement("li");
          li.className = "finding-ok";
          li.textContent = "No statutory cap violations detected across the checked numeric parameters.";
          listEl.appendChild(li);
        } else {
          for (const f of audit.findings) {
            const li = document.createElement("li");
            li.className = `finding-item sev-${f.severity.toLowerCase()}`;
            li.innerHTML = `<strong>[${f.severity}] ${f.clause}</strong> — Lease: <code>${f.leaseValue}</code> vs. Statutory Limit: <code>${f.statutoryLimit}</code><br/><span class="cite">${f.citation}</span><br/><span class="ask">Counter-ask: ${f.negotiationAsk}</span>`;
            listEl.appendChild(li);
          }
        }
      }
      if (receiptEl) {
        if (state.latestReceipt) {
          receiptEl.hidden = false;
          receiptEl.innerHTML = `<strong>Sealed Dossier ${state.latestReceipt.receiptId}</strong> · SHA-256: <code>${state.latestReceipt.sha256.slice(0, 24)}…</code><pre>${state.latestReceipt.letter}</pre>`;
        } else {
          receiptEl.hidden = true;
        }
      }
    };

    App.page.subscribe(syncForm);
    syncForm(App.page.getState());

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      App.page.evaluateLease({
        jurisdiction: document.querySelector("#f-jurisdiction").value,
        monthlyRent: Number(document.querySelector("#f-rent").value),
        securityDeposit: Number(document.querySelector("#f-deposit").value),
        depositReturnDays: Number(document.querySelector("#f-return-days").value),
        entryNoticeHours: Number(document.querySelector("#f-entry-hours").value),
        lateFeeAmount: Number(document.querySelector("#f-late-fee").value),
        leaseExcerpt: document.querySelector("#f-excerpt").value,
      });
    });

    for (const btn of document.querySelectorAll("[data-sample]")) {
      btn.addEventListener("click", () => {
        for (const b of document.querySelectorAll("[data-sample]")) b.classList.remove("active-sample");
        btn.classList.add("active-sample");
        App.page.loadSample(btn.getAttribute("data-sample"));
      });
    }

    const btnRed = document.querySelector("#xray-btn-redacted");
    const btnRaw = document.querySelector("#xray-btn-raw");
    if (btnRed && btnRaw) {
      btnRed.addEventListener("click", () => {
        xrayMode = "redacted";
        btnRed.classList.add("active");
        btnRaw.classList.remove("active");
        syncForm(App.page.getState());
      });
      btnRaw.addEventListener("click", () => {
        xrayMode = "raw";
        btnRaw.classList.add("active");
        btnRed.classList.remove("active");
        syncForm(App.page.getState());
      });
    }

    const sealBtn = document.querySelector("#btn-seal-dossier");
    if (sealBtn) {
      sealBtn.addEventListener("click", async () => {
        const label = document.querySelector("#f-recipient")?.value || "Property Management Office";
        await App.page.sealDossier({ recipientLabel: label, expectedVersion: App.page.version });
      });
    }
  }
}

if (typeof window !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => App.mountUI());
  } else {
    App.mountUI();
  }
}
