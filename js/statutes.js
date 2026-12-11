/**
 * Deterministic residential tenant-rights statutory rules (published public codes).
 * Pure data + pure code module — safe to import from both index.html and bridge/bridge-actions.js.
 */
import { redactPii } from "../lib/sly-pii-guard.js";

export class LeaseStatutes {
  static JURISDICTIONS = {
    "US-CA": {
      code: "US-CA",
      name: "California, USA",
      maxDepositMonths: 1.0,
      depositReturnDays: 21,
      minEntryNoticeHours: 24,
      lateFeeStandard: "Must be a reasonable estimate of actual damages; arbitrary punitive flat fees are unenforceable.",
      statuteDeposit: "California Civil Code § 1950.5 (AB 12, effective July 1, 2024): caps residential security deposits at 1 month's rent for most landlords.",
      statuteReturn: "California Civil Code § 1950.5(g): itemized statement and refund due within 21 calendar days of move-out.",
      statuteEntry: "California Civil Code § 1954: reasonable written notice (presumed 24 hours) required for non-emergency entry.",
      sourceUrl: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1950.5.",
    },
    "US-NYC": {
      code: "US-NYC",
      name: "New York City, USA",
      maxDepositMonths: 1.0,
      depositReturnDays: 14,
      minEntryNoticeHours: 24,
      lateFeeStandard: "Capped at the lesser of $50 or 5% of monthly rent after a 5-day grace period (NY RPL § 238-a).",
      statuteDeposit: "NY General Obligations Law § 7-108 (HSTPA): security deposit may not exceed 1 month's rent.",
      statuteReturn: "NY General Obligations Law § 7-108(1-a)(e): itemized receipt and deposit return required within 14 days of vacating.",
      statuteEntry: "NYC Admin. Code § 27-2008 & 28 RCNY § 25-101: at least 24 hours advance notice for routine inspection/repairs.",
      sourceUrl: "https://www.nysenate.gov/legislation/laws/GOB/7-108",
    },
    "US-TX": {
      code: "US-TX",
      name: "Texas, USA",
      maxDepositMonths: null,
      depositReturnDays: 30,
      minEntryNoticeHours: 0,
      lateFeeStandard: "Must be written in lease, only after 2 full days past due, and reasonable (<=12% for <=4 units, <=10% for >4 units; TX Prop. Code § 92.019).",
      statuteDeposit: "Texas Property Code Ch. 92 Subch. C: no statutory cap on deposit multiplier, but bad-faith retention triggers 3x damages + $100.",
      statuteReturn: "Texas Property Code § 92.103: landlord must refund or itemize deductions within 30 days of surrender.",
      statuteEntry: "Texas Property Code has no fixed statutory notice hour rule; entry notice is governed by lease terms and quiet enjoyment.",
      sourceUrl: "https://statutes.capitol.texas.gov/Docs/PR/htm/PR.92.htm",
    },
    "UK-ENG": {
      code: "UK-ENG",
      name: "England, United Kingdom",
      maxDepositMonths: 1.1538, // 5 weeks = 5 / 4.3333 months for annual rent < £50,000
      depositReturnDays: 10,
      minEntryNoticeHours: 24,
      lateFeeStandard: "Default fees limited to interest at Bank of England base rate + 3% after 14 days overdue (Tenant Fees Act 2019).",
      statuteDeposit: "UK Tenant Fees Act 2019 Sch. 1: tenancy deposit capped at 5 weeks' rent (~1.15 months) where annual rent is under £50,000.",
      statuteReturn: "Housing Act 2004 Tenancy Deposit Protection: deposit must be protected within 30 days and returned within 10 days of agreement.",
      statuteEntry: "Housing Act 1988 § 11(6): at least 24 hours written notice at reasonable times of day for repairs/inspection.",
      sourceUrl: "https://www.legislation.gov.uk/ukpga/2019/4/contents",
    },
  };

  static SAMPLES = {
    sf_overcharge: {
      id: "sf_overcharge",
      title: "San Francisco 1BR — Overcharged Deposit & Waived Entry Notice",
      jurisdiction: "US-CA",
      monthlyRent: 3200,
      securityDeposit: 6400,
      depositReturnDays: 45,
      entryNoticeHours: 4,
      lateFeeAmount: 350,
      leaseExcerpt:
        "Tenant: Maya Chen (maya.chen@example.com, 415-555-0192) at 742 Valencia Street. Monthly rent $3,200. Security deposit $6,400 refundable within 45 days. Landlord may enter with 4 hours notice. Late fee $350 if paid 1 day late. Tenant waives implied warranty of habitability.",
    },
    nyc_hstpa: {
      id: "nyc_hstpa",
      title: "Brooklyn Studio — HSTPA Deposit & Illegal $200 Late Fee",
      jurisdiction: "US-NYC",
      monthlyRent: 2600,
      securityDeposit: 5200,
      depositReturnDays: 30,
      entryNoticeHours: 12,
      lateFeeAmount: 200,
      leaseExcerpt:
        "Tenant: Jordan Rivera (jordan@example.org) at 118 Bedford Avenue. Rent $2,600/mo, Security Deposit $5,200 held up to 30 days post move-out. Entry notice 12 hours. Late fee $200 assessed on day 2.",
    },
    london_tfa: {
      id: "london_tfa",
      title: "London Flat — Tenant Fees Act 2019 Deposit Excess",
      jurisdiction: "UK-ENG",
      monthlyRent: 2200,
      securityDeposit: 4400,
      depositReturnDays: 28,
      entryNoticeHours: 6,
      lateFeeAmount: 150,
      leaseExcerpt:
        "Tenant: Alex Patel (alex.patel@example.co.uk) at 19 Camden Road. Rent 2,200/mo, Deposit 4,400 (2 months), returned in 28 days. Landlord inspection notice 6 hours. Admin default fee 150.",
    },
  };

  static jurisdictionCodes() {
    return Object.keys(LeaseStatutes.JURISDICTIONS);
  }

  static sampleIds() {
    return Object.keys(LeaseStatutes.SAMPLES);
  }

  /**
   * Pure deterministic legal-cap screening. Code decides every flag; LLM only explains.
   */
  static auditTerms({
    jurisdiction,
    monthlyRent,
    securityDeposit,
    depositReturnDays,
    entryNoticeHours,
    lateFeeAmount = 0,
    leaseExcerpt = "",
  }) {
    const rule = LeaseStatutes.JURISDICTIONS[jurisdiction];
    if (!rule) {
      return {
        ok: false,
        field: "jurisdiction",
        reason: `Unsupported jurisdiction "${jurisdiction}". Supported: ${LeaseStatutes.jurisdictionCodes().join(", ")}.`,
      };
    }
    if (!Number.isFinite(monthlyRent) || monthlyRent <= 0) {
      return { ok: false, field: "monthlyRent", reason: "Monthly rent must be a positive number." };
    }
    if (!Number.isFinite(securityDeposit) || securityDeposit < 0) {
      return { ok: false, field: "securityDeposit", reason: "Security deposit cannot be negative." };
    }
    if (!Number.isFinite(depositReturnDays) || depositReturnDays < 0) {
      return { ok: false, field: "depositReturnDays", reason: "Deposit return timeline must be non-negative." };
    }
    if (!Number.isFinite(entryNoticeHours) || entryNoticeHours < 0) {
      return { ok: false, field: "entryNoticeHours", reason: "Entry notice hours must be non-negative." };
    }

    const pii = redactPii(leaseExcerpt);
    const findings = [];
    const depositRatio = Number((securityDeposit / monthlyRent).toFixed(2));

    // 1) Deposit cap check
    if (rule.maxDepositMonths !== null) {
      const legalMax = Math.round(monthlyRent * rule.maxDepositMonths);
      if (securityDeposit > legalMax) {
        findings.push({
          id: "DEPOSIT_OVER_CAP",
          severity: "HIGH",
          clause: "Security Deposit Cap",
          leaseValue: `${securityDeposit} (${depositRatio}x monthly rent)`,
          statutoryLimit: `${legalMax} (${rule.maxDepositMonths.toFixed(2)}x monthly rent)`,
          citation: rule.statuteDeposit,
          sourceUrl: rule.sourceUrl,
          negotiationAsk: `Request reducing the security deposit from ${securityDeposit} to at most ${legalMax} per statutory limit.`,
        });
      }
    }

    // 2) Deposit return timeline check
    if (depositReturnDays > rule.depositReturnDays) {
      findings.push({
        id: "RETURN_WINDOW_TOO_LONG",
        severity: "HIGH",
        clause: "Deposit Refund Deadline",
        leaseValue: `${depositReturnDays} days`,
        statutoryLimit: `<= ${rule.depositReturnDays} days`,
        citation: rule.statuteReturn,
        sourceUrl: rule.sourceUrl,
        negotiationAsk: `Amend refund clause from ${depositReturnDays} days to within ${rule.depositReturnDays} days.`,
      });
    }

    // 3) Entry notice check
    if (rule.minEntryNoticeHours > 0 && entryNoticeHours < rule.minEntryNoticeHours) {
      findings.push({
        id: "ENTRY_NOTICE_TOO_SHORT",
        severity: "MEDIUM",
        clause: "Landlord Entry Notice",
        leaseValue: `${entryNoticeHours} hours`,
        statutoryLimit: `>= ${rule.minEntryNoticeHours} hours written notice`,
        citation: rule.statuteEntry,
        sourceUrl: rule.sourceUrl,
        negotiationAsk: `Require at least ${rule.minEntryNoticeHours} hours advance written notice for non-emergency entry.`,
      });
    }

    // 4) NYC explicit late fee statutory cap
    if (jurisdiction === "US-NYC" && lateFeeAmount > Math.min(50, monthlyRent * 0.05)) {
      findings.push({
        id: "LATE_FEE_OVER_CAP",
        severity: "HIGH",
        clause: "Late Rent Fee Cap",
        leaseValue: `$${lateFeeAmount}`,
        statutoryLimit: `<= $${Math.min(50, Math.round(monthlyRent * 0.05))} (lesser of $50 or 5% after 5-day grace)`,
        citation: rule.lateFeeStandard,
        sourceUrl: rule.sourceUrl,
        negotiationAsk: "Cap late fees at the statutory maximum of $50 or 5% (whichever is less) after a 5-day grace period.",
      });
    } else if (lateFeeAmount > monthlyRent * 0.1) {
      findings.push({
        id: "LATE_FEE_EXCESSIVE",
        severity: "MEDIUM",
        clause: "Late Rent Fee Reasonableness",
        leaseValue: `${lateFeeAmount} (${Math.round((lateFeeAmount / monthlyRent) * 100)}% of rent)`,
        statutoryLimit: rule.lateFeeStandard,
        citation: rule.lateFeeStandard,
        sourceUrl: rule.sourceUrl,
        negotiationAsk: "Question whether this flat late fee exceeds reasonable statutory limits and request reduction.",
      });
    }

    // 5) Non-waivable habitability clause keyword detection
    if (/waiv\w*[\s\w]{0,25}habitability/i.test(pii.sanitized)) {
      findings.push({
        id: "ILLEGAL_HABITABILITY_WAIVER",
        severity: "HIGH",
        clause: "Implied Warranty of Habitability Waiver",
        leaseValue: "Lease text attempts to waive habitability",
        statutoryLimit: "Non-waivable statutory tenant right across residential tenancies",
        citation: "Implied Warranty of Habitability cannot be contracted away in residential leases.",
        sourceUrl: rule.sourceUrl,
        negotiationAsk: "Strike any clause attempting to waive the landlord's statutory habitability obligations.",
      });
    }

    const highCount = findings.filter((f) => f.severity === "HIGH").length;
    const verdict = highCount > 0 ? "STATUTORY_RED_FLAGS" : findings.length > 0 ? "REVIEW_RECOMMENDED" : "NO_CAP_VIOLATIONS_DETECTED";

    return {
      ok: true,
      jurisdiction: rule.code,
      jurisdictionName: rule.name,
      depositRatio,
      verdict,
      highCount,
      totalFindings: findings.length,
      findings,
      sanitizedExcerpt: pii.sanitized,
      piiRedactedCount: pii.redactionCount,
      piiTagsBlocked: [...new Set(pii.redactions.map((r) => r.tag))],
      disclaimer: "Unofficial deterministic statutory screening only — not legal advice. Consult a qualified local tenant attorney.",
    };
  }
}
