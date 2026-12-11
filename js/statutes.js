/**
 * Deterministic residential tenant-rights statutory rules & clause-by-clause redline engine.
 * Pure data + pure code module — safe to import from index.html, site-actions.js,
 * and bridge/bridge-actions.js (never reads DOM or visitor-private state).
 */
import { sanitizeForEgress } from "../lib/sly-pii-guard.js";

function extractMatchingSentence(sanitizedText, patterns, fallback) {
  const sentences = String(sanitizedText || "")
    .split(/(?<=[.!?\n])\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
  for (const re of patterns) {
    const hit = sentences.find((s) => re.test(s));
    if (hit) return hit;
  }
  return fallback;
}

function fmtMoney(symbol, amount) {
  const rounded = Math.round(Number(amount) * 100) / 100;
  const formatted = Number.isInteger(rounded)
    ? rounded.toLocaleString("en-US")
    : rounded.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  return `${symbol}${formatted}`;
}

export class LeaseStatutes {
  static LINKED_PEERS = [
    {
      id: "agent_customs",
      name: "Agent Customs",
      networkUrl: "https://montbaga.github.io/agent-customs/agent_customs",
      manifestUrl: "https://montbaga.github.io/agent-customs/agent-manifest.json",
      networkJsonUrl: "https://montbaga.github.io/agent-customs/agent_customs.network.json",
      pageUrl: "https://montbaga.github.io/agent-customs/",
      origin: "https://montbaga.github.io",
      toolName: "agent_customs_agent_customs",
      role: "Agentic Website Security & Spec Inspection Peer",
      description:
        "Inspects Open Agentic Web manifests and agent instructions for hidden tricks, spec conformance, reachable origins, and drift before execution.",
    },
    {
      id: "plainly",
      name: "Plainly",
      networkUrl: "https://sainath998.github.io/plainly-agent/plainly_document_helper",
      manifestUrl: "https://sainath998.github.io/plainly-agent/agent-manifest.json",
      networkJsonUrl: "https://sainath998.github.io/plainly-agent/plainly_document_helper.network.json",
      pageUrl: "https://sainath998.github.io/plainly-agent/",
      origin: "https://sainath998.github.io",
      toolName: "plainly_agent_plainly_document_helper",
      role: "Plain-Language Document Explanation Peer",
      description:
        "Explains complex rental agreements, notices, and everyday household documents in clear, approachable plain language using redacted excerpts.",
    },
  ];

  static JURISDICTIONS = {
    "US-CA": {
      code: "US-CA",
      name: "California, USA",
      currency: "USD",
      currencySymbol: "$",
      maxDepositMonths: 1.0,
      maxApplicationFee: 62.02,
      depositReturnDays: 21,
      minEntryNoticeHours: 24,
      lateFeeStandard:
        "CA Civ. Code § 1671(d): flat punitive late fees are void unless a reasonable estimate of actual administrative damages.",
      statuteDeposit:
        "California Civil Code § 1950.5(c) (AB 12, effective July 1, 2024): caps residential security deposits at 1 month's rent for most landlords.",
      statuteAppFee:
        "California Civil Code § 1950.6(b): tenant screening/application fee cannot exceed actual out-of-pocket costs or the CPI-adjusted statutory cap ($62.02).",
      statuteReturn:
        "California Civil Code § 1950.5(g): itemized statement with receipts and remaining refund due within 21 calendar days of move-out.",
      statuteEntry:
        "California Civil Code § 1954: at least 24 hours reasonable written notice required for non-emergency landlord entry during normal business hours.",
      statuteHabitability:
        "California Civil Code § 1941.1 & § 1942.1: implied warranty of habitability is non-waivable public policy.",
      sourceUrl: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1950.5.",
      sourceUrls: {
        deposit: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1950.5.",
        appFee: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1950.6.",
        returnDays: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1950.5.",
        entry: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1954.",
        lateFee: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1671.",
        habitability: "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1941.1.",
      },
    },
    "US-NYC": {
      code: "US-NYC",
      name: "New York City, USA",
      currency: "USD",
      currencySymbol: "$",
      maxDepositMonths: 1.0,
      maxApplicationFee: 20,
      depositReturnDays: 14,
      minEntryNoticeHours: 24,
      lateFeeStandard:
        "NY Real Property Law § 238-a(2) (HSTPA 2019): capped at the lesser of $50 or 5% of monthly rent, only after a 5-day grace period.",
      statuteDeposit:
        "NY General Obligations Law § 7-108(1-a)(a) (HSTPA 2019): residential security deposit may not exceed 1 month's rent.",
      statuteAppFee:
        "NY Real Property Law § 238-a(1)(b) (HSTPA 2019): application, background, and credit-check fees are strictly capped at $20 total.",
      statuteReturn:
        "NY General Obligations Law § 7-108(1-a)(e): itemized statement and deposit refund must be delivered within 14 calendar days of vacating, or landlord forfeits all retention rights.",
      statuteEntry:
        "NYC Admin. Code § 27-2008 & 28 RCNY § 25-101: at least 24 hours advance notice for routine inspection and 1 week for non-emergency repairs.",
      statuteHabitability:
        "NY Real Property Law § 235-b: statutory Warranty of Habitability cannot be waived or modified by any lease clause.",
      sourceUrl: "https://www.nysenate.gov/legislation/laws/GOB/7-108",
      sourceUrls: {
        deposit: "https://www.nysenate.gov/legislation/laws/GOB/7-108",
        appFee: "https://www.nysenate.gov/legislation/laws/RPP/238-A",
        returnDays: "https://www.nysenate.gov/legislation/laws/GOB/7-108",
        entry: "https://www.nysenate.gov/legislation/laws/RPP/235-B",
        lateFee: "https://www.nysenate.gov/legislation/laws/RPP/238-A",
        habitability: "https://www.nysenate.gov/legislation/laws/RPP/235-B",
      },
    },
    "US-TX": {
      code: "US-TX",
      name: "Texas, USA",
      currency: "USD",
      currencySymbol: "$",
      maxDepositMonths: null,
      maxApplicationFee: null,
      depositReturnDays: 30,
      minEntryNoticeHours: 0,
      lateFeeStandard:
        "Texas Property Code § 92.019: late fee must be written in lease, assessed only after 2 full days past due, and capped at 10% of monthly rent (>4 units) or 12% (<=4 units).",
      statuteDeposit:
        "Texas Property Code Ch. 92 Subch. C (§ 92.104 & § 92.109): no statutory multiplier cap, but bad-faith retention past 30 days triggers 3x withheld amount + $100 + attorney fees.",
      statuteAppFee:
        "Texas Property Code § 92.3515: landlords must disclose written tenant-selection criteria before collecting any non-refundable application fee.",
      statuteReturn:
        "Texas Property Code § 92.103 & § 92.104: landlord must refund the deposit or provide an itemized deduction list within 30 calendar days after surrender.",
      statuteEntry:
        "Texas Property Code has no fixed statutory entry-notice hour minimum; notice is governed by lease terms and the covenant of quiet enjoyment.",
      statuteHabitability:
        "Texas Property Code § 92.052, § 92.056 & § 92.006(c): landlord's duty to repair conditions materially affecting health or safety cannot be blanket-waived.",
      sourceUrl: "https://statutes.capitol.texas.gov/Docs/PR/htm/PR.92.htm",
    },
    "UK-ENG": {
      code: "UK-ENG",
      name: "England, United Kingdom",
      currency: "GBP",
      currencySymbol: "£",
      maxDepositMonths: 1.1538, // Exact 5 weeks computed deterministically via (rent * 12 / 52) * 5
      maxApplicationFee: 0,
      depositReturnDays: 10,
      minEntryNoticeHours: 24,
      lateFeeStandard:
        "UK Tenant Fees Act 2019 Sch. 1 para. 4: flat default admin fees are banned; only simple interest at Bank of England base rate + 3% after 14 days overdue is lawful.",
      statuteDeposit:
        "UK Tenant Fees Act 2019 Schedule 1: tenancy deposit capped at 5 weeks' rent where annual rent is below £50,000 (6 weeks at or above £50,000).",
      statuteAppFee:
        "UK Tenant Fees Act 2019 § 1 & Schedule 1: letting, credit-check, referencing, inventory, and check-in administration fees charged to tenants are strictly prohibited (£0 cap).",
      statuteReturn:
        "Housing Act 2004 Tenancy Deposit Protection: deposit must be protected in an approved scheme within 30 days and returned within 10 calendar days of agreed move-out amount.",
      statuteEntry:
        "Housing Act 1988 § 11(6): landlord must give at least 24 hours written notice at reasonable times of day for inspections or repairs.",
      statuteHabitability:
        "Homes (Fitness for Human Habitation) Act 2018 & Landlord and Tenant Act 1985 § 11: statutory fitness and repair duties are non-waivable.",
      sourceUrl: "https://www.legislation.gov.uk/ukpga/2019/4/contents",
      sourceUrls: {
        deposit: "https://www.legislation.gov.uk/ukpga/2019/4/schedule/1",
        appFee: "https://www.legislation.gov.uk/ukpga/2019/4/section/1",
        returnDays: "https://www.legislation.gov.uk/ukpga/2004/34/part/6/chapter/4",
        entry: "https://www.legislation.gov.uk/ukpga/1985/70/section/11",
        lateFee: "https://www.legislation.gov.uk/ukpga/2019/4/schedule/1",
        habitability: "https://www.legislation.gov.uk/ukpga/2018/34/contents",
      },
    },
    "US-MA": {
      code: "US-MA",
      name: "Massachusetts, USA",
      currency: "USD",
      currencySymbol: "$",
      maxDepositMonths: 1.0,
      maxApplicationFee: 0,
      depositReturnDays: 30,
      minEntryNoticeHours: 24,
      trebleDamagesMultiplier: 3,
      lateFeeStandard:
        "Massachusetts M.G.L. c. 186 § 15B(1)(c): no late fee or interest penalty may be imposed until rent is at least 30 days overdue.",
      statuteDeposit:
        "Massachusetts M.G.L. c. 186 § 15B(1)(b)(iii) & § 15B(7): residential security deposit is capped at 1 month's rent in a separate interest-bearing MA account; statutory violations expose landlord to treble (3×) damages + 5% interest + attorney's fees.",
      statuteAppFee:
        "Massachusetts M.G.L. c. 186 § 15B(1)(b): lessors may only require first/last month's rent, 1-month security deposit, and new lock/key cost; landlord application or credit-check fees are prohibited ($0 cap).",
      statuteReturn:
        "Massachusetts M.G.L. c. 186 § 15B(4) & § 15B(7): sworn itemized deduction statement and remaining deposit must be returned within 30 days of tenancy end, or landlord forfeits retention rights and faces treble (3×) damages + 5% interest + attorney's fees.",
      statuteEntry:
        "Massachusetts M.G.L. c. 186 § 15B(1)(a): landlord entry is limited to statutory reasons (inspect, repair, show) at reasonable times upon reasonable advance notice (24 hours standard).",
      statuteHabitability:
        "Massachusetts State Sanitary Code (M.G.L. c. 111 § 127A) & M.G.L. c. 186 § 15B(8): implied warranty of habitability is non-waivable, and any lease provision waiving § 15B protections is void.",
      sourceUrl: "https://malegislature.gov/Laws/GeneralLaws/PartII/TitleI/Chapter186/Section15B",
      sourceUrls: {
        deposit: "https://malegislature.gov/Laws/GeneralLaws/PartII/TitleI/Chapter186/Section15B",
        appFee: "https://malegislature.gov/Laws/GeneralLaws/PartII/TitleI/Chapter186/Section15B",
        returnDays: "https://malegislature.gov/Laws/GeneralLaws/PartII/TitleI/Chapter186/Section15B",
        entry: "https://malegislature.gov/Laws/GeneralLaws/PartII/TitleI/Chapter186/Section15B",
        lateFee: "https://malegislature.gov/Laws/GeneralLaws/PartII/TitleI/Chapter186/Section15B",
        habitability: "https://malegislature.gov/Laws/GeneralLaws/PartI/TitleXVI/Chapter111/Section127A",
      },
    },
    "US-WA": {
      code: "US-WA",
      name: "Washington, USA",
      currency: "USD",
      currencySymbol: "$",
      maxDepositMonths: null,
      maxApplicationFee: null,
      depositReturnDays: 30,
      minEntryNoticeHours: 48,
      lateFeeStandard:
        "Washington RCW 59.18.170(2) & RCW 59.18.230: landlord may not charge a late fee until rent is at least 5 calendar days past due; punitive non-statutory penalties are unenforceable.",
      statuteDeposit:
        "Washington RCW 59.18.260 & RCW 59.18.280: no statewide multiplier cap (Seattle SMC 7.24.035 caps at 1 month), but a signed move-in condition checklist and trust-account notice are required; intentional wrongful retention triggers up to 2× deposit + attorney's fees.",
      statuteAppFee:
        "Washington RCW 59.18.257: tenant screening fees may not exceed actual third-party report cost and require prior written disclosure of screening criteria.",
      statuteReturn:
        "Washington RCW 59.18.280: landlord must return the deposit or provide a full, specific itemized statement with copies of repair estimates, invoices, or receipts within 30 calendar days after move-out (up to 2× deposit damages for intentional violation).",
      statuteEntry:
        "Washington RCW 59.18.150(6): landlord must give at least 2 days (48 hours) written notice of intent to enter for inspections or repairs (24 hours only to show the unit to prospective tenants or buyers).",
      statuteHabitability:
        "Washington RCW 59.18.060 & RCW 59.18.230(2): landlord's statutory habitability and repair obligations are strictly non-waivable; any lease clause waiving RLTA rights is void and unenforceable.",
      sourceUrl: "https://app.leg.wa.gov/RCW/default.aspx?cite=59.18.280",
      sourceUrls: {
        deposit: "https://app.leg.wa.gov/RCW/default.aspx?cite=59.18.260",
        appFee: "https://app.leg.wa.gov/RCW/default.aspx?cite=59.18.257",
        returnDays: "https://app.leg.wa.gov/RCW/default.aspx?cite=59.18.280",
        entry: "https://app.leg.wa.gov/RCW/default.aspx?cite=59.18.150",
        lateFee: "https://app.leg.wa.gov/RCW/default.aspx?cite=59.18.170",
        habitability: "https://app.leg.wa.gov/RCW/default.aspx?cite=59.18.230",
      },
    },
  };

  static SAMPLES = {
    sf_overcharge: {
      id: "sf_overcharge",
      shortLabel: "San Francisco (CA AB 12)",
      title: "San Francisco 1BR — CA AB 12 Deposit Excess & Habitability Waiver",
      jurisdiction: "US-CA",
      monthlyRent: 3200,
      securityDeposit: 6400,
      applicationFeeAmount: 95,
      depositReturnDays: 45,
      entryNoticeHours: 4,
      lateFeeAmount: 350,
      leaseExcerpt:
        "RESIDENTIAL LEASE AGREEMENT (SAN FRANCISCO, CALIFORNIA). Tenant: Maya Chen (maya.chen@example.com, 415-555-0192, SSN 412-88-9021, Routing: 121000358, Account: 8840192837) at 742 Valencia Street, Apt 4B. Base monthly rent is $3,200. Security deposit of $6,400 (two months' rent) shall be held and refunded within 45 days after move-out. Non-refundable credit screening application fee of $95. Landlord may enter the premises with 4 hours notice for inspections. Late fee of $350 applies if rent is 1 day late. Tenant hereby waives the implied warranty of habitability and accepts unit as-is.",
    },
    nyc_hstpa: {
      id: "nyc_hstpa",
      shortLabel: "Brooklyn (NYC HSTPA)",
      title: "Brooklyn Studio — NY HSTPA Deposit, $125 App Fee & $200 Late Fee",
      jurisdiction: "US-NYC",
      monthlyRent: 2600,
      securityDeposit: 5200,
      applicationFeeAmount: 125,
      depositReturnDays: 30,
      entryNoticeHours: 12,
      lateFeeAmount: 200,
      leaseExcerpt:
        "NEW YORK CITY APARTMENT LEASE (BROOKLYN, NY). Tenant: Jordan Rivera (jordan.rivera@example.org, 718-555-0144, SSN 318-55-7741, Account: 9920145120) at 118 Bedford Avenue, Unit 3A. Monthly rent $2,600. Security deposit $5,200 refunded within 30 days of vacating. Mandatory application fee of $125 for credit and background review. Management reserves access upon 12 hours notice. Late fee of $200 assessed on day 2 of each month.",
    },
    tx_austin: {
      id: "tx_austin",
      shortLabel: "Austin (TX Prop. Code)",
      title: "Austin 2BR — Texas §92.104 45-Day Refund & §92.019 Punitive Late Fee",
      jurisdiction: "US-TX",
      monthlyRent: 2150,
      securityDeposit: 2150,
      applicationFeeAmount: 65,
      depositReturnDays: 45,
      entryNoticeHours: 24,
      lateFeeAmount: 325,
      leaseExcerpt:
        "TEXAS RESIDENTIAL LEASE (AUSTIN, TEXAS). Tenant: Elena Alvarez (elena.alvarez@example.net, 512-555-0183, SSN 529-44-6102, Routing: 111000614) at 2408 South Congress Avenue, Apt 205. Monthly rent $2,150. Security deposit $2,150 shall be itemized and returned within 45 days after surrender. Late fee of $325 (15.1% of rent) charged immediately on the 2nd of the month without grace period. Tenant agrees to waive landlord repair and habitability obligations for plumbing and HVAC systems.",
    },
    london_tfa: {
      id: "london_tfa",
      shortLabel: "London (UK TFA 2019)",
      title: "Camden Flat, London — UK Tenant Fees Act 2019 Deposit & Admin Fee Ban",
      jurisdiction: "UK-ENG",
      monthlyRent: 2200,
      securityDeposit: 4400,
      applicationFeeAmount: 180,
      depositReturnDays: 28,
      entryNoticeHours: 6,
      lateFeeAmount: 150,
      leaseExcerpt:
        "ASSURED SHORTHOLD TENANCY (ENGLAND, LONDON). Tenant: Alex Patel (alex.patel@example.co.uk, +44 7700 900412, Sort Code: 20-45-19, Account: 66291048) at 19 Camden Road, Flat 2, NW1 9LJ. Monthly rent £2,200. Tenancy deposit £4,400 (two months' rent), returned within 28 days of checkout. Mandatory check-in and administration fee of £180 payable before keys. Landlord inspection notice is 6 hours. Flat default fee of £150 charged for any rent arrears.",
    },
    boston_ma_15b: {
      id: "boston_ma_15b",
      shortLabel: "Boston (MA § 15B)",
      title: "Back Bay, Boston 1BR — MA M.G.L. c. 186 § 15B Cap, 30-Day Return & Treble-Damages Exposure",
      jurisdiction: "US-MA",
      monthlyRent: 3100,
      securityDeposit: 6200,
      applicationFeeAmount: 75,
      depositReturnDays: 45,
      entryNoticeHours: 8,
      lateFeeAmount: 175,
      leaseExcerpt:
        "MASSACHUSETTS RESIDENTIAL LEASE (BOSTON, MA). Tenant: Hannah Okafor (hannah.okafor@example.com, 617-555-0164, SSN 441-72-3890, Routing: 011000138, Account: 7742091845) at 284 Newbury Street, Apt 3F. Base monthly rent is $3,100. Security deposit of $6,200 (two months' rent) shall be held in landlord's general account and refunded within 45 days after move-out. Non-refundable landlord application fee of $75 due upon submission. Landlord may enter the premises with 8 hours notice for routine inspections. Late fee of $175 applies if rent is 5 days overdue. Tenant hereby waives the implied warranty of habitability and statutory M.G.L. c. 186 repair obligations.",
    },
    seattle_wa_rcw: {
      id: "seattle_wa_rcw",
      shortLabel: "Seattle (WA RCW 59.18)",
      title: "Capitol Hill, Seattle 1BR — WA RCW 59.18.280 30-Day Return, 48-Hr Notice & Non-Waivable Habitability",
      jurisdiction: "US-WA",
      monthlyRent: 2450,
      securityDeposit: 2450,
      applicationFeeAmount: 45,
      depositReturnDays: 45,
      entryNoticeHours: 24,
      lateFeeAmount: 275,
      leaseExcerpt:
        "WASHINGTON RESIDENTIAL LEASE AGREEMENT (SEATTLE, WA). Tenant: Devon Morales (devon.morales@example.org, 206-555-0137, SSN 532-61-8420, Routing: 125000024, Account: 6639104821) at 1420 East Pine Street, Apt 5C. Base monthly rent is $2,450. Security deposit of $2,450 shall be returned within 45 days after move-out without itemized repair receipts. Landlord may enter the dwelling upon 24 hours notice for routine inspections and maintenance. Late fee of $275 is assessed on day 2 of the month if rent is unpaid. Tenant agrees to waive landlord statutory habitability and repair duties under RCW 59.18.",
    },
  };

  static jurisdictionCodes() {
    return Object.keys(LeaseStatutes.JURISDICTIONS);
  }

  static sampleIds() {
    return Object.keys(LeaseStatutes.SAMPLES);
  }

  static computeDepositCap(rule, monthlyRent) {
    if (rule.maxDepositMonths === null) return null;
    if (rule.code === "UK-ENG") {
      const annualRent = monthlyRent * 12;
      const weeks = annualRent >= 50000 ? 6 : 5;
      return {
        amount: Math.floor((annualRent / 52) * weeks),
        label: `${weeks} weeks' rent (${annualRent >= 50000 ? "annual rent >= £50k" : "annual rent < £50k"})`,
      };
    }
    return {
      amount: Math.round(monthlyRent * rule.maxDepositMonths),
      label: `${rule.maxDepositMonths.toFixed(1)}x monthly rent`,
    };
  }

  /**
   * Pure deterministic legal-cap screening + Clause-by-Clause Redline Diff generator.
   * Code decides every flag, overcharge delta, and replacement clause; LLM only explains.
   */
  static auditTerms({
    jurisdiction,
    monthlyRent,
    securityDeposit,
    depositReturnDays,
    entryNoticeHours,
    lateFeeAmount = 0,
    applicationFeeAmount = 0,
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
    const safeLateFee = Number.isFinite(Number(lateFeeAmount)) ? Math.max(0, Number(lateFeeAmount)) : 0;
    const safeAppFee = Number.isFinite(Number(applicationFeeAmount)) ? Math.max(0, Number(applicationFeeAmount)) : 0;

    const firewall = sanitizeForEgress(leaseExcerpt);
    const sanitized = firewall.sanitized;
    const sym = rule.currencySymbol;
    const findings = [];
    const depositRatio = Number((securityDeposit / monthlyRent).toFixed(2));
    let totalUpfrontOvercharge = 0;
    let totalMonthlyOvercharge = 0;

    // 1) Security Deposit Cap
    const cap = LeaseStatutes.computeDepositCap(rule, monthlyRent);
    if (cap !== null && securityDeposit > cap.amount) {
      const overcharge = Math.round((securityDeposit - cap.amount) * 100) / 100;
      const trebleExposure =
        rule.trebleDamagesMultiplier && rule.code === "US-MA"
          ? Math.round(overcharge * rule.trebleDamagesMultiplier * 100) / 100
          : null;
      totalUpfrontOvercharge += overcharge;
      const offendingQuote = extractMatchingSentence(
        sanitized,
        [/deposit/i],
        `Security deposit of ${fmtMoney(sym, securityDeposit)} (${depositRatio}x monthly rent) shall be collected prior to occupancy.`
      );
      findings.push({
        id: "DEPOSIT_OVER_CAP",
        severity: "HIGH",
        clause: "Security Deposit Statutory Cap",
        leaseValue: `${fmtMoney(sym, securityDeposit)} (${depositRatio}x rent)`,
        statutoryLimit: trebleExposure
          ? `<= ${fmtMoney(sym, cap.amount)} (${cap.label} · 3× treble exposure: ${fmtMoney(sym, trebleExposure)})`
          : `<= ${fmtMoney(sym, cap.amount)} (${cap.label})`,
        overchargeAmount: overcharge,
        trebleDamagesExposure: trebleExposure,
        overchargePeriod: "upfront",
        currencySymbol: sym,
        citation: rule.statuteDeposit,
        sourceUrl: rule.sourceUrls?.deposit || rule.sourceUrl,
        offendingClauseQuote: offendingQuote,
        compliantReplacementClause:
          rule.code === "US-MA"
            ? `Security deposit shall not exceed ${fmtMoney(sym, cap.amount)} (${cap.label}) and shall be held in a separate interest-bearing Massachusetts bank account with receipt provided within 30 days, per M.G.L. c. 186 § 15B.`
            : `Security deposit shall not exceed ${fmtMoney(sym, cap.amount)} (${cap.label}), strictly complying with ${rule.statuteDeposit.split(":")[0]}.`,
        negotiationAsk: trebleExposure
          ? `Reduce security deposit from ${fmtMoney(sym, securityDeposit)} to ${fmtMoney(sym, cap.amount)} (saving ${fmtMoney(sym, overcharge)} upfront; non-compliance carries M.G.L. c. 186 § 15B(7) treble-damages exposure of ${fmtMoney(sym, trebleExposure)}+).`
          : `Reduce security deposit from ${fmtMoney(sym, securityDeposit)} to ${fmtMoney(sym, cap.amount)} (saving ${fmtMoney(sym, overcharge)} upfront).`,
      });
    }

    // 2) Application / Screening / Prohibited Admin Fee Cap
    if (rule.maxApplicationFee !== null && safeAppFee > rule.maxApplicationFee) {
      const overcharge = Math.round((safeAppFee - rule.maxApplicationFee) * 100) / 100;
      totalUpfrontOvercharge += overcharge;
      const offendingQuote = extractMatchingSentence(
        sanitized,
        [/(?:application|screening|credit|check-in|admin(?:istration)?)\s+fee/i],
        `Mandatory application/administration fee of ${fmtMoney(sym, safeAppFee)} payable by Tenant.`
      );
      const zeroFeeClause =
        rule.code === "UK-ENG"
          ? "Prohibited Letting / Admin Fee"
          : rule.code === "US-MA"
            ? "Prohibited Landlord Application Fee (M.G.L. c. 186 § 15B)"
            : "Prohibited Application / Admin Fee";
      findings.push({
        id: "PROHIBITED_OR_EXCESS_APP_FEE",
        severity: "HIGH",
        clause: rule.maxApplicationFee === 0 ? zeroFeeClause : "Application / Screening Fee Cap",
        leaseValue: fmtMoney(sym, safeAppFee),
        statutoryLimit:
          rule.maxApplicationFee === 0
            ? `${sym}0 (prohibited tenant fee)`
            : `<= ${fmtMoney(sym, rule.maxApplicationFee)}`,
        overchargeAmount: overcharge,
        overchargePeriod: "upfront",
        currencySymbol: sym,
        citation: rule.statuteAppFee,
        sourceUrl: rule.sourceUrls?.appFee || rule.sourceUrl,
        offendingClauseQuote: offendingQuote,
        compliantReplacementClause:
          rule.maxApplicationFee === 0
            ? rule.code === "US-MA"
              ? `No landlord application, credit-check, or screening fee shall be collected from Tenant; upfront payments are restricted strictly to statutory items under Massachusetts M.G.L. c. 186 § 15B(1)(b).`
              : `No tenant administration, referencing, inventory, or check-in fees shall be charged, per UK Tenant Fees Act 2019 § 1.`
            : `Total tenant application and credit-screening fees shall not exceed ${fmtMoney(sym, rule.maxApplicationFee)}, with itemized receipt provided upon request (${rule.statuteAppFee.split(":")[0]}).`,
        negotiationAsk:
          rule.maxApplicationFee === 0
            ? `Remove the unlawful ${fmtMoney(sym, safeAppFee)} tenant application/administration fee entirely (${fmtMoney(sym, overcharge)} saved).`
            : `Cap application/screening fee at ${fmtMoney(sym, rule.maxApplicationFee)} instead of ${fmtMoney(sym, safeAppFee)} (${fmtMoney(sym, overcharge)} saved).`,
      });
    }

    // 3) Deposit Return Window
    if (depositReturnDays > rule.depositReturnDays) {
      const trebleExposure =
        rule.trebleDamagesMultiplier && rule.code === "US-MA" && securityDeposit > 0
          ? Math.round(securityDeposit * rule.trebleDamagesMultiplier * 100) / 100
          : null;
      const offendingQuote = extractMatchingSentence(
        sanitized,
        [/(?:refund|return|held|itemiz)\w*.*?\b\d+\s*(?:calendar\s+)?days/i, /deposit/i],
        `Security deposit shall be itemized and refunded within ${depositReturnDays} days after move-out.`
      );
      findings.push({
        id: "RETURN_WINDOW_TOO_LONG",
        severity: "HIGH",
        clause:
          rule.code === "US-MA"
            ? "Deposit Refund Deadline & Treble-Damages Exposure"
            : rule.code === "US-WA"
              ? "30-Day Itemized Deposit Return & Receipt Mandate"
              : "Deposit Refund Deadline",
        leaseValue: `${depositReturnDays} calendar days`,
        statutoryLimit: trebleExposure
          ? `<= ${rule.depositReturnDays} calendar days (3× treble exposure: ${fmtMoney(sym, trebleExposure)})`
          : rule.code === "US-WA"
            ? `<= ${rule.depositReturnDays} calendar days + itemized invoices/receipts (2× penalty)`
            : `<= ${rule.depositReturnDays} calendar days`,
        overchargeAmount: 0,
        trebleDamagesExposure: trebleExposure,
        overchargePeriod: "statutory_deadline",
        currencySymbol: sym,
        citation: rule.statuteReturn,
        sourceUrl: rule.sourceUrls?.returnDays || rule.sourceUrl,
        offendingClauseQuote: offendingQuote,
        compliantReplacementClause:
          rule.code === "US-WA"
            ? `Landlord shall return the full security deposit or deliver a specific itemized statement accompanied by copies of repair estimates, invoices, or receipts within 30 calendar days after move-out, pursuant to Washington RCW 59.18.280.`
            : rule.code === "US-MA"
              ? `Landlord shall return the security deposit plus statutory interest or provide a sworn itemized statement of damages with receipts within 30 days of tenancy termination, pursuant to Massachusetts M.G.L. c. 186 § 15B(4) & § 15B(7).`
              : `Landlord shall return the security deposit and any itemized deduction statement within ${rule.depositReturnDays} calendar days of tenancy surrender, pursuant to ${rule.statuteReturn.split(":")[0]}.`,
        negotiationAsk: trebleExposure
          ? `Shorten deposit refund deadline from ${depositReturnDays} days to at most ${rule.depositReturnDays} days (violations trigger M.G.L. c. 186 § 15B(7) treble damages up to ${fmtMoney(sym, trebleExposure)} + attorney's fees).`
          : `Shorten deposit refund deadline from ${depositReturnDays} days to at most ${rule.depositReturnDays} calendar days.`,
      });
    }

    // 4) Landlord Entry Notice Hours
    if (rule.minEntryNoticeHours > 0 && entryNoticeHours < rule.minEntryNoticeHours) {
      const offendingQuote = extractMatchingSentence(
        sanitized,
        [/(?:enter|entry|access|inspection)\b.*?\b\d+\s*hours?/i, /\b\d+\s*hours?\s*notice/i],
        `Landlord may enter the premises upon ${entryNoticeHours} hours notice for inspections or repairs.`
      );
      findings.push({
        id: "ENTRY_NOTICE_TOO_SHORT",
        severity: "MEDIUM",
        clause: "Landlord Entry Notice Minimum",
        leaseValue: `${entryNoticeHours} hours notice`,
        statutoryLimit: `>= ${rule.minEntryNoticeHours} hours written notice`,
        overchargeAmount: 0,
        overchargePeriod: "privacy_protection",
        currencySymbol: sym,
        citation: rule.statuteEntry,
        sourceUrl: rule.sourceUrls?.entry || rule.sourceUrl,
        offendingClauseQuote: offendingQuote,
        compliantReplacementClause: `Except in genuine emergencies, Landlord shall provide at least ${rule.minEntryNoticeHours} hours advance written notice and enter only during reasonable business hours (${rule.statuteEntry.split(":")[0]}).`,
        negotiationAsk: `Increase advance written entry notice from ${entryNoticeHours} hours to at least ${rule.minEntryNoticeHours} hours.`,
      });
    }

    // 5) Late Fee Statutory Caps (jurisdiction-specific deterministic math)
    if (jurisdiction === "US-NYC") {
      const nycMax = Math.min(50, Math.round(monthlyRent * 0.05 * 100) / 100);
      if (safeLateFee > nycMax) {
        const overcharge = Math.round((safeLateFee - nycMax) * 100) / 100;
        totalMonthlyOvercharge += overcharge;
        const offendingQuote = extractMatchingSentence(
          sanitized,
          [/late\s+fee/i],
          `Late fee of ${fmtMoney(sym, safeLateFee)} assessed on overdue rent.`
        );
        findings.push({
          id: "LATE_FEE_OVER_CAP",
          severity: "HIGH",
          clause: "Late Rent Fee Cap (NY RPL § 238-a)",
          leaseValue: fmtMoney(sym, safeLateFee),
          statutoryLimit: `<= ${fmtMoney(sym, nycMax)} (lesser of $50 or 5% after 5-day grace)`,
          overchargeAmount: overcharge,
          overchargePeriod: "per_occurrence",
          currencySymbol: sym,
          citation: rule.lateFeeStandard,
          sourceUrl: rule.sourceUrls?.lateFee || rule.sourceUrl,
          offendingClauseQuote: offendingQuote,
          compliantReplacementClause: `Any late fee shall not exceed ${fmtMoney(sym, nycMax)} (the lesser of $50 or 5% of monthly rent) and may only be assessed if rent remains unpaid more than 5 calendar days past due (NY RPL § 238-a(2)).`,
          negotiationAsk: `Cap late fee at ${fmtMoney(sym, nycMax)} with mandatory 5-day statutory grace period (${fmtMoney(sym, overcharge)} excess eliminated).`,
        });
      }
    } else if (jurisdiction === "US-TX") {
      const txMaxTenPct = Math.round(monthlyRent * 0.1 * 100) / 100;
      if (safeLateFee > txMaxTenPct) {
        const overcharge = Math.round((safeLateFee - txMaxTenPct) * 100) / 100;
        totalMonthlyOvercharge += overcharge;
        const offendingQuote = extractMatchingSentence(
          sanitized,
          [/late\s+fee/i],
          `Late fee of ${fmtMoney(sym, safeLateFee)} charged immediately on unpaid rent.`
        );
        findings.push({
          id: "LATE_FEE_OVER_CAP",
          severity: "HIGH",
          clause: "Late Fee Cap & 2-Day Grace Period (TX Prop. Code § 92.019)",
          leaseValue: `${fmtMoney(sym, safeLateFee)} (${((safeLateFee / monthlyRent) * 100).toFixed(1)}% of rent)`,
          statutoryLimit: `<= ${fmtMoney(sym, txMaxTenPct)} (10% cap for >4 units; 12% for <=4 units) after 2 full days`,
          overchargeAmount: overcharge,
          overchargePeriod: "per_occurrence",
          currencySymbol: sym,
          citation: rule.lateFeeStandard,
          sourceUrl: rule.sourceUrls?.lateFee || rule.sourceUrl,
          offendingClauseQuote: offendingQuote,
          compliantReplacementClause: `A reasonable late fee not exceeding ${fmtMoney(sym, txMaxTenPct)} (10% of monthly rent for properties >4 units) may be charged only if rent remains unpaid for at least two full days after the due date (TX Prop. Code § 92.019).`,
          negotiationAsk: `Reduce late fee from ${fmtMoney(sym, safeLateFee)} to <= ${fmtMoney(sym, txMaxTenPct)} and add Texas's mandatory 2-full-day grace period.`,
        });
      }
    } else if (jurisdiction === "US-MA" && safeLateFee > 0) {
      const earlyPenaltyMentioned =
        /\b(?:[1-9]|1\d|2\d)\s*days?\s*(?:late|overdue|past\s+due)|day\s+[1-9]\b|immediate/i.test(sanitized);
      if (earlyPenaltyMentioned || safeLateFee > monthlyRent * 0.05) {
        const overcharge = earlyPenaltyMentioned
          ? safeLateFee
          : Math.round((safeLateFee - Math.round(monthlyRent * 0.05)) * 100) / 100;
        totalMonthlyOvercharge += overcharge;
        const offendingQuote = extractMatchingSentence(
          sanitized,
          [/late\s+fee/i],
          `Late fee of ${fmtMoney(sym, safeLateFee)} assessed before 30 days overdue.`
        );
        findings.push({
          id: "LATE_FEE_OVER_CAP",
          severity: "HIGH",
          clause: "30-Day Statutory Late Fee Grace Period (M.G.L. c. 186 § 15B)",
          leaseValue: fmtMoney(sym, safeLateFee),
          statutoryLimit: "$0 before 30 days overdue (M.G.L. c. 186 § 15B(1)(c))",
          overchargeAmount: overcharge,
          overchargePeriod: "per_occurrence",
          currencySymbol: sym,
          citation: rule.lateFeeStandard,
          sourceUrl: rule.sourceUrls?.lateFee || rule.sourceUrl,
          offendingClauseQuote: offendingQuote,
          compliantReplacementClause: `No late fee or interest penalty may be charged unless rent remains unpaid for at least 30 calendar days after the due date, pursuant to Massachusetts M.G.L. c. 186 § 15B(1)(c).`,
          negotiationAsk: `Strike the unlawful ${fmtMoney(sym, safeLateFee)} early late penalty and enforce Massachusetts's mandatory 30-day grace period.`,
        });
      }
    } else if (jurisdiction === "UK-ENG" && safeLateFee > 0) {
      totalMonthlyOvercharge += safeLateFee;
      const offendingQuote = extractMatchingSentence(
        sanitized,
        [/(?:default|late)\s+fee/i],
        `Flat default fee of ${fmtMoney(sym, safeLateFee)} charged for late rent.`
      );
      findings.push({
        id: "PROHIBITED_FLAT_DEFAULT_FEE",
        severity: "HIGH",
        clause: "Prohibited Flat Default Fee (UK TFA 2019)",
        leaseValue: fmtMoney(sym, safeLateFee),
        statutoryLimit: "£0 flat fee (simple interest BoE + 3% only after 14 days overdue)",
        overchargeAmount: safeLateFee,
        overchargePeriod: "per_occurrence",
        currencySymbol: sym,
        citation: rule.lateFeeStandard,
        sourceUrl: rule.sourceUrls?.lateFee || rule.sourceUrl,
        offendingClauseQuote: offendingQuote,
        compliantReplacementClause: `No flat administration or penalty fee shall apply to late rent; statutory interest is limited to Bank of England base rate + 3% per annum accruing only after rent is 14 days overdue (Tenant Fees Act 2019 Sch. 1).`,
        negotiationAsk: `Strike the unlawful ${fmtMoney(sym, safeLateFee)} flat default fee and replace with Tenant Fees Act 2019 statutory interest terms.`,
      });
    } else if (safeLateFee > monthlyRent * 0.05) {
      const caRef = Math.round(monthlyRent * 0.05);
      const overcharge = Math.round((safeLateFee - caRef) * 100) / 100;
      totalMonthlyOvercharge += overcharge;
      const offendingQuote = extractMatchingSentence(
        sanitized,
        [/late\s+fee/i],
        `Late fee of ${fmtMoney(sym, safeLateFee)} assessed on overdue rent.`
      );
      findings.push({
        id: "LATE_FEE_EXCESSIVE",
        severity: "MEDIUM",
        clause: "Liquidated Damages / Late Fee Reasonableness",
        leaseValue: `${fmtMoney(sym, safeLateFee)} (${Math.round((safeLateFee / monthlyRent) * 100)}% of rent)`,
        statutoryLimit: `Reasonable actual damages estimate (typically <= 5% / ${fmtMoney(sym, caRef)})`,
        overchargeAmount: overcharge,
        overchargePeriod: "per_occurrence",
        currencySymbol: sym,
        citation: rule.lateFeeStandard,
        sourceUrl: rule.sourceUrls?.lateFee || rule.sourceUrl,
        offendingClauseQuote: offendingQuote,
        compliantReplacementClause: `Any late charge shall reflect a reasonable estimate of actual administrative damages (not to exceed ${fmtMoney(sym, caRef)}) assessed only after a written grace period, pursuant to ${rule.lateFeeStandard.split(":")[0]}.`,
        negotiationAsk: `Challenge punitive ${fmtMoney(sym, safeLateFee)} flat late fee under ${rule.lateFeeStandard.split(":")[0]} and reduce to <= ${fmtMoney(sym, caRef)}.`,
      });
    }

    // 6) Non-waivable Habitability / Repair Waiver Detection
    if (/waiv\w*[\s\w,-]{0,45}(?:habitability|repair\w*|fitness)/i.test(sanitized)) {
      const offendingQuote = extractMatchingSentence(
        sanitized,
        [/waiv\w*[\s\w,-]{0,45}(?:habitability|repair\w*|fitness)/i],
        "Tenant waives implied warranty of habitability and landlord statutory repair duties."
      );
      findings.push({
        id: "ILLEGAL_HABITABILITY_WAIVER",
        severity: "HIGH",
        clause: "Unenforceable Habitability / Repair Waiver",
        leaseValue: "Lease attempts to waive statutory habitability/repair duties",
        statutoryLimit: "Non-waivable public-policy tenant right",
        overchargeAmount: 0,
        overchargePeriod: "void_clause",
        currencySymbol: sym,
        citation: rule.statuteHabitability,
        sourceUrl: rule.sourceUrls?.habitability || rule.sourceUrl,
        offendingClauseQuote: offendingQuote,
        compliantReplacementClause: `Landlord shall maintain the premises in habitable, safe, and code-compliant condition throughout the tenancy; nothing in this Agreement waives Tenant's statutory rights under ${rule.statuteHabitability.split(":")[0]}.`,
        negotiationAsk: `Delete the void habitability/repair waiver clause in full prior to signing.`,
      });
    }

    const highCount = findings.filter((f) => f.severity === "HIGH").length;
    const verdict =
      highCount > 0
        ? "STATUTORY_RED_FLAGS"
        : findings.length > 0
          ? "REVIEW_RECOMMENDED"
          : "NO_CAP_VIOLATIONS_DETECTED";

    return {
      ok: true,
      jurisdiction: rule.code,
      jurisdictionName: rule.name,
      currency: rule.currency,
      currencySymbol: sym,
      depositRatio,
      verdict,
      highCount,
      totalFindings: findings.length,
      totalUpfrontOvercharge: Math.round(totalUpfrontOvercharge * 100) / 100,
      totalMonthlyOvercharge: Math.round(totalMonthlyOvercharge * 100) / 100,
      totalPotentialOvercharge: Math.round((totalUpfrontOvercharge + totalMonthlyOvercharge) * 100) / 100,
      findings,
      sanitizedExcerpt: sanitized,
      piiRedactedCount: firewall.piiRedactedCount,
      piiTagsBlocked: firewall.piiTagsBlocked,
      blockedPiiBytes: firewall.blockedPiiBytes,
      ipiThreatCount: firewall.ipiThreatCount,
      ipiThreats: firewall.ipiThreats,
      bidiCount: firewall.bidiCount,
      unicodeTagCount: firewall.unicodeTagCount,
      zeroWidthCount: firewall.zeroWidthCount,
      codePoints: firewall.codePoints,
      uniqueCodePoints: firewall.uniqueCodePoints,
      codePointDetails: firewall.codePointDetails,
      invisibleByteCount: firewall.invisibleByteCount,
      cveFlags: firewall.cveFlags,
      disclaimer:
        "Unofficial deterministic statutory screening for informational awareness only — not legal advice. Consult a qualified local tenant attorney.",
    };
  }
}
