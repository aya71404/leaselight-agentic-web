/**
 * leaselight-privacy-badge.js — Drop-In 1-Line <leaselight-privacy-badge> Web Component
 *
 * Reusable zero-dependency Custom Element for any Open Agentic Website (MIT License).
 * Displays live browser-local PII egress boundary status, IPI blocks, and ECDSA P-256
 * receipt chain verification state with Shadow DOM isolation.
 *
 * Usage:
 *   <script type="module" src="./lib/leaselight-privacy-badge.js"></script>
 *   <leaselight-privacy-badge pii-blocked="5" ipi-blocked="0" chain-length="3" chain-valid="true"></leaselight-privacy-badge>
 */

const TEMPLATE_CSS = `
  :host {
    display: inline-block;
    font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    color: #161616;
  }
  .badge-shell {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
    padding: 5px 11px;
    background: #FFFFFF;
    border: 1px solid #D6D1C7;
    border-radius: 3px;
    font-size: 10.5px;
    line-height: 1.3;
    letter-spacing: 0.02em;
    box-shadow: 0 1px 2px rgba(20, 20, 20, 0.03);
  }
  .badge-shell.tampered {
    border-color: #B51F1F;
    background: #FDF2F2;
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #14532D;
    flex-shrink: 0;
  }
  .badge-shell.tampered .dot {
    background: #B51F1F;
  }
  .title {
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #161616;
  }
  .sep {
    color: #A8A29E;
  }
  .metric {
    color: #4B5563;
  }
  .metric strong {
    color: #14532D;
    font-weight: 700;
  }
  .metric.alert strong {
    color: #B51F1F;
  }
`;

export class LeaseLightPrivacyBadge extends (typeof HTMLElement !== "undefined" ? HTMLElement : class {}) {
  static get observedAttributes() {
    return ["pii-blocked", "ipi-blocked", "chain-length", "chain-valid", "egress-bytes", "mode"];
  }

  constructor() {
    super();
    if (typeof this.attachShadow === "function") {
      this._root = this.attachShadow({ mode: "open" });
    }
  }

  connectedCallback() {
    this.render();
  }

  attributeChangedCallback() {
    this.render();
  }

  render() {
    if (!this._root) return;
    const piiBlocked = Number(this.getAttribute("pii-blocked") ?? 0);
    const ipiBlocked = Number(this.getAttribute("ipi-blocked") ?? 0);
    const chainLength = Number(this.getAttribute("chain-length") ?? 0);
    const chainValid = this.getAttribute("chain-valid") !== "false";
    const egressBytes = Number(this.getAttribute("egress-bytes") ?? 0);
    const tampered = !chainValid || egressBytes > 0;

    this._root.innerHTML = `
      <style>${TEMPLATE_CSS}</style>
      <div class="badge-shell ${tampered ? "tampered" : ""}" role="status" aria-label="LeaseLight privacy egress status">
        <span class="dot" aria-hidden="true"></span>
        <span class="title">SLY-GUARD</span>
        <span class="sep">|</span>
        <span class="metric ${egressBytes > 0 ? "alert" : ""}">PII Egress: <strong>${egressBytes} B</strong></span>
        <span class="sep">|</span>
        <span class="metric">Vaulted: <strong>${piiBlocked}</strong></span>
        <span class="sep">|</span>
        <span class="metric ${ipiBlocked > 0 ? "alert" : ""}">IPI Blocked: <strong>${ipiBlocked}</strong></span>
        <span class="sep">|</span>
        <span class="metric ${!chainValid ? "alert" : ""}">ECDSA P-256: <strong>${chainValid ? `${chainLength} SEALED` : "TAMPERED"}</strong></span>
      </div>
    `;
  }
}

export function registerPrivacyBadge(tagName = "leaselight-privacy-badge") {
  if (typeof customElements !== "undefined" && !customElements.get(tagName)) {
    customElements.define(tagName, LeaseLightPrivacyBadge);
  }
}

registerPrivacyBadge();
