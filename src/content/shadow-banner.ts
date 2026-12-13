import { getBannerCopy } from '../shared/i18n';
import type { ResolvedLocale, RiskSignal } from '../shared/types';

const HOST_ID = 'basalt-shield-host';
const AUTO_DISMISS_MS = 10_000;

export interface BannerCallbacks {
  onAllowOnce?: () => void;
  onTrustSite: () => void;
  onDismiss: () => void;
}

export class ShadowWarningBanner {
  private host: HTMLDivElement | null = null;
  private observer: MutationObserver | null = null;
  private activeSignal: RiskSignal | null = null;
  private callbacks: BannerCallbacks | null = null;
  private locale: ResolvedLocale = 'zh_TW';
  private dismissTimer: number | null = null;
  private isHoveredOrExpanded = false;
  private boundKeydown: ((ev: KeyboardEvent) => void) | null = null;

  show(signal: RiskSignal, callbacks: BannerCallbacks, locale: ResolvedLocale = 'zh_TW'): void {
    this.activeSignal = signal;
    this.callbacks = callbacks;
    this.locale = locale;
    this.isHoveredOrExpanded = false;
    this.mount();
    this.armAutoDismiss();
  }

  dismiss(): void {
    this.clearTimer();
    if (this.boundKeydown) {
      window.removeEventListener('keydown', this.boundKeydown, true);
      this.boundKeydown = null;
    }
    this.activeSignal = null;
    this.observer?.disconnect();
    this.observer = null;
    this.host?.remove();
    this.host = null;
  }

  private clearTimer(): void {
    if (this.dismissTimer !== null) {
      window.clearTimeout(this.dismissTimer);
      this.dismissTimer = null;
    }
  }

  private armAutoDismiss(): void {
    this.clearTimer();
    if (this.isHoveredOrExpanded) return;
    this.dismissTimer = window.setTimeout(() => {
      if (!this.isHoveredOrExpanded) {
        this.callbacks?.onDismiss();
        this.dismiss();
      }
    }, AUTO_DISMISS_MS);
  }

  private mount(): void {
    if (!this.activeSignal || !document.documentElement) return;

    this.host?.remove();
    if (this.boundKeydown) {
      window.removeEventListener('keydown', this.boundKeydown, true);
    }

    const host = document.createElement('div');
    host.id = HOST_ID;
    host.style.cssText =
      'position:fixed!important;top:18px!important;right:18px!important;z-index:2147483647!important;max-width:402px!important;width:calc(100vw - 36px)!important;pointer-events:auto!important;';

    const shadow = host.attachShadow({ mode: 'closed' });
    const sig = this.activeSignal;
    const copy = getBannerCopy(this.locale);
    const isHigh = sig.severity === 'high';
    const dotColor = isHigh ? '#B57474' : '#B89458';
    const tagBg = isHigh ? 'rgba(181, 116, 116, 0.15)' : 'rgba(184, 148, 88, 0.14)';
    const tagColor = isHigh ? '#C99090' : '#C5A775';
    const tagText = isHigh ? copy.badgeHigh : copy.badgeMedium;

    const style = document.createElement('style');
    style.textContent = `
      * {
        box-sizing: border-box;
        font-family: -apple-system, BlinkMacSystemFont, "Inter", "Noto Sans TC", "PingFang TC", sans-serif;
        -webkit-font-smoothing: antialiased;
      }
      .card {
        background: #232529;
        color: #D8DCE2;
        border: 1px solid #32363D;
        border-radius: 11px;
        box-shadow: 0 12px 30px rgba(0, 0, 0, 0.30);
        padding: 15px 17px;
        line-height: 1.55;
      }
      .top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 8px;
      }
      .brand-wrap {
        display: flex;
        align-items: center;
        gap: 7px;
      }
      .top-right {
        display: flex;
        align-items: center;
        gap: 6px;
      }
      .dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: ${dotColor};
      }
      .brand {
        font-size: 12px;
        font-weight: 600;
        color: #949BA6;
      }
      .badge {
        font-size: 11px;
        font-weight: 500;
        padding: 2px 8px;
        border-radius: 5px;
        background: ${tagBg};
        color: ${tagColor};
      }
      .close-x {
        background: transparent;
        border: none;
        color: #7D8490;
        font-size: 15px;
        line-height: 1;
        padding: 2px 5px;
        border-radius: 5px;
        cursor: pointer;
      }
      .close-x:hover {
        background: #2C3037;
        color: #D8DCE2;
      }
      h3 {
        margin: 0 0 5px 0;
        font-size: 13.5px;
        font-weight: 600;
        color: #DFE3E8;
      }
      p {
        margin: 0 0 12px 0;
        font-size: 12.5px;
        color: #9CA3AE;
      }
      details {
        margin-bottom: 12px;
        font-size: 11.5px;
        color: #7D8490;
        background: #1C1D20;
        border: 1px solid #2C2F35;
        border-radius: 6px;
        padding: 6px 10px;
      }
      summary {
        cursor: pointer;
        font-weight: 500;
        color: #949BA6;
      }
      .tech {
        margin-top: 6px;
        word-break: break-all;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 11px;
        color: #7D8490;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        justify-content: flex-end;
      }
      button.act {
        border-radius: 7px;
        padding: 5px 10px;
        font-size: 11.5px;
        font-weight: 500;
        cursor: pointer;
        transition: background-color 0.15s ease, color 0.15s ease;
      }
      button:focus-visible {
        outline: 2px solid #7D9BB3;
        outline-offset: 1px;
      }
      .btn-primary {
        border: 1px solid transparent;
        background: #5B7A92;
        color: #F2F4F7;
      }
      .btn-primary:hover {
        background: #6989A2;
      }
      .btn-ghost {
        border: 1px solid #32363D;
        background: #1E2024;
        color: #949BA6;
      }
      .btn-ghost:hover {
        background: #2A2D32;
        color: #D8DCE2;
      }
    `;

    const card = document.createElement('div');
    card.className = 'card';
    card.setAttribute('role', 'alert');

    card.addEventListener('mouseenter', () => {
      this.isHoveredOrExpanded = true;
      this.clearTimer();
    });
    card.addEventListener('mouseleave', () => {
      const det = card.querySelector('details');
      this.isHoveredOrExpanded = Boolean(det && det.open);
      if (!this.isHoveredOrExpanded) this.armAutoDismiss();
    });

    const top = document.createElement('div');
    top.className = 'top';

    const brandWrap = document.createElement('div');
    brandWrap.className = 'brand-wrap';
    const dot = document.createElement('span');
    dot.className = 'dot';
    const brand = document.createElement('span');
    brand.className = 'brand';
    brand.textContent = copy.brandName;
    brandWrap.append(dot, brand);

    const topRight = document.createElement('div');
    topRight.className = 'top-right';
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = tagText;
    const btnX = document.createElement('button');
    btnX.type = 'button';
    btnX.className = 'close-x';
    btnX.textContent = '×';
    btnX.setAttribute('aria-label', copy.closeAria);
    btnX.addEventListener('click', () => {
      this.callbacks?.onDismiss();
      this.dismiss();
    });
    topRight.append(badge, btnX);
    top.append(brandWrap, topRight);

    const h3 = document.createElement('h3');
    h3.textContent = sig.title.replace(/！+$/g, '');

    const p = document.createElement('p');
    p.textContent = sig.summary.replace(/！+$/g, '');

    card.append(top, h3, p);

    if (sig.technicalDetail) {
      const details = document.createElement('details');
      details.addEventListener('toggle', () => {
        if (details.open) {
          this.isHoveredOrExpanded = true;
          this.clearTimer();
        }
      });
      const summary = document.createElement('summary');
      summary.textContent = copy.detailsSummary;
      const tech = document.createElement('div');
      tech.className = 'tech';
      tech.textContent = sig.technicalDetail;
      details.append(summary, tech);
      card.append(details);
    }

    const actions = document.createElement('div');
    actions.className = 'actions';

    if (this.callbacks?.onAllowOnce) {
      const btnOnce = document.createElement('button');
      btnOnce.type = 'button';
      btnOnce.className = 'act btn-ghost';
      btnOnce.textContent = copy.allowOnce;
      btnOnce.addEventListener('click', () => {
        this.callbacks?.onAllowOnce?.();
        this.dismiss();
      });
      actions.appendChild(btnOnce);
    }

    const btnTrust = document.createElement('button');
    btnTrust.type = 'button';
    btnTrust.className = 'act btn-ghost';
    btnTrust.textContent = copy.trustSite;
    btnTrust.addEventListener('click', () => {
      this.callbacks?.onTrustSite();
      this.dismiss();
    });

    const btnClose = document.createElement('button');
    btnClose.type = 'button';
    btnClose.className = 'act btn-primary';
    btnClose.textContent = copy.dismiss;
    btnClose.addEventListener('click', () => {
      this.callbacks?.onDismiss();
      this.dismiss();
    });

    actions.append(btnTrust, btnClose);
    card.append(actions);

    shadow.append(style, card);
    document.documentElement.appendChild(host);

    this.host = host;

    this.boundKeydown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape' && this.activeSignal) {
        this.callbacks?.onDismiss();
        this.dismiss();
      }
    };
    window.addEventListener('keydown', this.boundKeydown, true);

    this.observer?.disconnect();
    this.observer = new MutationObserver(() => {
      if (this.activeSignal && this.host && !document.documentElement.contains(this.host)) {
        document.documentElement.appendChild(this.host);
      }
    });
    this.observer.observe(document.documentElement, { childList: true });
  }
}
