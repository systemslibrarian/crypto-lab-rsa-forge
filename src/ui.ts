/**
 * ui.ts — Panel controller and shared UI utilities.
 * WCAG 2.1 AA: keyboard navigation, ARIA state, focus management.
 */

/** `mountChallenge` runs once, the first time that the Challenge tab opens. */
export function initUI(mountChallenge: (mountPoint: HTMLElement) => void): void {
  initTabs(mountChallenge);
}

/* ── Tabs / Panels ─────────────────────────────────────────── */
/** The Challenge link, two older names for it, and shared programs (#share=…) open the Challenge tab. */
const CHALLENGE_HASHES = ['#challenge', '#student-adversary', '#attack-challenge'];

function initTabs(mountChallenge: (mountPoint: HTMLElement) => void): void {
  const tabList = document.querySelector('.tab-list') as HTMLElement;
  const tabs    = Array.from(tabList.querySelectorAll<HTMLButtonElement>('.tab-btn'));

  const challengeTab = document.getElementById('tab-challenge') as HTMLButtonElement;
  let challengeMounted = false;

  /** Mounted once and never drawn again, so a student's program survives every change of tab. */
  const openTab = (tab: HTMLButtonElement): void => {
    activateTab(tab, tabs);
    if (tab !== challengeTab || challengeMounted) return;
    challengeMounted = true;
    mountChallenge(document.getElementById('challenge')!);
  };

  const isShared = (): boolean => location.hash.startsWith('#share=');

  /** Opening the Challenge by hand puts #challenge in the address, and any other tab takes it out. */
  const openTabByHand = (tab: HTMLButtonElement): void => {
    const plain = `${location.pathname}${location.search}`;
    if (tab === challengeTab) {
      if (location.hash !== '#challenge') history.replaceState(null, '', `${plain}#challenge`);
    } else if (isShared() || CHALLENGE_HASHES.includes(location.hash)) {
      history.replaceState(null, '', plain);
    }
    openTab(tab);
  };

  /** Open the Challenge when the address asks for it. The older names become #challenge. */
  const openChallengeFromHash = (): void => {
    const shared = isShared();
    if (!shared && !CHALLENGE_HASHES.includes(location.hash)) return;
    if (!shared && location.hash !== '#challenge') {
      history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    }
    openTab(challengeTab);
    requestAnimationFrame(() => document.getElementById('panel-challenge')?.scrollIntoView({ block: 'start' }));
  };

  tabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => {
      openTabByHand(tab);
      // The strip stays at the top of the page, so a click shows the panel from its top, just under the top bar.
      document.getElementById(tab.getAttribute('aria-controls') ?? '')?.scrollIntoView({ block: 'start' });
    });

    // Arrow-key navigation (ARIA Authoring Practices Guide §3.21)
    tab.addEventListener('keydown', (e: KeyboardEvent) => {
      let target: HTMLButtonElement | null = null;
      if (e.key === 'ArrowRight') {
        target = tabs[(idx + 1) % tabs.length];
      } else if (e.key === 'ArrowLeft') {
        target = tabs[(idx - 1 + tabs.length) % tabs.length];
      } else if (e.key === 'Home') {
        target = tabs[0];
      } else if (e.key === 'End') {
        target = tabs[tabs.length - 1];
      }
      if (target) {
        e.preventDefault();
        openTabByHand(target);
        target.focus();
      }
    });
  });

  openChallengeFromHash();
  window.addEventListener('hashchange', openChallengeFromHash);
}

function activateTab(target: HTMLButtonElement, tabs: HTMLButtonElement[]): void {
  // Deactivate all
  tabs.forEach(t => {
    t.setAttribute('aria-selected', 'false');
    t.setAttribute('tabindex', '-1');
    const panelId = t.getAttribute('aria-controls');
    if (panelId) {
      const panel = document.getElementById(panelId);
      if (panel) {
        panel.classList.remove('active');
        panel.hidden = true;
      }
    }
  });

  // Activate target
  target.setAttribute('aria-selected', 'true');
  target.removeAttribute('tabindex');
  const panelId = target.getAttribute('aria-controls');
  if (panelId) {
    const panel = document.getElementById(panelId);
    if (panel) {
      panel.classList.add('active');
      panel.hidden = false;
    }
  }
}

/* ── Shared utilities ──────────────────────────────────────── */

/** Announce a message to screen readers via aria-live polite region. */
export function announce(msg: string): void {
  const el = document.getElementById('aria-live');
  if (!el) return;
  el.textContent = '';
  requestAnimationFrame(() => { el.textContent = msg; });
}

/** Announce urgently via aria-live assertive region. */
export function announceUrgent(msg: string): void {
  const el = document.getElementById('aria-live-assertive');
  if (!el) return;
  el.textContent = '';
  requestAnimationFrame(() => { el.textContent = msg; });
}

/** Show a hidden element. */
export function show(id: string): void {
  const el = document.getElementById(id);
  if (el) { el.hidden = false; el.removeAttribute('hidden'); }
}

/** Hide an element. */
export function hide(id: string): void {
  const el = document.getElementById(id);
  if (el) { el.hidden = true; }
}

/** Set text content of an element. */
export function setText(id: string, text: string): void {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

/** Truncate a hex/base64 string for display. */
export function truncate(s: string, n = 48): string {
  return s.length > n ? s.slice(0, n) + '…' : s;
}

/** Convert bytes to hex string. */
export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

/** Convert hex string to Uint8Array. */
export function fromHex(hex: string): Uint8Array {
  hex = hex.replace(/\s/g, '');
  if (hex.length % 2 !== 0) hex = '0' + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Convert bytes to Base64. */
export function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** Convert ArrayBuffer to Uint8Array. */
export function bufToBytes(buf: ArrayBuffer): Uint8Array {
  return new Uint8Array(buf);
}

/** Set button loading state. */
export function setLoading(btn: HTMLButtonElement, loading: boolean, originalLabel?: string): void {
  if (loading) {
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    const spinner = document.createElement('span');
    spinner.className = 'loading-spinner';
    spinner.setAttribute('aria-hidden', 'true');
    spinner.id = `${btn.id}-spinner`;
    btn.prepend(spinner);
  } else {
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
    const spinner = document.getElementById(`${btn.id}-spinner`);
    if (spinner) spinner.remove();
    if (originalLabel) btn.setAttribute('aria-label', originalLabel);
  }
}

/**
 * Return focus to a button that temporarily disabled itself while running.
 * Do not steal focus if the user deliberately moved to another control while
 * an asynchronous operation was in flight.
 */
export function restoreTriggerFocus(btn: HTMLButtonElement, wasFocused: boolean): void {
  if (!wasFocused) return;
  const active = document.activeElement;
  if (!active || active === document.body || active === document.documentElement) btn.focus();
}

/** Format a bigint as hex string (even number of chars). */
export function bigintToHex(n: bigint): string {
  const h = n.toString(16);
  return h.length % 2 === 0 ? h : '0' + h;
}

/** Convert bigint to fixed-length Uint8Array (big-endian). */
export function bigintToBytes(n: bigint, byteLen: number): Uint8Array {
  const hex = n.toString(16).padStart(byteLen * 2, '0');
  const arr = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    arr[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return arr;
}

/** Convert Uint8Array to bigint (big-endian). */
export function bytesToBigint(bytes: Uint8Array): bigint {
  let result = 0n;
  for (const b of bytes) {
    result = (result << 8n) | BigInt(b);
  }
  return result;
}

/**
 * Ceiling integer division, correct for negative numerators.
 *
 * The obvious `(a + b - 1n) / b` is wrong when `a` is a negative multiple of
 * `b`: BigInt division truncates toward zero, so ceilDiv(-3n, 3n) returned 0
 * instead of -1. Bleichenbacher's Step 3 computes
 * `rMin = ceilDiv(a*s - 3B + 1, n)`, which is non-negative for the moduli this
 * demo uses, so the bug was latent rather than live — but the interval search
 * depends on rMin being exact, and a wrong rMin silently drops a candidate
 * interval. Compute the true ceiling instead of relying on the inputs.
 */
export function ceilDiv(a: bigint, b: bigint): bigint {
  const q = a / b;          // truncates toward zero
  const r = a % b;          // same sign as a
  // Round up only when the division was inexact AND the exact quotient is > q,
  // i.e. when the remainder has the same sign as the divisor.
  return r !== 0n && ((r > 0n) === (b > 0n)) ? q + 1n : q;
}
