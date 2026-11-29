/**
 * textbook.ts — Real BigInt RSA: prime generation, key derivation,
 * modular exponentiation. Also drives Panel 1 UI.
 *
 * All arithmetic is performed with native BigInt — no simulation.
 * Miller-Rabin primality test with deterministic witnesses for small
 * numbers and 20 random witnesses for large numbers.
 *
 * NIST SP 800-57 key-size guidance is surfaced to the user.
 */

import {
  announce, show, hide, setText, setLoading, restoreTriggerFocus,
  bigintToHex, bytesToBigint,
} from './ui.js';

/* ── BigInt math primitives ─────────────────────────────────── */

/** Modular exponentiation: base^exp mod m (square-and-multiply). */
export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  if (base < 0n) base += mod;
  while (exp > 0n) {
    if (exp & 1n) result = result * base % mod;
    exp >>= 1n;
    base = base * base % mod;
  }
  return result;
}

/**
 * Miller-Rabin primality test.
 * Returns false if definitely composite, true if probably prime.
 * Uses deterministic witnesses covering n < 3.3 × 10^24.
 */
export function millerRabin(n: bigint): boolean {
  if (n < 2n) return false;
  if (n === 2n || n === 3n || n === 5n || n === 7n) return true;
  if (n % 2n === 0n) return false;

  // Express n-1 as 2^r * d
  let d = n - 1n;
  let r = 0n;
  while (d % 2n === 0n) { d >>= 1n; r++; }

  // Deterministic witnesses sufficient for n < 3,317,044,064,679,887,385,961,981
  // Source: https://en.wikipedia.org/wiki/Miller%E2%80%93Rabin_primality_test#Testing_against_small_sets_of_bases
  const witnesses = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];

  for (const a of witnesses) {
    if (a >= n) continue;
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let composite = true;
    for (let i = 1n; i < r; i++) {
      x = x * x % n;
      if (x === n - 1n) { composite = false; break; }
    }
    if (composite) return false;
  }

  // If n is larger than what the deterministic witnesses cover, use 20 random bases
  if (n >= 3317044064679887385961981n) {
    for (let k = 0; k < 20; k++) {
      let a: bigint;
      do {
        // Random witness between 2 and n-2
        // Just take a random bigint of right bit length and modulo
        const bytes = new Uint8Array(Math.ceil(bitLen(n) / 8));
        crypto.getRandomValues(bytes);
        a = (bytesToBigint(bytes) % (n - 3n)) + 2n;
      } while (a < 2n || a >= n - 1n);

      let x = modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      let composite = true;
      for (let i = 1n; i < r; i++) {
        x = x * x % n;
        if (x === n - 1n) { composite = false; break; }
      }
      if (composite) return false;
    }
  }

  return true;
}

/** Generate a random odd BigInt of exactly `bits` bits (MSB set). */
function randomOddBigint(bits: number): bigint {
  const bytes = new Uint8Array(Math.ceil(bits / 8));
  crypto.getRandomValues(bytes);
  // Set MSB
  const topBits = bits % 8;
  if (topBits > 0) {
    bytes[0] = (bytes[0] | (1 << (topBits - 1))) & ((1 << topBits) - 1);
  } else {
    bytes[0] |= 0x80;
  }
  // Set LSB (odd)
  bytes[bytes.length - 1] |= 0x01;
  return bytesToBigint(bytes);
}

/** Generate a random probable-prime of `bits` bits. */
export function generatePrime(bits: number): bigint {
  while (true) {
    const candidate = randomOddBigint(bits);
    if (millerRabin(candidate)) return candidate;
  }
}

/** Extended Euclidean algorithm. Returns [gcd, s, t] such that a*s + b*t = gcd. */
export function extGcd(a: bigint, b: bigint): [bigint, bigint, bigint] {
  let old_r = a, r = b;
  let old_s = 1n, s = 0n;
  let old_t = 0n, t = 1n;
  
  while (r !== 0n) {
    const quotient = old_r / r;
    
    const prov_r = r;
    r = old_r - quotient * r;
    old_r = prov_r;
    
    const prov_s = s;
    s = old_s - quotient * s;
    old_s = prov_s;
    
    const prov_t = t;
    t = old_t - quotient * t;
    old_t = prov_t;
  }
  
  return [old_r, old_s, old_t];
}

/** Modular inverse of a mod m. Throws if gcd ≠ 1. */
export function modInverse(a: bigint, m: bigint): bigint {
  const [g, s] = extGcd(((a % m) + m) % m, m);
  if (g !== 1n) throw new Error(`No modular inverse: gcd(${a}, ${m}) = ${g}`);
  return ((s % m) + m) % m;
}

/** Greatest common divisor. */
export function gcd(a: bigint, b: bigint): bigint {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) { [a, b] = [b, a % b]; }
  return a;
}

/** Bit length of a bigint. */
export function bitLen(n: bigint): number {
  return n === 0n ? 0 : n.toString(2).length;
}

/** Integer square root (floor) via Newton's method. */
export function isqrt(n: bigint): bigint {
  if (n < 0n) throw new Error('isqrt of negative');
  if (n < 2n) return n;
  let x = 1n << BigInt(Math.ceil(bitLen(n) / 2));
  while (true) {
    const y = (x + n / x) >> 1n;
    if (y >= x) break;
    x = y;
  }
  return x;
}

/**
 * Factor a semiprime n = p·q by real trial division, returning [p, q, trials].
 * Honest brute force: divides by 2 then every odd number up to √n. The factoring
 * wall feeds it a fresh ~40-bit modulus (see newFactorTarget), so √n ≈ 2^20 and
 * the loop runs a few hundred thousand trials — still a couple of milliseconds,
 * and hopelessly infeasible for real keys. `budget` caps the work so a
 * mistakenly-large n can't hang the UI.
 */
export function trialFactor(
  n: bigint,
  budget = 20_000_000,
): { p: bigint; q: bigint; trials: number } | null {
  if (n % 2n === 0n) return { p: 2n, q: n / 2n, trials: 1 };
  const limit = isqrt(n);
  let trials = 1; // counted the /2 check
  for (let d = 3n; d <= limit; d += 2n) {
    trials++;
    if (trials > budget) return null;
    if (n % d === 0n) return { p: d, q: n / d, trials };
  }
  return null; // prime (shouldn't happen for a proper RSA modulus)
}

/* ── RSA Key Generation ─────────────────────────────────────── */

export interface RsaKeyPair {
  p: bigint;
  q: bigint;
  n: bigint;
  phi: bigint;
  e: bigint;
  d: bigint;
  bits: number;
}

/**
 * Generate an RSA key pair.
 * p and q are each `bits/2` bits.
 * e defaults to 65537 (Fermat F4).
 */
export function generateRsaKeyPair(totalBits: number, e = 65537n): RsaKeyPair {
  const halfBits = Math.floor(totalBits / 2);
  let p: bigint, q: bigint, phi: bigint;

  // Generate distinct p, q such that gcd(e, (p-1)(q-1)) = 1
  while (true) {
    p = generatePrime(halfBits);
    q = generatePrime(halfBits);
    if (p === q) continue;
    phi = (p - 1n) * (q - 1n);
    if (gcd(e, phi) === 1n) break;
  }

  const n = p * q;
  const d = modInverse(e, phi);
  return { p, q, n, phi, e, d, bits: bitLen(n) };
}

/* ── Message encoding ───────────────────────────────────────── */

/** Encode UTF-8 string as bigint. */
export function encodeMessage(msg: string): bigint {
  const bytes = new TextEncoder().encode(msg);
  return bytesToBigint(bytes);
}

/** Decode bigint as UTF-8 string. */
export function decodeMessage(m: bigint): string {
  // Determine byte length
  const hex = m.toString(16);
  const padded = hex.length % 2 === 0 ? hex : '0' + hex;
  const bytes = new Uint8Array(padded.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  // Treat a leading UTF-8 BOM as message content. The raw-integer panel has no
  // text-normalization layer, so decryption should render every recoverable
  // UTF-8 byte rather than silently consuming U+FEFF.
  return new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes);
}

/* ── Panel 1 UI ─────────────────────────────────────────────── */

let tbKey: RsaKeyPair | null = null;
let tbCiphertext: bigint | null = null;
let tbKeyGeneration = 0;

function retireTextbookEvidence(): void {
  tbCiphertext = null;
  hide('tb-encrypt-result');
  hide('tb-decrypt-section');
  hide('tb-determinism-result');
  setText('tb-ciphertext', '');
  setText('tb-decrypted', '');
  setText('tb-ct1', '—');
  setText('tb-ct2', '—');
  setText('tb-ct-match', '—');
}

export function initTextbookPanel(): void {
  const btnSmall = document.getElementById('tb-gen-small') as HTMLButtonElement;
  const btnLarge = document.getElementById('tb-gen-large') as HTMLButtonElement;
  const btnEncrypt    = document.getElementById('tb-encrypt')    as HTMLButtonElement;
  const btnDecrypt    = document.getElementById('tb-decrypt')    as HTMLButtonElement;
  const btnDeterminism = document.getElementById('tb-determinism') as HTMLButtonElement;
  const btnFactor     = document.getElementById('tb-factor-run')   as HTMLButtonElement | null;

  // Both sizes are teaching sizes: generateKey() takes PRIME bits, so 32 → a
  // 64-bit modulus and 256 → a 512-bit modulus. The button labels state the
  // prime size, matching what the aria-live announcement reports for kp.bits.
  // Do not raise these — keygen here is naive BigInt Miller-Rabin and would
  // block the main thread for a long time at production sizes.
  btnSmall.addEventListener('click', () => generateKey(32,  btnSmall));
  btnLarge.addEventListener('click', () => generateKey(256, btnLarge));

  btnEncrypt.addEventListener('click', encryptMessage);
  btnDecrypt.addEventListener('click', decryptMessage);
  btnDeterminism.addEventListener('click', demonstrateDeterminism);

  const plaintext = document.getElementById('tb-plaintext') as HTMLInputElement;
  let previousPlaintext = plaintext.value;
  plaintext.addEventListener('input', () => {
    if (plaintext.value === previousPlaintext) return;
    previousPlaintext = plaintext.value;
    retireTextbookEvidence();
  });
  if (btnFactor) {
    btnFactor.addEventListener('click', runFactorWall);
    // The factoring wall stands on its own (self-generating tiny n); show it up
    // front so the trapdoor is felt before keys are even generated.
    newFactorTarget();
    show('tb-factor-card');
  }
}

/** The tiny modulus shown in the factoring wall (freshly generated real primes,
 *  sized so honest trial division finishes in milliseconds). */
let factorN: bigint | null = null;

/** Generate a fresh ~40-bit semiprime for the factoring wall (two ~20-bit
 *  primes). √n ≈ 2^20 ≈ 1e6, so real trial division completes in a few ms —
 *  small enough to *feel* the easy direction, large enough to be a genuine RSA
 *  modulus rather than a toy. */
function newFactorTarget(): void {
  const kp = generateRsaKeyPair(40, 65537n); // n ≈ 40 bits
  factorN = kp.n;
  setText('tb-factor-n', kp.n.toString(10));
  // A new target retires the previous verdict in the same breath. Leaving the
  // old "Factored! n = p × q" on screen beside a modulus it does not factor
  // would be a verdict outliving its input — briefly, but the two lines sit one
  // above the other, so "briefly" is long enough to be read.
  hide('tb-factor-result');
}

/** Factoring wall: honestly trial-divide the tiny demo n in the browser. */
function runFactorWall(): void {
  const btn = document.getElementById('tb-factor-run') as HTMLButtonElement;
  const foundEl  = document.getElementById('tb-factor-found')  as HTMLElement;
  const detailEl = document.getElementById('tb-factor-detail') as HTMLElement;
  const resultEl = document.getElementById('tb-factor-result') as HTMLElement;

  // Each press factors the modulus currently on screen. If a result from the
  // previous press is still up, draw a FRESH target first — which also retires
  // that result — so the n displayed above and the factors reported below always
  // describe the same number.
  //
  // The regeneration used to happen at the END of the run instead, and
  // newFactorTarget() hid the result region as part of drawing a new target —
  // so every successful run wrote "Factored! n = p × q" into the DOM and then
  // immediately re-hid it. Pressing the button appeared to do nothing, and the
  // headline moment of the factoring wall was unreachable in the UI.
  if (factorN === null || !resultEl.hidden) newFactorTarget();

  const lbl = btn.getAttribute('aria-label') ?? '';
  setLoading(btn, true);
  announce('Trial-dividing n to find its two secret primes…');

  setTimeout(() => {
    try {
      const n = factorN!;
      const t0 = performance.now();
      const res = trialFactor(n);
      const ms = performance.now() - t0;
      show('tb-factor-result');
      if (res) {
        foundEl.textContent = `Factored! n = ${res.p} × ${res.q}`;
        detailEl.textContent =
          `Recovered both secret primes by testing ${res.trials.toLocaleString()} divisors in ` +
          `${ms < 1 ? '<1' : ms.toFixed(1)} ms. ` +
          `With p and q, an attacker recomputes φ(n) and the private key d — game over. ` +
          `Trial division only had to reach √n ≈ ${isqrt(n).toLocaleString()}. Now look right: for a ` +
          `2048-bit n, √n has ~308 digits, so that same loop never finishes. Same operation — the size of n is the whole defense.`;
        announce(`Factored n into ${res.p} and ${res.q} in ${ms < 1 ? 'under 1' : ms.toFixed(1)} milliseconds.`);
      } else {
        foundEl.textContent = 'No factor found within budget.';
        detailEl.textContent = 'Unexpected for a tiny modulus — press again to regenerate n and retry.';
        announce('No factor found within budget.');
      }
    } finally {
      setLoading(btn, false, lbl);
    }
  }, 10);
}

function generateKey(primeBits: number, btn: HTMLButtonElement): void {
  const label = btn.getAttribute('aria-label') ?? 'Generate RSA key';
  const restoreFocus = document.activeElement === btn;
  const generation = ++tbKeyGeneration;
  tbKey = null;
  retireTextbookEvidence();
  hide('tb-params');
  hide('tb-crypto-card');
  setLoading(btn, true);
  announce('Generating RSA key pair…');

  // Yield to browser to show spinner before blocking work
  setTimeout(() => {
    try {
      // A newer key request supersedes this queued callback. Checking before
      // the synchronous teaching keygen also avoids wasting a long main-thread
      // calculation on a result that can no longer be current.
      if (generation !== tbKeyGeneration) return;
      const kp = generateRsaKeyPair(primeBits * 2);
      if (generation !== tbKeyGeneration) return;
      tbKey = kp;

      setText('tb-p',   kp.p.toString(10));
      setText('tb-q',   kp.q.toString(10));
      setText('tb-n',   kp.n.toString(10));
      setText('tb-phi', kp.phi.toString(10));
      setText('tb-e',   kp.e.toString(10));
      setText('tb-d',   kp.d.toString(10));

      // Verify: e*d mod phi(n) = 1. The tick mark is DERIVED from the check —
      // an earlier version appended "✓" unconditionally, so a broken modInverse
      // would still have rendered "= 42 ✓" next to a wrong value.
      const check = kp.e * kp.d % kp.phi;
      const keyOk = check === 1n;
      const verifyEl = document.getElementById('tb-verify');
      if (verifyEl) {
        verifyEl.textContent = keyOk
          ? `e × d mod φ(n) = ${kp.e} × ${kp.d} mod φ(n) = 1 ✓ — d really is e's inverse`
          : `e × d mod φ(n) = ${kp.e} × ${kp.d} mod φ(n) = ${check} ✗ — expected 1; this key is broken`;
        verifyEl.style.color = keyOk ? '' : 'var(--c-danger)';
      }

      show('tb-params'); show('tb-crypto-card');
      announce(`RSA ${kp.bits}-bit key pair generated successfully.`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      announce(`Key generation failed: ${msg}`);
    } finally {
      setLoading(btn, false, label);
      restoreTriggerFocus(btn, restoreFocus);
    }
  }, 10);
}

function encryptMessage(): void {
  if (!tbKey) return;
  const input = document.getElementById('tb-plaintext') as HTMLInputElement;
  const rawMsg = input.value;
  if (rawMsg.length === 0) {
    announce('Please enter a message to encrypt.');
    input.focus();
    return;
  }

  const m = encodeMessage(rawMsg);
  if (m >= tbKey.n) {
    announce(`Message too large for this key. Maximum modulus is ${tbKey.n.toString(10).length} decimal digits.`);
    return;
  }

  const c = modPow(m, tbKey.e, tbKey.n);
  tbCiphertext = c;

  const hexC = bigintToHex(c);
  setText('tb-ciphertext', hexC);
  show('tb-encrypt-result');
  show('tb-decrypt-section');
  announce('Message encrypted. Ciphertext displayed.');
}

function decryptMessage(): void {
  if (!tbKey || tbCiphertext === null) return;
  const m = modPow(tbCiphertext, tbKey.d, tbKey.n);
  const msg = decodeMessage(m);
  setText('tb-decrypted', msg);
  announce(`Decrypted message: ${msg}`);
}

function demonstrateDeterminism(): void {
  if (!tbKey) return;
  const input = document.getElementById('tb-plaintext') as HTMLInputElement;
  const rawMsg = input.value || 'Demo';

  const m = encodeMessage(rawMsg);
  if (m >= tbKey.n) {
    announce('Message too large. Shorten it or regenerate key.');
    return;
  }

  const c1 = modPow(m, tbKey.e, tbKey.n);
  const c2 = modPow(m, tbKey.e, tbKey.n);

  const hex1 = bigintToHex(c1).slice(0, 40);
  const hex2 = bigintToHex(c2).slice(0, 40);
  const match = c1 === c2;

  setText('tb-ct1', hex1 + '…');
  setText('tb-ct2', hex2 + '…');
  setText('tb-ct-match', match ? '✓ YES — always identical' : '✗ NO (unexpected)');

  const matchEl = document.getElementById('tb-ct-match');
  if (matchEl) {
    matchEl.style.color = match ? 'var(--c-danger)' : 'var(--c-safe)';
  }

  show('tb-determinism-result');
  announce(
    match
      ? 'Both ciphertexts are identical — textbook RSA is deterministic and insecure.'
      : 'Ciphertexts differ (unexpected for textbook RSA).',
  );
}
