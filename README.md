# crypto-lab-rsa-forge

## What It Is

RSA Forge is a browser-based interactive demonstration of RSA encryption, signatures, and real attack vectors. It opens with a plain-language, no-math on-ramp — a padlock analogy for public/private keys and the trapdoor nature of RSA — so a newcomer meeting RSA for the first time has a mental model before any parameter appears, while inline "?" glossary tooltips (φ(n), modular exponentiation, MGF1, CRT, semantic security / IND-CCA2, homomorphic) define jargon just-in-time without dumbing down the underlying math. It then covers textbook RSA (raw BigInt modular exponentiation), RSA-OAEP-SHA-256 encryption (RFC 8017 §7.1), RSA-PSS-SHA-256 signatures (RFC 8017 §8.1), Håstad's broadcast attack on small-exponent unpadded RSA, Bleichenbacher's adaptive chosen-ciphertext attack on PKCS#1 v1.5 padding oracles, and the 2026 delayed-target RSA / √eNFS attack from ePrint 2026/2131, which forges e-th roots with temporary raw-RSA oracle access without factoring N or recovering the private key. A "factoring wall" lets you brute-force a real tiny modulus in milliseconds and contrasts that measurement with NIST's approximate 112-bit classical security strength for a well-generated RSA-2048 key; the Bleichenbacher panel demonstrates RSA's multiplicative homomorphism (Enc(a)·Enc(b) = Enc(a·b)) on the live key before the interval search, so the attack reads as consequence rather than magic. RSA security is not solely "factoring" in every model — the paper's result is a narrower oracle-assisted forgery setting, distinct from the ordinary factoring problem. All operations run entirely in the browser using the WebCrypto API for real 2048/4096-bit keys and native JavaScript BigInt for textbook arithmetic; there is no backend.

Two appended tabs add implementation pitfalls and a one-bit decryption oracle. **Implementation Pitfalls** factors a real WebCrypto RSA-2048 key from a software-simulated CRT fault, shows how one employee's private pair breaks a shared modulus, and contrasts the public common-modulus attack with independently randomized OAEP encodings. **Parity Oracle** recovers the raw RSA preimage from only 0/1 answers, revealing bytes from right to left and checking the result by re-encryption. Verify-before-release is enabled on arrival; exposing faults is an explicit broken mode. **Fault the Verifier** faults the modulus a *verifier* holds, Seifert's attack: it takes a real RSA-512 key, faults one byte of its modulus until the faulted N̂ is prime or splits into small primes, builds a private exponent for N̂ with no factoring of the real key, and forges a signature the faulted verifier accepts and an honest one rejects — then reproduces, in the browser, the two facts Muir states about the real 2048-bit Xbox modulus (§4.3).

In the last tab, **Challenge**, students write Håstad's broadcast attack themselves in Python. They recover a new secret message in every game from three unpadded copies with e = 3, and then see the same program fail when every copy has OAEP padding.

## Verification & Claim Manifest

- **2026 delayed-target RSA / √eNFS:** Shea, Haller, Suhl, Heninger, Thomé. *Forging 1024-bit RSA signatures in nearly SNFS time*. IACR ePrint 2026/2131. Sections cited on the page: §1, §2, Fig. 6, §3.1, Fig. 3, Fig. 4, §4, §4.5, §5, Fig. 7, §6, §7, and §7.3. The paper is a temporary raw-RSA oracle attack (DT-RSA) and is distinct from plain RSA, ordinary factoring, and OM-RSA; it does not solve efficient one-more RSA or recover the primes/private key.
- **Live verification:** the browser uses the exact §4 public key and target values from the paper’s HSM example (e = 65537, N, t, and s = t^(1/e) mod N). The button computes s^65537 mod N and verifies equality to t. This is a check of the published values and the equation itself; it does not rerun the paper’s number-field sieve computation or establish how the authors derived s.
- **Security context:** Fig. 7 gives the paper’s extrapolated complexity estimates: GNFS vs √eNFS and the raw-oracle query counts. The paper’s caveat is explicit: the estimates are extrapolated and upper-bounded (§6).
- **Is this a factoring breakthrough?** No — §4.5 says the 1024-bit key was generated outside the HSM and imported; the attack used black-box HSM oracle responses and never required the factors or private key. The paper deliberately separates DT-RSA from ordinary factoring and OM-RSA.

## Explanation sources reviewed 12 December 2026

The introduction now identifies the RSA trapdoor as modular exponentiation, distinguishes encryption from signatures, and avoids presenting padding alone as sufficient security. The factoring comparison uses NIST's approximate 112-bit classical security strength for RSA-2048 instead of an unsupported number of years on all computers on Earth. It is separate from the small-key trial-division timer. The TLS explanation identifies the client's public-key encryption of the premaster secret and the server's private-key decryption, with the exposure limited to recorded RSA key-transport sessions.

Primary references: [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html), [NIST SP 800-57 Part 1 Rev. 5, Table 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf), [TLS 1.3, RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html), [Gidney's 2025 quantum resource estimate](https://arxiv.org/abs/2505.15917), and [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final). The quantum estimate is explicitly tied to its hardware assumptions and is not an executed attack or a forecast date. [CEO Economy, “RSA explained” (10 December 2026)](https://ceoeconomy.com/article/rsa-encryption-explained-how-it-works-quantum-ai-threat) is secondary background linked from the opening lesson.

## When to Use It

- **Encrypting data for a single recipient over an untrusted channel** — RSA-OAEP has an IND-CCA2 proof in the random-oracle model under the RSA assumption; Fujisaki–Okamoto–Pointcheval–Stern explicitly describe the reduction as non-tight.
- **Signing data to prove authenticity and integrity** — RFC 8017 gives RSA-PSS an essentially tight reduction to RSA inversion when the hash and mask-generation functions are treated as random oracles, making it the RFC's preferred RSA signature scheme for new systems.
- **Wrapping symmetric keys for hybrid encryption** — RSA-OAEP is commonly used to transport an AES session key, since RSA plaintext is limited to modulus size minus padding overhead (k − 66 bytes for SHA-256).
- **Legacy interoperability with systems that require RSA** — many existing protocols (TLS certificate signatures, S/MIME, PKCS#12) still mandate RSA support.
- **Do NOT use RSA when post-quantum security is required** — Shor's algorithm applies to RSA on a sufficiently capable quantum computer. Fault tolerance helps control errors. Q-Day for RSA would also require enough capacity and speed to compromise deployed keys in practice. Use ML-KEM (FIPS 203) for key encapsulation or ML-DSA (FIPS 204) for signatures instead.
- Do NOT treat this as production cryptography — it is a teaching demo for understanding RSA and its attacks, not a hardened library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-rsa-forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)**

Above the nine tabbed panels and the Challenge tab sits a plain-language intro card (padlock analogy + trapdoor) that frames public-key crypto before any math. Inside the panels you can generate real RSA key pairs (small or 2048/4096-bit), feel the factoring trapdoor by brute-forcing a tiny real modulus in the Textbook panel's factoring wall, encrypt and decrypt messages with textbook RSA or RSA-OAEP, watch OAEP's avalanche effect at a high level before expanding the full byte-field structure, sign and verify with RSA-PSS, run a live Håstad broadcast attack that recovers plaintext via CRT and cube root, and execute a real Bleichenbacher PKCS#1 v1.5 padding oracle attack on 128-bit RSA (including a "You Are the Oracle" step-through and a homomorphism demo). Each completed attack closes with a plain-language "what just happened" summary tied to the numbers on screen. Controls include key size selection (32-bit primes, 2048-bit, 4096-bit), plaintext input, and attack abort.

The two new tabs add Generate → Sign → Inject → Factor, a shared-modulus employee scenario, an OAEP contrast, and a parity attack with single-step, progress, Cancel and resume. The parity demo defaults to 512-bit teaching keys and also runs the full attack on fresh 2048-bit keys.

## Challenge: Write the Broadcast Attack in Python

The [Challenge tab](https://systemslibrarian.github.io/crypto-lab-rsa-forge/#challenge) lets students
write and run Python in the page. It is at intermediate level and has two exercises.

| Exercise | How each of the three copies is encrypted | Expected result |
| --- | --- | --- |
| No padding | the message is one number m, and c = m³ mod n (255- or 256-bit moduli) | the attack recovers the message |
| OAEP | the lab's OAEP encoding with 32 new random bytes first, then the cube (767- or 768-bit moduli) | the program from the first exercise should fail here |

Every game makes a new message of 30 characters and three new RSA keys with e = 3. The program calls
`oracle.intercept()`, at most three times per game. Each call returns the copy for the next recipient:
the modulus n, the exponent e and the ciphertext c. The numbers are decimal text, because they are
larger than the page can send as numbers. The program returns the message as bytes.

A game is won only when the returned bytes are exactly the secret message. The page also says how many
of the three copies the program read, and it names three common mistakes: a missing cube root, a cube
root with a decimal number (float), and extra zero bytes.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
Predicted from the sizes of the numbers, not from running the code:

- The worked solution wins every game without padding. m is smaller than every modulus, so m³ is
  smaller than n₁·n₂·n₃, and the Chinese Remainder Theorem gives m³ exactly.
- A control that reads only two copies wins no game. m³ always has more than 712 bits, and n₁·n₂ has
  at most 512.
- A cube root with a decimal number wins no game. A float keeps 53 bits, and m has 238 or 239.
- The starter returns the first ciphertext and wins no game.
- Factoring a modulus instead does not help: its two primes have 128 bits each. With 64-bit primes, a short
  program with Pollard's p - 1 method would factor some of the moduli within the time limit.
- With OAEP the same solution wins no game, because the three ciphertexts come from the cubes
  of three different numbers. The larger moduli are not the reason: without padding, m³ would be smaller
  than one of them, and one copy would be enough.

An exception, a wrong return type, a fourth copy or a timeout stops the run as an error and is never
counted as a win. The result is about the small keys in this lab, not about RSA in general, and it does
not prove that OAEP is secure.

Keys, encryption and OAEP come from the modules that the exhibits use: `src/textbook.ts` and
`src/oaep-encode.ts`. The rules of the game are in `src/challenge/hastad-broadcast.ts`. Python runs in
the browser with Pyodide, which is served from this site and loaded only on the first run.

**Python kit.** The panel links to `rsa-forge-python-kit.zip`, which plays the same games on your own
computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with
its own [README](python/README.md).

## What Can Go Wrong

- **Releasing unchecked CRT signatures** — one faulty CRT half can reveal a prime through a gcd. Verify the result before releasing it; the fault here is deliberately injected in the local BigInt signer, not in WebCrypto.
- **Sharing a modulus between users** — possession of one private pair lets an insider factor the modulus and derive colleagues' keys. A public observer can also recover an identical raw message encrypted under coprime exponents; independently randomized OAEP encodings prevent that specific recipe, but reusing one encoding does not.
- **Returning even one bit from decryption** — the parity oracle returns only the raw preimage's least-significant bit, yet exactly `bitLength(N)` adaptive queries recover the entire preimage. This does not assert that OAEP or PSS deployments expose that raw-RSA bit.
- **Faulting the modulus a verifier holds** — RSA signature verification is only as trustworthy as the modulus the verifier reads. Flip a few bits of N into a prime or easily-factored N̂ and an attacker can forge a private exponent for N̂ and sign anything the faulted device accepts — no factoring of the real key (Seifert's attack; J. A. Muir, *Seifert's RSA Fault Attack: Simplified Analysis and Generalizations*, 2005). Protect the stored modulus and verify under a modulus whose integrity is checked.

- **Using textbook RSA without padding** — textbook RSA is deterministic: the same plaintext always produces the same ciphertext, enabling chosen-plaintext attacks and the homomorphic property (c₁·c₂ = Enc(m₁·m₂)).
- **Small public exponent without OAEP** — with e=3 and no padding, intercepting the same message sent to three recipients allows immediate recovery via the Chinese Remainder Theorem and integer cube root (Håstad 1988).
- **PKCS#1 v1.5 encryption padding oracle** — any system that distinguishes PKCS#1 v1.5 padding errors from other decryption errors leaks a one-bit oracle, enabling Bleichenbacher's adaptive chosen-ciphertext attack to recover the full plaintext (Bleichenbacher 1998). The ROBOT attack (2017) reported vulnerable products from at least eight vendors and open source projects 19 years later; the robotattack.org disclosure table has since grown to 21 affected vendors and products.
- **Reverse-Bleichenbacher research (October 2026)** — [Lü et al., ePrint 2026/2414](https://eprint.iacr.org/2026/2414), received 8 October and approved 11 October 2026; the record lists NDSS 2027 (minor revision). Their variant recovers low-order secret bytes first and terminates once the target secret is recovered, with reported 2048-bit experiments against a standards-conforming PKCS#1 v1.5 oracle in legacy TLS RSA key exchange. This is conditional on an exploitable decryption oracle, not a general factoring result or a break of OAEP, PSS, or TLS 1.3 key exchange. The visible research card in the Bleichenbacher panel distinguishes it from this lab’s classical full-plaintext attack on 128-bit RSA with a leading-`00 02` oracle; the browser does not implement the new variant or reproduce its benchmarks. Deployment guidance: disable legacy TLS RSA key exchange and eliminate PKCS#1 v1.5 decryption-oracle leakage.
- **Insufficient key size** — RSA-1024 is considered factored-equivalent in capability for well-funded adversaries. [NIST SP 800-57 Part 1 Rev. 5](https://doi.org/10.6028/NIST.SP.800-57pt1r5) rates 2048-bit RSA at 112 bits of classical security strength and 3072-bit at 128 bits (Table 2), and its Table 4 had allowed 112-bit strength for applying protection only through 2030. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (final report, published 27 October 2026) replaced that projected 2031 cut-off with deprecation after 2030 and disallowance after 2035. NIST's [transition page](https://csrc.nist.gov/projects/crypto-transitions) superseded those dates on 30 December 2026: RSA of 2048 bits or more is deprecated after 2028, and NIST plans to disallow it after 2032, so a larger modulus does not extend the schedule.
- **No forward secrecy in RSA key exchange** — TLS 1.3 removed RSA key exchange entirely because compromise of the server's long-term RSA private key retroactively decrypts all past sessions. Use ephemeral ECDHE instead.

## Real-World Usage

- **TLS certificates** — RSA was still the most common public-key type in certificates logged to Certificate Transparency when Cloudflare launched its [Radar CT dashboard](https://radar.cloudflare.com/certificate-transparency) ([Cloudflare blog, 26 September 2025](https://blog.cloudflare.com/new-regional-internet-traffic-and-certificate-transparency-insights-on-radar/): more than 65% RSA, the remainder ECDSA, with ECDSA "increasingly adopted"); check the live dashboard for the current split. RSA signatures on certificates use RSASSA-PKCS1-v1_5 or RSASSA-PSS.
- **SSH authentication** — OpenSSH uses RSA key pairs (typically 3072-bit or 4096-bit) for client and host authentication, with `rsa-sha2-256` and `rsa-sha2-512` signature algorithms.
- **S/MIME email encryption** — [RFC 8551 §2.3](https://www.rfc-editor.org/rfc/rfc8551.html#section-2.3) (S/MIME 4.0) keeps PKCS #1 v1.5 RSA key transport at MUST- (still required, but expected to lose MUST status) and RSAES-OAEP at SHOULD+ (expected to be promoted to MUST), with ECDH ephemeral-static for P-256 and X25519 as the unqualified MUSTs ([§1.3](https://www.rfc-editor.org/rfc/rfc8551.html#section-1.3) defines the MUST-/SHOULD+ levels). Either RSA scheme encrypts the per-message content-encryption key, providing end-to-end encrypted email in enterprise environments.
- **Code signing** — Windows Authenticode, macOS codesign, and Java JAR signing all support RSA signatures to verify that binaries have not been tampered with.
- **JSON Web Tokens (JWT)** — the `RS256`, `RS384`, and `RS512` algorithms in RFC 7518 use RSASSA-PKCS1-v1_5 signatures; `PS256`, `PS384`, `PS512` use RSASSA-PSS.

**Standards reviewed 15 November 2026:** the certificate key-type share above is Cloudflare's published September 2025 figure, not a 2026 number — the live Radar dashboard is the current source; S/MIME requirement levels are quoted from RFC 8551 §1.3 and §2.3; RSA key-size guidance now pairs SP 800-57 Part 1 Rev. 5 (Tables 2 and 4) with the final NIST IR 8547 transition schedule (§4.1).

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-rsa-forge
cd crypto-lab-rsa-forge
npm install
npm run dev
```

## Extension verification

`npm test` covers fresh WebCrypto fault signatures, both fault halves, fifty randomized private-pair factorizations, independent OAEP decoding, and an independently implemented interval-doubling parity recovery. Browser claim tests independently recompute public gcd/Bezout equations, compare recovered factors with the exported JWK, check both negative fixtures, and finish a real 2048-bit parity run after cancellation and resumption. Accessibility tests exercise old and new states at desktop and phone widths, plus the appended tabs at 320px.

`npm run test:mutations` builds ten concrete source mutations individually, checks the exact served JavaScript, requires a named assertion failure with zero retries, and restores the source and original bundle bytes before re-running the owning test. The checked-in `mutation-evidence.json` records the source diffs and outcomes; `extension-handoff.md` records scope and verification.

## Build & Verify

```bash
npm test          # Python kit (18 tests), then the lab's unit tests (74) and the Challenge game (16)
npx tsc --noEmit
npm run build     # needs Python 3 for the kit's zip file
npm run test:a11y # Playwright: WCAG A/AA scan of every tab, the Challenge included
npm run test:claims # runs the Challenge tests first, then the claims suite
npm run test:mutations
npm run test:challenge-mutations # 59 deliberate mistakes in the rules of the Challenge
```

`e2e/challenge.spec.ts` runs the Challenge with real Python in the browser: the starter, the solution
and the control, broken rules, endless loops, shared links, the Challenge tab, and the panel at three
screen sizes. `npm run test:challenge` runs only this file. The expected values in
`python/fixtures/hastad-broadcast.json` come from OpenSSL and GNU bc, and one OAEP case comes from
Project Wycheproof.

## Building and Deploying

```bash
npm run build      # production build, output in dist/
npm run deploy     # request the existing gated Pages workflow on main (authenticated gh required)
```

After `npm run dev`, open http://localhost:5173/crypto-lab-rsa-forge/ in your browser.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original RSA construction.** R. L. Rivest, A. Shamir, L. Adleman. A method for obtaining digital signatures and public-key cryptosystems. Communications of the ACM, 1978, pp. 120-126. [doi:10.1145/359340.359342](https://doi.org/10.1145/359340.359342). The original 1978 journal article.
- **RSA encoding and implementation specification.** K. Moriarty (editor), B. Kaliski, J. Jonsson, A. Rusch. PKCS #1: RSA Cryptography Specifications Version 2.2. RFC 8017, RFC Editor, 2016. [doi:10.17487/RFC8017](https://doi.org/10.17487/RFC8017). The PKCS #1 specification for RSA encryption and signatures.
- **Original OAEP paper.** M. Bellare, P. Rogaway. Optimal asymmetric encryption. Advances in Cryptology – EUROCRYPT '94, Springer, 1995, pp. 92-111. [doi:10.1007/bfb0053428](https://doi.org/10.1007/bfb0053428). Introduces OAEP, the randomized padding of the OAEP exhibit and of the Challenge's second exercise, where the broadcast attack that wins without padding stops working.
- **Håstad's broadcast attack.** J. Håstad. Solving simultaneous modular equations of low degree. SIAM Journal on Computing 17(2), 1988, pp. 336-341. [doi:10.1137/0217019](https://doi.org/10.1137/0217019). Shows that RSA with a small public exponent is unsafe when related messages go to many recipients, by recovering the message from enough ciphertexts in polynomial time; the Håstad exhibit and the Challenge run the simplest case, one message cubed under three moduli.
- **Bleichenbacher's padding-oracle attack.** D. Bleichenbacher. Chosen ciphertext attacks against protocols based on the RSA encryption standard PKCS #1. Advances in Cryptology – CRYPTO '98, Springer, 1998, pp. 1-12. [doi:10.1007/bfb0055716](https://doi.org/10.1007/bfb0055716). Recovers a PKCS #1 v1.5 plaintext from a server that only reveals whether a chosen ciphertext has valid padding, the attack the Bleichenbacher exhibit runs on a 128-bit key.
- **CRT fault attack with one faulty signature.** M. Joye, A. K. Lenstra, J.-J. Quisquater. Chinese remaindering based cryptosystems in the presence of faults. Journal of Cryptology 12(4), 1999, pp. 241-245. [doi:10.1007/s001459900055](https://doi.org/10.1007/s001459900055). Shows that one faulty CRT signature, with the value that was signed, reveals a prime factor of the modulus through a gcd, the attack the Implementation Pitfalls tab runs against a signer that releases unchecked signatures.
- **Shared-modulus insider attack.** J. M. DeLaurentis. A further weakness in the common modulus protocol for the RSA cryptoalgorithm. Cryptologia 8(3), 1984, pp. 253-259. [doi:10.1080/0161-118491859060](https://doi.org/10.1080/0161-118491859060). Shows that one user's key pair for a shared modulus is enough to break the other users' keys on it, the insider scenario of the Implementation Pitfalls tab.
- **Seifert's fault attack on RSA verification.** J. A. Muir. Seifert's RSA fault attack: simplified analysis and generalizations. Information and Communications Security (ICICS 2006), Springer, 2006, pp. 420-434. [doi:10.1007/11935308_30](https://doi.org/10.1007/11935308_30). Analyzes how a fault in the modulus that a verifier holds lets an attacker forge signatures that device accepts, and works through the Xbox modulus; the Fault the Verifier tab follows its sections 2 to 4.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Factor Forge](https://systemslibrarian.github.io/crypto-lab-factor-forge/)
- [Privacy Pass](https://systemslibrarian.github.io/crypto-lab-privacy-pass/)
- [Shor](https://systemslibrarian.github.io/crypto-lab-shor/)
- [Iron Letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
