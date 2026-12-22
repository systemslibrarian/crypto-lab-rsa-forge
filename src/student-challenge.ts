import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/no_padding.py?raw';
import starter from '../python/starters/no_padding.py?raw';
import {
  MESSAGE_LENGTH,
  MODULUS_BITS,
  RECIPIENTS,
  createHastadBroadcastChallenge,
} from './challenge/hastad-broadcast.js';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(1); }';

const RECOVERY_SUCCESS = 'Recovery success is the share of fresh games you won. A game counts as won when you return exactly the secret message of that game. The result is about the small keys and the two ways of encrypting in this lab. It does not mean that RSA is broken.';

const INPUT_HINT = `Return the secret message as bytes. It has ${MESSAGE_LENGTH} characters: capital letters and digits.`;

const API_HINT = 'def recover(oracle) -> bytes. Each call of oracle.intercept() returns a dictionary for the next recipient: "recipient" (1, 2 or 3), "n" (the modulus, as decimal text), "e" (always 3) and "c" (the ciphertext, as decimal text).';

const BUDGET = `You may call oracle.intercept() up to ${RECIPIENTS} times per game, once for each recipient. You get one answer per game.`;

const bits = (padding: 'no-padding' | 'oaep'): string => `${MODULUS_BITS[padding] - 1} or ${MODULUS_BITS[padding]} bits`;

export const noPadding: StudentExercise<Uint8Array> = {
  id: 'rsa-forge-no-padding',
  label: 'Read a message that was sent without padding',
  description:
    'The same message is encrypted for three recipients with textbook RSA. You intercept the three ciphertexts, but you have no private key.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      `Textbook RSA, which means RSA without padding. The ${MESSAGE_LENGTH} characters of the message are read as one large whole number m. For each recipient the lab calculates c = m³ mod n, where n is this recipient’s modulus. The moduli have ${bits('no-padding')}. This is far too small for real use, but still too large for your program to factor. You do not need to factor them.`,
    game:
      'Each call of oracle.intercept() gives you the copy for the next recipient: the modulus n, the public exponent e = 3 and the ciphertext c. Return the message.',
    budget: BUDGET,
    predict:
      'Before you run anything, compare the size of m³ with the size of n₁, of n₁·n₂ and of n₁·n₂·n₃. How many copies do you need?',
    notes: ['n and c are too large to send as numbers, so they arrive as decimal text. int(copy["n"]) turns the text into a whole number.', 'In Python, m is int.from_bytes(message, "big"). This means that the first character of the message is the highest byte of m.'],
    links: [
      { href: 'https://doi.org/10.1137/0217019', label: 'Håstad (1988), on RSA with a small exponent and many recipients' },
      { href: 'https://doi.org/10.1145/359340.359342', label: 'Rivest, Shamir and Adleman (1978), the RSA paper' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Combine three remainders, then take an exact cube root',
    prediction: 'Every fresh game is won: 100% success, with three copies per game.',
    explanation:
      'All three ciphertexts are remainders of the same number, m³, each for a different modulus. The Chinese Remainder Theorem combines them into one remainder for the product n₁·n₂·n₃. Because m is smaller than every modulus, m³ is smaller than this product. So nothing was cut off: the combined number is m³ itself, and its cube root is m. Two copies are not enough here, because m³ is larger than n₁·n₂. The cube root must be exact. A decimal number (float) keeps only about 16 digits, and m has 72. In the second exercise, new random bytes are added to every copy, so the three copies no longer hide the same number.',
  },
  createGame: () => createHastadBroadcastChallenge('no-padding'),
};

export const oaep: StudentExercise<Uint8Array> = {
  id: 'rsa-forge-oaep',
  label: 'Run the same attack against OAEP padding',
  description:
    'The same message goes to three recipients again. This time every copy gets OAEP padding, with new random bytes, before it is encrypted.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      `RSA with OAEP padding and SHA-256, as in the tab RSA-OAEP. Before each encryption, OAEP mixes 32 new random bytes into the message. The public exponent is still e = 3. OAEP needs more room than the message alone, so these moduli have ${bits('oaep')}. This is still too small for real use.`,
    game:
      'You receive the same kind of copies, and you return the same kind of answer. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will recover the message here.',
    links: [
      { href: 'https://doi.org/10.17487/RFC8017', label: 'RFC 8017, section 7.1, RSA with OAEP padding' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'The same program, against copies with random padding',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. OAEP turned the message into a different number for each recipient, so the ciphertexts come from the cubes of three different numbers. The Chinese Remainder Theorem still returns a number, but it is not the cube of the message or of any of the three padded numbers. The exponent is still 3. The larger moduli are not the reason either: without padding, m³ would be smaller than one such modulus, and one copy would be enough. The difference is the random padding. This game shows only that this one attack fails. It does not prove that OAEP is secure.',
  },
  createGame: () => createHastadBroadcastChallenge('oaep'),
};

export function mountRsaForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [noPadding, oaep],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Read a secret message that was sent to three recipients, without any private key.',
    intro:
      'The tab Small Exponent Attack shows Håstad’s broadcast attack step by step. Here you write it yourself in Python and measure how often it works. In the first exercise the message has no padding. In the second exercise every copy gets OAEP padding first, so the same program should fail there.',
    rules:
      `Every game makes a new secret message of ${MESSAGE_LENGTH} characters (capital letters and digits) and three new RSA keys with the public exponent 3. You win a game when you return exactly that message, as bytes. A fourth call of oracle.intercept(), an exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new message and new keys. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean. In the second exercise the keys are larger, so the page needs more time to make them.',
    traceHint:
      'This shows the copies that your program read and what the lab decided about your message. The private keys are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how many bits m, n and m³ have in this game. Decide how many copies you need.',
        'Read only one copy and take the cube root of c. Explain why the result is not m.',
        'Combine two copies, then three. Predict the success rate for both programs, then measure them.',
        'Take the cube root once with a decimal number (float) and once with whole numbers only. Print both results and find the first digit that is different.',
        'Switch to the second exercise and run the same program. Explain what is different about the three copies there.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'rsa-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'rsa-forge-challenge.json',
  });
}
