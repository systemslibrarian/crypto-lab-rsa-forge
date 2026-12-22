/**
 * Challenge game: read a message that was sent to three recipients, without a private key.
 *
 * Every game draws a new message and makes three new RSA keys with e = 3, using the lab's own
 * key generation and encryption. The student's program may intercept one copy per recipient: the
 * public modulus and the ciphertext. In the first exercise the message is encrypted without
 * padding, as in the tab Small Exponent Attack. In the second one each copy goes through the
 * lab's own OAEP encoding first, which adds new random bytes for every recipient.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { oaepEncode } from '../oaep-encode.js';
import { encodeMessage, generateRsaKeyPair, modPow, type RsaKeyPair } from '../textbook.js';
import { bytesToBigint } from '../ui.js';

/** How a copy of the message is prepared before the RSA calculation. */
export type Padding = 'no-padding' | 'oaep';

/** Every recipient uses this small public exponent. */
export const EXPONENT = 3n;
/** One copy for each recipient, and one call of oracle.intercept() for each copy. */
export const RECIPIENTS = 3;
/**
 * Two primes of 128 bits are out of reach for a student's program. Two primes of 64 bits are not: Pollard's
 * p - 1 method factors some of those moduli within the time limit, and then the attack is not needed.
 * OAEP with SHA-256 needs 66 bytes next to the message, so its moduli must be larger: 96 bytes.
 */
export const MODULUS_BITS: Readonly<Record<Padding, number>> = { 'no-padding': 256, oaep: 768 };
/** 30 characters give a number m of 238 or 239 bits: smaller than one modulus, but m³ is larger than two. */
export const MESSAGE_LENGTH = 30;
/** 32 characters that are easy to tell apart, so one random byte picks one without any bias. */
export const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/** One recipient's key and the copy of the message that was encrypted for this recipient. */
export interface Copy {
  readonly key: Pick<RsaKeyPair, 'n' | 'e' | 'd'>;
  readonly c: bigint;
}

export interface Broadcast {
  readonly message: string;
  readonly copies: readonly Copy[];
}

/** A new secret message. Every character is equally likely at every place. */
export function freshMessage(): string {
  const random = crypto.getRandomValues(new Uint8Array(MESSAGE_LENGTH));
  return Array.from(random, (byte) => ALPHABET[byte % ALPHABET.length]).join('');
}

/** The number that is encrypted: the message itself, or its OAEP encoding with new random bytes. */
export async function messageNumber(message: string, key: Copy['key'], padding: Padding): Promise<bigint> {
  if (padding === 'no-padding') return encodeMessage(message);
  const modulusBytes = Math.ceil(key.n.toString(16).length / 2);
  return bytesToBigint((await oaepEncode(new TextEncoder().encode(message), modulusBytes)).EM);
}

/** Encrypt one new message for three new recipients, each with a new key. */
export async function freshBroadcast(padding: Padding): Promise<Broadcast> {
  const message = freshMessage();
  const copies: Copy[] = [];
  for (let recipient = 0; recipient < RECIPIENTS; recipient += 1) {
    const key = generateRsaKeyPair(MODULUS_BITS[padding], EXPONENT);
    copies.push({ key, c: modPow(await messageNumber(message, key, padding), key.e, key.n) });
  }
  return { message, copies };
}

export interface RecoveryEvaluation {
  /** The answer is the message, byte for byte and nothing more. */
  readonly won: boolean;
  /** Zero bytes in front of an answer that is right in every other way. */
  readonly extraZeroBytes: number;
  /** The answer is m³: the copies were combined, but the cube root is missing. */
  readonly isCube: boolean;
  /** The answer differs from m by less than one part in four billion (2^32). */
  readonly almost: boolean;
}

/** Compare one answer with the message. Only the exact message wins. */
export function evaluateRecovery(answer: Uint8Array, message: string): RecoveryEvaluation {
  const m = encodeMessage(message);
  const number = bytesToBigint(answer);
  const difference = number > m ? number - m : m - number;
  const extraZeroBytes = number === m ? answer.length - message.length : 0;
  return {
    won: number === m && extraZeroBytes === 0,
    extraZeroBytes,
    isCube: number === m ** 3n,
    almost: number !== m && difference << 32n < m,
  };
}

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainRecovery(
  answer: Uint8Array,
  result: RecoveryEvaluation,
  message: string,
  padding: Padding,
  copiesRead: number,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Message recovered',
      detail: `The message is "${message}". Your program read ${copiesRead} of the ${RECIPIENTS} copies and had no private key.`,
    };
  }
  if (answer.length === 0) {
    return { title: 'No message', detail: `You returned no bytes. The message has ${MESSAGE_LENGTH} characters.` };
  }
  if (result.extraZeroBytes > 0) {
    return {
      title: 'Right number, but extra zero bytes',
      detail: `Your answer has ${result.extraZeroBytes} zero ${result.extraZeroBytes === 1 ? 'byte' : 'bytes'} in front of the message. Return only the ${MESSAGE_LENGTH} bytes of the message.`,
    };
  }
  if (padding === 'oaep') {
    return {
      title: 'This is not the message',
      detail: 'OAEP mixed new random bytes into every copy before it was encrypted. So the three ciphertexts come from the cubes of three different numbers, and combining them does not give the cube of one number.',
    };
  }
  if (result.isCube) {
    return {
      title: 'This is m³, not m',
      detail: 'You combined the three copies correctly. The step that is missing is the cube root.',
    };
  }
  if (result.almost) {
    return {
      title: 'Very close, but not exact',
      detail: 'Only the last digits of your number are wrong. Did you use a decimal number (float) for the cube root? A float keeps only about 16 digits, and m has 72. Use whole numbers (int) in every step. If you already do, check where your search for the cube root stops.',
    };
  }
  return {
    title: 'This is not the message',
    detail: `Your program read ${copiesRead} of the ${RECIPIENTS} copies. You can test a number m yourself before you return it: m ** 3 % n must be equal to c for every copy.`,
  };
}

function readAnswer(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) returned text, but it must return bytes. Turn text into bytes with text.encode("ascii").');
  }
  if (typeof raw === 'number') {
    throw new Error('recover(oracle) returned a number, but it must return bytes. Turn a whole number m into bytes with m.to_bytes((m.bit_length() + 7) // 8, "big").');
  }
  if (Array.isArray(raw)) {
    throw new Error('recover(oracle) returned a list, but it must return bytes. Turn a list of byte values into bytes with bytes(values).');
  }
  throw new Error('recover(oracle) must return the message as bytes.');
}

export interface HastadBroadcastOptions {
  /** A fixed broadcast for tests. Real games always make a new message and new keys. */
  readonly broadcast?: Broadcast;
}

/** One fresh game for the browser Challenge. */
export async function createHastadBroadcastChallenge(
  padding: Padding,
  options: HastadBroadcastOptions = {},
): Promise<StudentGame<Uint8Array>> {
  const { message, copies } = options.broadcast ?? await freshBroadcast(padding);
  let copiesRead = 0;

  return createBudgetedGame<Uint8Array>({
    budget: RECIPIENTS,
    methods: {
      intercept: {
        counted: true,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.intercept() with nothing between the parentheses. Each call gives you the next copy.');
          const { key, c } = copies[copiesRead]!;
          copiesRead += 1;
          return { recipient: copiesRead, n: key.n.toString(), e: Number(key.e), c: c.toString() };
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateRecovery(answer, message);
      return {
        won: result.won,
        ...explainRecovery(answer, result, message, padding, copiesRead),
        record: {
          exercise: padding,
          copies: copies.map(({ key, c }, index) => ({ recipient: index + 1, n: key.n.toString(), e: Number(key.e), c: c.toString() })),
          copies_read: copiesRead,
          returned: hexString(answer),
          secret_message: message,
        },
      };
    },
  });
}
