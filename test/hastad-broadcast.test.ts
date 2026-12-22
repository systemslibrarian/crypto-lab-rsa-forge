import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { crt3, intCubeRoot } from '../src/attacks.js';
import {
  ALPHABET,
  EXPONENT,
  MESSAGE_LENGTH,
  MODULUS_BITS,
  RECIPIENTS,
  createHastadBroadcastChallenge,
  evaluateRecovery,
  explainRecovery,
  freshBroadcast,
  freshMessage,
  messageNumber,
  type Broadcast,
  type Padding,
} from '../src/challenge/hastad-broadcast.js';
import { mgf1 } from '../src/oaep-encode.js';
import { oaepDecode } from '../src/pitfalls.js';
import { bitLen, encodeMessage, modInverse, modPow } from '../src/textbook.js';
import { bigintToBytes } from '../src/ui.js';

interface FixtureCopy { readonly n: string; readonly d: string; readonly c: string }
interface FixtureOaepCopy extends FixtureCopy { readonly seed: string; readonly encoded: string }

const fixture = JSON.parse(readFileSync(new URL('../python/fixtures/hastad-broadcast.json', import.meta.url), 'utf8')) as {
  readonly message: string;
  readonly message_number: string;
  readonly cube: string;
  readonly two_copies: { readonly combined: string; readonly cube_root: string };
  readonly no_padding: readonly FixtureCopy[];
  readonly oaep: readonly FixtureOaepCopy[];
  readonly published_oaep: { readonly message: string; readonly seed: string; readonly encoded: string };
};

const M = BigInt(fixture.message_number);
const CUBE = BigInt(fixture.cube);
const PADDINGS: readonly Padding[] = ['no-padding', 'oaep'];

/** Making many large keys takes a few seconds on a busy computer. */
const SLOW = 120_000;

const text = (value: string): Uint8Array => new TextEncoder().encode(value);
const fromHex = (value: string): Uint8Array => Uint8Array.from(value.match(/../g)!, (pair) => parseInt(pair, 16));
const minimal = (value: bigint): Uint8Array => bigintToBytes(value, Math.max(1, Math.ceil(bitLen(value) / 8)));

/** The keys and ciphertexts of the fixture, made with OpenSSL and bc. */
function fixtureBroadcast(padding: Padding): Broadcast {
  const copies = padding === 'no-padding' ? fixture.no_padding : fixture.oaep;
  return { message: fixture.message, copies: copies.map(({ n, d, c }) => ({ key: { n: BigInt(n), e: 3n, d: BigInt(d) }, c: BigInt(c) })) };
}

type Game = StudentGame<Uint8Array>;
interface Copy { readonly recipient: number; readonly n: string; readonly e: number; readonly c: string }
const intercept = async (game: Game, argument: unknown = []) => await game.oracles.intercept!(argument) as unknown as Copy;
const finish = async (game: Game, answer: unknown) => await game.finish(game.parseResult(answer));
const fixtureGame = (padding: Padding = 'no-padding') => createHastadBroadcastChallenge(padding, { broadcast: fixtureBroadcast(padding) });

/** Combine the copies one after the other: the number below the product of the moduli that fits them all. */
function combine(copies: readonly Copy[]): bigint {
  let [value, modulus] = [0n, 1n];
  for (const copy of copies) {
    const [n, c] = [BigInt(copy.n), BigInt(copy.c)];
    value += modulus * ((((c - value) * modInverse(modulus, n)) % n + n) % n);
    modulus *= n;
  }
  return value;
}

/** The attack of the worked program, with a chosen number of copies. */
async function attack(game: Game, count = 3): Promise<Uint8Array> {
  const copies: Copy[] = [];
  for (let index = 0; index < count; index += 1) copies.push(await intercept(game));
  return minimal(intCubeRoot(combine(copies)));
}

describe('the broadcast Challenge', () => {
  it('pins the sizes, and theory says that three copies are enough and two are not', () => {
    expect([EXPONENT, RECIPIENTS, MESSAGE_LENGTH, MODULUS_BITS]).toEqual([3n, 3, 30, { 'no-padding': 256, oaep: 768 }]);
    expect(ALPHABET).toBe('ABCDEFGHJKLMNPQRSTUVWXYZ23456789');
    // The smallest and the largest message, and the smallest and the largest modulus of 255 or 256 bits.
    const [low, high] = [encodeMessage('2'.repeat(30)), encodeMessage('Z'.repeat(30))];
    const [smallest, largest] = [1n << 254n, 1n << 256n];
    expect(high).toBeLessThan(smallest);
    expect(high ** 3n).toBeLessThan(smallest ** 3n);
    expect(low ** 3n).toBeGreaterThan(largest ** 2n);
    expect([low, high].map((value) => value.toString().length)).toEqual([72, 72]);
    // The larger moduli of the second exercise are not what stops the attack: without padding, m³ is below even one.
    expect(high ** 3n).toBeLessThan(1n << BigInt(MODULUS_BITS.oaep - 2));
    // OAEP with SHA-256 needs 2 × 32 + 2 bytes: the message fills a 96-byte modulus completely.
    expect(MODULUS_BITS.oaep / 8 - 2 * 32 - 2).toBe(MESSAGE_LENGTH);
  });

  it('agrees with OpenSSL and bc about every number of the attack', async () => {
    expect(encodeMessage(fixture.message)).toBe(M);
    expect(M ** 3n).toBe(CUBE);
    const plain = fixtureBroadcast('no-padding').copies;
    for (const { key, c } of plain) {
      expect(modPow(await messageNumber(fixture.message, key, 'no-padding'), EXPONENT, key.n)).toBe(c);
      expect(modPow(c, key.d, key.n)).toBe(M);
    }
    const game = await fixtureGame();
    const copies = [await intercept(game), await intercept(game), await intercept(game)];
    expect(combine(copies)).toBe(CUBE);
    expect(crt3(plain[0]!.c, plain[0]!.key.n, plain[1]!.c, plain[1]!.key.n, plain[2]!.c, plain[2]!.key.n)).toBe(CUBE);
    expect(combine(copies.slice(0, 2))).toBe(BigInt(fixture.two_copies.combined));
    expect(intCubeRoot(BigInt(fixture.two_copies.combined))).toBe(BigInt(fixture.two_copies.cube_root));
  });

  it('agrees with OpenSSL and a published test about the OAEP copies', async () => {
    const published = fixture.published_oaep;
    expect(new TextDecoder().decode(await oaepDecode(fromHex(published.encoded)))).toBe(published.message);
    for (const [index, { key, c }] of fixtureBroadcast('oaep').copies.entries()) {
      const { seed, encoded } = fixture.oaep[index]!;
      const EM = bigintToBytes(modPow(c, key.d, key.n), 96);
      expect(EM).toEqual(fromHex(encoded));
      expect(new TextDecoder().decode(await oaepDecode(EM))).toBe(fixture.message);
      const mask = await mgf1(EM.slice(33), 32);
      expect(EM.slice(1, 33).map((byte, place) => byte ^ mask[place]!)).toEqual(fromHex(seed));
    }
  });

  it('gives one copy per call, in order, and nothing that is secret', async () => {
    for (const padding of PADDINGS) {
      const game = await fixtureGame(padding);
      expect(Object.keys(game.oracles)).toEqual(['intercept']);
      const expected = fixtureBroadcast(padding).copies;
      // An empty argument in any form is no argument.
      for (const [index, empty] of [[], null, undefined].entries()) {
        const copy = await intercept(game, empty);
        const { key, c } = expected[index]!;
        expect(copy).toEqual({ recipient: index + 1, n: key.n.toString(), e: 3, c: c.toString() });
        expect(Object.keys(copy)).toEqual(['recipient', 'n', 'e', 'c']);
      }
    }
  });

  it('the attack wins fresh games without padding, and two copies are never enough', async () => {
    for (let round = 0; round < 10; round += 1) {
      const won = await createHastadBroadcastChallenge('no-padding');
      expect((await finish(won, await attack(won))).won).toBe(true);
      for (const count of [1, 2]) {
        const lost = await createHastadBroadcastChallenge('no-padding');
        const outcome = await finish(lost, await attack(lost, count));
        expect([outcome.won, outcome.title]).toEqual([false, 'This is not the message']);
      }
    }
  }, SLOW);

  it('the same attack wins no game with OAEP', async () => {
    for (let round = 0; round < 3; round += 1) {
      const game = await createHastadBroadcastChallenge('oaep');
      const outcome = await finish(game, await attack(game));
      expect([outcome.won, outcome.title]).toEqual([false, 'This is not the message']);
      expect(outcome.detail).toContain('three different numbers');
    }
  }, SLOW);

  it('encrypts the same number three times without padding, and three different numbers with OAEP', async () => {
    for (const padding of PADDINGS) {
      const { message, copies } = await freshBroadcast(padding);
      expect(copies).toHaveLength(3);
      const numbers = copies.map(({ key, c }) => modPow(c, key.d, key.n));
      for (const [index, { key }] of copies.entries()) {
        expect(key.e).toBe(3n);
        expect([MODULUS_BITS[padding] - 1, MODULUS_BITS[padding]]).toContain(bitLen(key.n));
        if (padding === 'oaep') expect(new TextDecoder().decode(await oaepDecode(bigintToBytes(numbers[index]!, 96)))).toBe(message);
        else expect(numbers[index]).toBe(encodeMessage(message));
      }
      expect(new Set(numbers).size).toBe(padding === 'oaep' ? 3 : 1);
    }
  }, SLOW);

  it('makes a new message and three new keys for every game', async () => {
    const games = await Promise.all(Array.from({ length: 12 }, () => freshBroadcast('no-padding')));
    expect(new Set(games.map(({ message }) => message)).size).toBe(12);
    expect(new Set(games.flatMap(({ copies }) => copies.map(({ key }) => key.n))).size).toBe(36);
    // A game without fixed values draws its own.
    const [one, two] = [await createHastadBroadcastChallenge('no-padding'), await createHastadBroadcastChallenge('no-padding')];
    expect((await intercept(one)).n).not.toBe((await intercept(two)).n);
  }, SLOW);

  it('draws every character of the message with the same chance', () => {
    const counts = new Map<string, number>();
    const messages = Array.from({ length: 4_000 }, freshMessage);
    for (const message of messages) {
      expect(message).toHaveLength(30);
      for (const character of message) counts.set(character, (counts.get(character) ?? 0) + 1);
    }
    expect([...counts.keys()].sort()).toEqual([...ALPHABET].sort());
    // 120,000 characters, 3,750 of each kind expected, with a standard deviation of 60.
    for (const amount of counts.values()) expect(Math.abs(amount - 3_750)).toBeLessThan(480);
    expect(new Set(messages.map((message) => message[0])).size).toBe(32);
    expect(new Set(messages.map((message) => message[29])).size).toBe(32);
  });

  it('is won by the exact message and by nothing else', () => {
    const message = fixture.message;
    const none = { won: false, extraZeroBytes: 0, isCube: false, almost: false };
    expect(evaluateRecovery(text(message), message)).toEqual({ ...none, won: true });
    expect(evaluateRecovery(Uint8Array.of(0, ...text(message)), message)).toEqual({ ...none, extraZeroBytes: 1 });
    expect(evaluateRecovery(Uint8Array.of(0, 0, ...text(message)), message)).toEqual({ ...none, extraZeroBytes: 2 });
    expect(evaluateRecovery(minimal(CUBE), message)).toEqual({ ...none, isCube: true });
    for (const wrong of [M + 1n, M - 1n, M + (M >> 33n), M - (M >> 33n)]) {
      expect(evaluateRecovery(minimal(wrong), message)).toEqual({ ...none, almost: true });
    }
    for (const wrong of [M + (M >> 31n), M - (M >> 31n), 0n, CUBE + 1n, M ** 2n]) {
      expect(evaluateRecovery(minimal(wrong), message)).toEqual(none);
    }
    for (const wrong of ['', message.slice(1), message.slice(0, -1), `${message}\n`, message.toLowerCase(), M.toString()]) {
      expect(evaluateRecovery(text(wrong), message)).toEqual(none);
    }
  });

  it('gives no win for a copy, a constant answer or a guess', async () => {
    for (const padding of PADDINGS) {
      const { n, c } = await intercept(await fixtureGame(padding));
      for (const answer of [minimal(BigInt(c)), minimal(BigInt(n)), text(c), new Uint8Array(0), new Uint8Array(30), new Uint8Array(16_384), text('A'.repeat(30))]) {
        expect((await finish(await fixtureGame(padding), answer)).won).toBe(false);
      }
    }
  });

  it('names the first thing that went wrong in plain words', () => {
    const say = (answer: Uint8Array, padding: Padding = 'no-padding', copiesRead = 3) =>
      explainRecovery(answer, evaluateRecovery(answer, fixture.message), fixture.message, padding, copiesRead);
    expect(say(text(fixture.message))).toEqual({
      title: 'Message recovered',
      detail: 'The message is "THESAMELETTERWASSENT2THREEKEYS". Your program read 3 of the 3 copies and had no private key.',
    });
    expect(say(new Uint8Array(0))).toEqual({ title: 'No message', detail: 'You returned no bytes. The message has 30 characters.' });
    expect(say(Uint8Array.of(0, ...text(fixture.message)))).toEqual({
      title: 'Right number, but extra zero bytes',
      detail: 'Your answer has 1 zero byte in front of the message. Return only the 30 bytes of the message.',
    });
    expect(say(Uint8Array.of(0, 0, ...text(fixture.message)), 'oaep').detail).toContain('has 2 zero bytes in front');
    expect(say(minimal(CUBE))).toEqual({
      title: 'This is m³, not m',
      detail: 'You combined the three copies correctly. The step that is missing is the cube root.',
    });
    const close = say(minimal(M + 1n));
    expect(close.title).toBe('Very close, but not exact');
    expect(close.detail).toContain('A float keeps only about 16 digits, and m has 72.');
    expect(close.detail).toContain('check where your search for the cube root stops');
    const wrong = say(text('A'), 'no-padding', 2);
    expect(wrong.title).toBe('This is not the message');
    expect(wrong.detail).toContain('read 2 of the 3 copies');
    expect(wrong.detail).toContain('m ** 3 % n must be equal to c');
    for (const answer of [text('A'), minimal(CUBE), minimal(M + 1n)]) {
      const oaep = say(answer, 'oaep');
      expect(oaep.title).toBe('This is not the message');
      expect(oaep.detail).toContain('OAEP mixed new random bytes into every copy');
    }
  });

  it('a cube root with a decimal number is always close, and never exact', async () => {
    for (let round = 0; round < 200; round += 1) {
      const message = freshMessage();
      const root = BigInt(Math.round(Math.cbrt(Number(encodeMessage(message) ** 3n))));
      expect(evaluateRecovery(minimal(root), message)).toEqual({ won: false, extraZeroBytes: 0, isCube: false, almost: true });
    }
  });

  it('stops the game when an answer is not bytes', async () => {
    const game = await fixtureGame();
    for (const [wrong, says] of [
      ['THESAMELETTERWASSENT2THREEKEYS', /returned text, but it must return bytes/],
      [7, /returned a number, but it must return bytes/],
      [[83, 69], /returned a list, but it must return bytes/],
      [null, /must return the message as bytes/],
      [undefined, /must return the message as bytes/],
      [true, /must return the message as bytes/],
      [{ message: text('A') }, /must return the message as bytes/],
    ] as const) expect(() => game.parseResult(wrong)).toThrow(says);
    expect(game.parseResult(text('A'))).toEqual(text('A'));
  });

  it('stops the game on a fourth call or on an argument', async () => {
    const game = await fixtureGame();
    for (let call = 0; call < 3; call += 1) await intercept(game);
    await expect(intercept(game)).rejects.toThrow('Over budget: this game allows 3 oracle calls, and your program made call number 4');
    await expect(finish(game, text(fixture.message))).rejects.toThrow('This game has ended');
    for (const wrong of [1, 0, 'copy', false, [1], [null, null], new Uint8Array(0), {}]) {
      await expect(intercept(await fixtureGame(), wrong)).rejects.toThrow('Call oracle.intercept() with nothing between the parentheses.');
    }
  });

  it('records the copies, the answer and the secret message', async () => {
    for (const padding of PADDINGS) {
      const game = await fixtureGame(padding);
      await intercept(game);
      await intercept(game);
      const outcome = await finish(game, text('NO'));
      expect(outcome.record).toEqual({
        exercise: padding,
        copies: fixtureBroadcast(padding).copies.map(({ key, c }, index) => ({ recipient: index + 1, n: key.n.toString(), e: 3, c: c.toString() })),
        copies_read: 2,
        returned: '4e4f',
        secret_message: 'THESAMELETTERWASSENT2THREEKEYS',
      });
      expect(outcome.queries).toHaveLength(2);
    }
  });
});
