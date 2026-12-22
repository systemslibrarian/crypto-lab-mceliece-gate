import { readFileSync } from "node:fs";
import type { StudentGame, StudentOutcome } from "crypto-lab-hidden-bit/experiments";
import { describe, expect, it } from "vitest";

import { CLASSIC_MCELIECE_PARAMS } from "../mceliece";
import { binarySyndrome, buildToyGoppaCode, encode } from "../toy/goppa-code";
import {
  INFO_LIMIT,
  TRY_LIMIT,
  createErrorRecoveryChallenge,
  encryptOnce,
  evaluateRecovery,
  explainRecovery,
  informationSet,
  newShuffle,
  type Encryption
} from "./error-recovery";

interface FixtureCase {
  readonly column_order: number[];
  readonly public_key: number[][];
  readonly message: number[];
  readonly error: number[];
  readonly ciphertext: number[];
  readonly shuffles: { order: number[]; information_set: number[]; error_free: boolean; vector: number[] }[];
  readonly judged: { name: string; answer: number[][]; shuffles: number[][]; title: string }[];
}

/** Values computed with the Python package galois and exact fractions, not with this lab's code. */
const fixture = JSON.parse(
  readFileSync(new URL("../../python/fixtures/information-set.json", import.meta.url), "utf8")
) as {
  readonly goppa_polynomial: number[];
  readonly parity_check: number[][];
  readonly generator: number[][];
  readonly weight_distribution: Record<string, number>;
  readonly counts: Record<string, number>;
  readonly encryptions: FixtureCase[];
};

const CODE = buildToyGoppaCode();
const WON = "Error vector recovered";

const asSent = (item: FixtureCase): Encryption => ({
  publicKey: item.public_key,
  perm: item.column_order,
  error: item.error,
  ciphertext: item.ciphertext
});
const FIRST = fixture.encryptions[0];
const SENT = asSent(FIRST);
/** A shuffle whose information set has no error, and one whose information set has an error. */
const CLEAN = FIRST.shuffles.find((item) => item.error_free)!;
const DIRTY = FIRST.shuffles.find((item) => !item.error_free)!;
const NO_ONES = new Array<number>(16).fill(0);

const xor = (a: readonly number[], b: readonly number[]): number[] => a.map((bit, i) => bit ^ b[i]);
const weight = (bits: readonly number[]): number => bits.reduce((total, bit) => total + bit, 0);
const allMessages = Array.from({ length: 256 }, (_, value) =>
  Array.from({ length: 8 }, (_, i) => (value >> i) & 1));
const allCodewords = (publicKey: number[][]): number[][] =>
  allMessages.map((message) => encode({ ...CODE, generator: publicKey }, message));
const allPairs = Array.from({ length: 16 }, (_, i) => i).flatMap((i) =>
  Array.from({ length: 15 - i }, (_, j) => [i, i + 1 + j]));

type Info = { public_key: number[][]; ciphertext: number[]; error_weight: number };
type Game = StudentGame<number[][]>;
const info = async (game: Game): Promise<Info> => await game.oracles.info([]) as unknown as Info;
const shuffle = async (game: Game): Promise<number[]> => await game.oracles.shuffle([]) as unknown as number[];
const finish = async (game: Game, answer: unknown): Promise<StudentOutcome> =>
  game.finish(game.parseResult(answer));

/** The vector of one shuffle: the ciphertext plus the codeword that equals it on the information set. */
function vectorOf(given: Info, order: readonly number[]): number[] {
  const trusted = informationSet(given.public_key, order);
  const match = allCodewords(given.public_key)
    .filter((word) => trusted.every((position) => word[position] === given.ciphertext[position]));
  expect(match).toHaveLength(1);
  return xor(match[0], given.ciphertext);
}

async function informationSetDecoding(game: Game): Promise<number[][]> {
  const given = await info(game);
  const vectors: number[][] = [];
  while (vectors.length < TRY_LIMIT) {
    vectors.push(vectorOf(given, await shuffle(game)));
    if (weight(vectors[vectors.length - 1]) === given.error_weight) break;
  }
  return vectors;
}

/** All 256 messages: this finds the error vector without any shuffle. */
function fullSearch(given: Info): number[] {
  const found = allCodewords(given.public_key)
    .map((word) => xor(word, given.ciphertext))
    .filter((error) => weight(error) === 2);
  expect(found).toHaveLength(1);
  return found[0];
}

describe("Error recovery Challenge", () => {
  it("pins the limits and the public values that a program receives", async () => {
    expect([INFO_LIMIT, TRY_LIMIT]).toEqual([8, 64]);
    const game = await createErrorRecoveryChallenge({ sent: SENT, shuffles: [DIRTY.order, CLEAN.order] });
    expect(Object.keys(game.oracles)).toEqual(["info", "shuffle"]);
    expect(await info(game)).toEqual({
      public_key: FIRST.public_key,
      ciphertext: FIRST.ciphertext,
      error_weight: 2
    });
    expect(await shuffle(game)).toEqual(DIRTY.order);
    expect(await shuffle(game)).toEqual(CLEAN.order);
  });

  it("agrees with the independent computation of the code, the encryptions and the information sets", () => {
    expect(CODE.g).toEqual(fixture.goppa_polynomial);
    expect(CODE.parityBin).toEqual(fixture.parity_check);
    for (const rows of [CODE.generator, fixture.generator]) {
      const weights: Record<string, number> = {};
      for (const word of allCodewords(rows)) weights[weight(word)] = (weights[weight(word)] ?? 0) + 1;
      expect(weights).toEqual(fixture.weight_distribution);
      for (const row of rows) expect(weight(binarySyndrome(CODE, row))).toBe(0);
    }
    for (const item of fixture.encryptions) {
      const codeword = encode({ ...CODE, generator: item.public_key }, item.message);
      expect(xor(codeword, item.error)).toEqual(item.ciphertext);
      for (const { order, information_set, error_free, vector } of item.shuffles) {
        expect(informationSet(item.public_key, order).sort((a, b) => a - b)).toEqual(information_set);
        const found = vectorOf({ public_key: item.public_key, ciphertext: item.ciphertext, error_weight: 2 }, order);
        expect(found).toEqual(vector);
        expect(weight(found) === 2).toBe(error_free);
      }
    }
  });

  it("gives every fixture answer the required decision", () => {
    for (const item of fixture.encryptions) {
      for (const { name, answer, shuffles, title } of item.judged) {
        const result = evaluateRecovery(answer, asSent(item), shuffles);
        expect(explainRecovery(result, asSent(item)).title, name).toBe(title);
        const errors = item.error.flatMap((bit, i) => (bit ? [i] : []));
        expect(result.won, name).toBe(title === WON);
        expect(result.bobFinds, name).toEqual(errors);
        if (result.won) expect(result.returned, name).toEqual(errors);
      }
    }
  });

  it("needs one vector for each shuffle, codewords, zeros on the information sets and the right weight, each on its own", () => {
    const conditions = (vectors: number[][], shuffles: { order: number[] }[]): unknown => {
      const { oneForEach, allCodewords: codewords, allFit, rightWeight, won } =
        evaluateRecovery(vectors, SENT, shuffles.map(({ order }) => order));
      return { oneForEach, codewords, allFit, rightWeight, won };
    };
    const all = { oneForEach: true, codewords: true, allFit: true, rightWeight: true, won: true };
    const right = FIRST.error;
    expect(conditions([right], [CLEAN])).toEqual(all);
    expect(conditions([DIRTY.vector, right], [DIRTY, CLEAN])).toEqual(all);
    // Too few vectors, too many, and a vector without any shuffle.
    expect(conditions([right], [CLEAN, DIRTY])).toEqual({ ...all, oneForEach: false, won: false });
    expect(conditions([right, right], [CLEAN])).toEqual({ ...all, oneForEach: false, won: false });
    expect(conditions([right], [])).toEqual({ ...all, oneForEach: false, won: false });
    expect(conditions([], [])).toEqual({ ...all, oneForEach: false, rightWeight: false, won: false });
    // The first vector counts too, not only the last.
    expect(conditions([NO_ONES, right], [DIRTY, CLEAN])).toEqual({ ...all, codewords: false, won: false });
    expect(conditions([right, right], [DIRTY, CLEAN])).toEqual({ ...all, allFit: false, won: false });
    // The last vector decides about the weight.
    expect(conditions([DIRTY.vector], [DIRTY])).toEqual({ ...all, rightWeight: false, won: false });
    expect(conditions([right, DIRTY.vector], [CLEAN, DIRTY])).toEqual({ ...all, rightWeight: false, won: false });
    expect(conditions([NO_ONES], [CLEAN])).toEqual({ ...all, codewords: false, rightWeight: false, won: false });
  });

  it("lets one try succeed for exactly 28 of the 120 error patterns", () => {
    const codeword = allCodewords(SENT.publicKey)[77];
    for (const { order } of [CLEAN, DIRTY]) {
      const wins = allPairs.filter((pair) => {
        const error = codeword.map((_, i) => (pair.includes(i) ? 1 : 0));
        return evaluateRecovery([error], { ...SENT, error, ciphertext: xor(codeword, error) }, [order]).won;
      });
      expect(allPairs).toHaveLength(fixture.counts.error_patterns_of_weight_2);
      expect(wins).toHaveLength(28);
    }
  });

  it("supports the numbers that the page states about the cost", () => {
    // 28 of 120 patterns is 7 in 30, so a program needs about 30 / 7 = 4.3 tries.
    expect(28 / 120).toBeCloseTo(7 / 30, 12);
    expect(fixture.counts.mean_tries).toBeCloseTo(30 / 7, 2);
    expect(fixture.counts.all_64_tries_fail).toBeLessThan(5e-8);
    // The same count for mceliece348864: 64 errors must all miss the 2,720 trusted positions.
    const { name, n, k, t } = CLASSIC_MCELIECE_PARAMS[0];
    let log2Tries = 0;
    for (let i = 0; i < t; i += 1) log2Tries += Math.log2((n - i) / (n - k - i));
    expect(name).toBe("mceliece348864");
    expect(log2Tries).toBeCloseTo(fixture.counts.mceliece348864_tries_log2, 6);
    expect(Math.round(log2Tries)).toBe(143);
  });

  it("is won by information-set decoding in fresh games and never without a shuffle", async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = await createErrorRecoveryChallenge();
      expect(await finish(game, await informationSetDecoding(game))).toMatchObject({ won: true, title: WON });

      const control = await createErrorRecoveryChallenge();
      const found = fullSearch(await info(control));
      expect(await finish(control, [found])).toMatchObject({ won: false, title: "No shuffle, so no try" });
    }
  });

  it("does not let a full search win by waiting for a good shuffle", async () => {
    let waited = 0;
    for (let trial = 0; trial < 30; trial += 1) {
      for (const everyShuffle of [true, false]) {
        const game = await createErrorRecoveryChallenge();
        const given = await info(game);
        const found = fullSearch(given);
        let tries = 0;
        let clean = false;
        while (!clean && tries < TRY_LIMIT) {
          clean = informationSet(given.public_key, await shuffle(game)).every((position) => found[position] === 0);
          tries += 1;
        }
        const outcome = await finish(game, everyShuffle ? new Array<number[]>(tries).fill(found) : [found]);
        // The program knows the error vector, but not the vectors of the tries before the good one.
        expect(outcome.won).toBe(tries === 1);
        if (tries > 1) {
          waited += 1;
          expect(outcome.title).toBe(everyShuffle ? "A vector does not fit its shuffle" : "Not one vector for each shuffle");
        }
      }
    }
    expect(waited).toBeGreaterThan(0);
  });

  it("wins about 7 games in 30 when the program accepts its first try", async () => {
    let wins = 0;
    for (let trial = 0; trial < 300; trial += 1) {
      const sent = await encryptOnce();
      const order = newShuffle();
      const vector = vectorOf({ public_key: sent.publicKey, ciphertext: sent.ciphertext, error_weight: 2 }, order);
      if (evaluateRecovery([vector], sent, [order]).won) wins += 1;
    }
    // The mean is 70 and the standard deviation is 7.3. The bounds are six deviations away.
    expect(wins).toBeGreaterThan(26);
    expect(wins).toBeLessThan(114);
  }, 30_000);

  it("makes a new public key, message, error vector and order every time", async () => {
    const games = await Promise.all(Array.from({ length: 16 }, () => encryptOnce()));
    const different = (values: unknown[]): number => new Set(values.map((value) => JSON.stringify(value))).size;
    expect(different(games.map((game) => game.publicKey))).toBe(16);
    expect(different(games.map((game) => game.perm))).toBe(16);
    expect(different(games.map((game) => game.error))).toBeGreaterThan(8);
    const messages = games.map((game) => allMessages.findIndex((message) =>
      weight(xor(encode({ ...CODE, generator: game.publicKey }, message), xor(game.ciphertext, game.error))) === 0));
    expect(messages).not.toContain(-1);
    expect(different(messages)).toBeGreaterThan(8);

    const game = await createErrorRecoveryChallenge();
    const orders: number[][] = [];
    for (let i = 0; i < 16; i += 1) orders.push(await shuffle(game));
    expect(different(orders)).toBe(16);
    for (const order of orders) {
      expect(order.slice().sort((a, b) => a - b)).toEqual(Array.from({ length: 16 }, (_, i) => i));
    }
    const given = await info(game);
    const next = await info(await createErrorRecoveryChallenge());
    expect(next.public_key).not.toEqual(given.public_key);
  });

  it("names the first thing that went wrong in plain words", () => {
    const explain = (vectors: number[][], shuffles: number[][]): string => {
      const { title, detail } = explainRecovery(evaluateRecovery(vectors, SENT, shuffles), SENT);
      return `${title}: ${detail}`;
    };
    const right = FIRST.error;
    const both = [DIRTY.order, CLEAN.order];
    expect(DIRTY.information_set).toEqual([2, 5, 6, 7, 8, 9, 13, 14]);
    expect(explain([DIRTY.vector, right], both)).toBe(
      `${WON}: Bits 0 and 6 were flipped. Your program made 2 tries. Bob’s decoder uses the trapdoor and finds bits 0 and 6 too.`
    );
    expect(explain([right], [CLEAN.order])).toContain("made 1 try.");
    expect(explain([right], [])).toBe(
      "No shuffle, so no try: Your program did not call oracle.shuffle(). This exercise asks for information-set decoding, and each try starts with a shuffle."
    );
    expect(explain([right], both)).toBe(
      "Not one vector for each shuffle: Your program asked for 2 shuffles and returned 1 vector. Return one vector for each shuffle, in the order of the shuffles."
    );
    expect(explain([], [CLEAN.order])).toContain("asked for 1 shuffle and returned 0 vectors.");
    expect(explain([DIRTY.vector, NO_ONES], both)).toBe(
      "A vector does not give a codeword: When the ones of vector number 2 are flipped in the ciphertext, the result is not a codeword. Vector number 1 belongs to your first shuffle."
    );
    expect(explain([NO_ONES, NO_ONES], both)).toContain("vector number 1 are flipped");
    expect(explain([right, right], both)).toBe(
      "A vector does not fit its shuffle: The information set of shuffle number 1 is 2, 5, 6, 7, 8, 9, 13, 14. Your vector for this shuffle must have only zeros there, but it has a one at position 6."
    );
    expect(explain([DIRTY.vector, DIRTY.vector], both)).toContain("of shuffle number 2 is 1, 3, 4, 5, 11, 12, 14, 15.");
    expect(explain([DIRTY.vector, DIRTY.vector], both)).toContain("has a one at positions 3 and 15.");
    expect(explain([DIRTY.vector, xor(right, FIRST.public_key[0])], both)).toContain("has a one at positions 1, 3, 4, 12 and 15.");
    expect(explain([right, DIRTY.vector], [CLEAN.order, DIRTY.order])).toBe(
      `The last try contains an error: The vector of your last shuffle has ${weight(DIRTY.vector)} ones, but the error vector has exactly 2. The information set of this shuffle contains an error at position 6. Shuffle again until the vector has 2 ones, and then stop.`
    );
    const worst = [0, 6, ...CLEAN.order.filter((position) => position !== 0 && position !== 6)];
    const given = { public_key: FIRST.public_key, ciphertext: FIRST.ciphertext, error_weight: 2 };
    expect(explain([vectorOf(given, worst)], [worst])).toContain("contains an error at positions 0 and 6.");
  });

  it("stops the game on a wrong return type, an argument or too many calls", async () => {
    const right = FIRST.error;
    const fresh = (): Promise<Game> => createErrorRecoveryChallenge({ sent: SENT });
    const game = await fresh();
    expect(game.parseResult([right, NO_ONES])).toEqual([right, NO_ONES]);
    expect(game.parseResult([])).toEqual([]);
    for (const wrong of [null, 7, "0".repeat(16), { error: right }, Uint8Array.from(right)]) {
      expect(() => game.parseResult(wrong)).toThrow(/something that is not a list/);
    }
    // One vector that is not inside a list is the mistake that is easiest to make.
    expect(() => game.parseResult(right)).toThrow(/Vector number 1 in your list is not a list\. If you have only one vector, return \[vector\]\./);
    for (const wrong of [null, 1, "0".repeat(16), { 0: 1 }]) {
      expect(() => game.parseResult([right, wrong])).toThrow(/Vector number 2 in your list is not a list/);
    }
    expect(() => game.parseResult([Uint8Array.from(right)])).toThrow(/Vector number 1 in your list is a bytes value\. Write list\(\.\.\.\)/);
    expect(() => game.parseResult([[0]])).toThrow(/Vector number 1 in your list has 1 item\./);
    expect(() => game.parseResult([right, [...right, 0]])).toThrow(/Vector number 2 in your list has 17 items\./);
    for (const wrong of [2, -1, 0.5, "1", true, null, [1]]) {
      expect(() => game.parseResult([[right[0], wrong, ...right.slice(2)]]))
        .toThrow(/Vector number 1 in your list has something other than 0 or 1 at position 1\./);
    }
    expect(game.parseResult(new Array<number[]>(TRY_LIMIT).fill(right))).toHaveLength(64);
    expect(() => game.parseResult(new Array<number[]>(TRY_LIMIT + 1).fill(right)))
      .toThrow(/Your list has 65 vectors, but a game has at most 64 shuffles\./);

    for (const method of ["info", "shuffle"] as const) {
      for (const argument of [null, 0, "x", [0], new Uint8Array()]) {
        const refused = await fresh();
        await expect(refused.oracles[method](argument)).rejects.toThrow(`Call oracle.${method}() with nothing between`);
        await expect(refused.oracles.info([])).rejects.toThrow(/ended/);
      }
    }
    const reader = await fresh();
    for (let call = 0; call < INFO_LIMIT; call += 1) await reader.oracles.info([]);
    await expect(reader.oracles.info([])).rejects.toThrow(/at most 8 calls/);
    const shuffler = await fresh();
    for (let call = 0; call < TRY_LIMIT; call += 1) await shuffler.oracles.shuffle([]);
    await expect(shuffler.oracles.shuffle([])).rejects.toThrow(/allows 64 oracle calls/);
  });

  it("records the positions, the tries and each decision after the game", async () => {
    const game = await createErrorRecoveryChallenge({ sent: SENT, shuffles: [DIRTY.order, CLEAN.order] });
    await info(game);
    await shuffle(game);
    await shuffle(game);
    const outcome = await finish(game, [DIRTY.vector, FIRST.error]);
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({
      returned_positions: [0, 6],
      error_positions: [0, 6],
      bob_finds: [0, 6],
      tries: 2,
      last_information_set: CLEAN.information_set,
      one_vector_for_each_shuffle: true,
      all_give_codewords: true,
      all_fit_their_shuffles: true,
      right_weight: true
    });
    const lost = await createErrorRecoveryChallenge({ sent: SENT, shuffles: [DIRTY.order, CLEAN.order] });
    await shuffle(lost);
    await shuffle(lost);
    expect((await finish(lost, [NO_ONES])).record).toMatchObject({
      returned_positions: [], error_positions: [0, 6], tries: 2,
      one_vector_for_each_shuffle: false, all_give_codewords: false, all_fit_their_shuffles: true, right_weight: false
    });
    const guess = await createErrorRecoveryChallenge({ sent: SENT, shuffles: [DIRTY.order] });
    await shuffle(guess);
    expect((await finish(guess, [FIRST.error])).record).toMatchObject({
      last_information_set: DIRTY.information_set, all_give_codewords: true, all_fit_their_shuffles: false
    });
  });
});
