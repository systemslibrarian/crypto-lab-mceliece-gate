/**
 * Challenge game: find the error vector of one toy McEliece ciphertext with the public key alone.
 *
 * Every game makes a new scramble of the page's 16-position Goppa code and encrypts a new
 * message with the lab's own encapsulate(). The student receives what an eavesdropper has:
 * the scrambled public key, the ciphertext and the error weight. The game deals the orders in
 * which the program looks at the positions, so it can count the tries of information-set
 * decoding.
 *
 * The program returns one vector for each shuffle, not only the last one. The code is so small
 * that a full search finds the error vector at once. Such a program could then shuffle until an
 * information set happens to miss both errors. It has no vectors for the tries before that, so
 * it cannot win in this way. The vectors are judged with the lab's own parity check and scramble.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue
} from "crypto-lab-hidden-bit/experiments";

import {
  binarySyndrome,
  buildToyGoppaCode,
  pattersonDecode,
  scrambleGenerator
} from "../toy/goppa-code";
import { encapsulate } from "../toy/toy-kem";

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** One call of `oracle.shuffle()` is one try. All 64 tries fail in about 4 of 100 million games. */
export const TRY_LIMIT = 64;

/** The code of Panels 1 and 3. Bob knows its trapdoor; the student's program does not. */
const CODE = buildToyGoppaCode();

/** One public key and one ciphertext, with the parts that stay secret during the game. */
export interface Encryption {
  /** G_pub = S·G·P. Row = one codeword, column = one position. */
  readonly publicKey: number[][];
  /** Bob's secret column order: public position i is position perm[i] of his own code. */
  readonly perm: number[];
  /** The error vector that Alice added, in public positions. */
  readonly error: number[];
  readonly ciphertext: number[];
}

export interface RecoveryEvaluation {
  /** There was at least one shuffle, and there is exactly one vector for each shuffle. */
  readonly oneForEach: boolean;
  /** For every vector: flipping its ones in the ciphertext gives a codeword of the public key. */
  readonly allCodewords: boolean;
  /** Every vector has only zeros on the information set of its own shuffle. */
  readonly allFit: boolean;
  /** The last vector has exactly as many ones as the error vector. */
  readonly rightWeight: boolean;
  readonly won: boolean;
  /** Positions of the ones in the last vector. */
  readonly returned: readonly number[];
  /** How many vectors the program returned, and how many shuffles it asked for. */
  readonly vectors: number;
  readonly tries: number;
  /** The first vector that does not give a codeword, counted from 1. Zero if there is none. */
  readonly noCodeword: number;
  /** The first vector that has a one on its information set, counted from 1. Zero if there is none. */
  readonly noFit: number;
  /** The positions where that vector has a one on its information set. */
  readonly clash: readonly number[];
  /** The information set of every shuffle, in increasing order. */
  readonly informationSets: readonly (readonly number[])[];
  /** What Bob's Patterson decoder finds with the trapdoor, in public positions. */
  readonly bobFinds: readonly number[];
}

const positionsOfOnes = (bits: readonly number[]): number[] =>
  bits.flatMap((bit, position) => (bit === 1 ? [position] : []));

/** Undo the column permutation P, so that Bob's own functions can read a public vector. */
function inBobsOrder(perm: readonly number[], word: readonly number[]): number[] {
  const own = new Array<number>(CODE.n).fill(0);
  perm.forEach((source, position) => { own[source] = word[position]; });
  return own;
}

/** A new scramble, a new message and a new error vector, all made by the lab's own functions. */
export async function encryptOnce(): Promise<Encryption> {
  const seed = crypto.getRandomValues(new Uint32Array(1))[0];
  const { gPub, perm } = scrambleGenerator(CODE, seed);
  const sent = await encapsulate({ ...CODE, generator: gPub });
  return { publicKey: gPub, perm, error: sent.errorVector, ciphertext: sent.ciphertext };
}

/** All positions in a random order: sort them by random 32-bit keys. */
export function newShuffle(): number[] {
  const keys = crypto.getRandomValues(new Uint32Array(CODE.n));
  return Array.from(keys.keys()).sort((a, b) => keys[a] - keys[b]);
}

/**
 * The information set of an order: read the positions from left to right and take each one whose
 * column is independent of the columns taken before it. Eight are found for this code.
 */
export function informationSet(publicKey: readonly number[][], order: readonly number[]): number[] {
  let rows: readonly number[][] = publicKey;
  const taken: number[] = [];
  for (const position of order) {
    const pivot = rows.find((row) => row[position] === 1);
    if (!pivot) continue;
    taken.push(position);
    rows = rows
      .filter((row) => row !== pivot)
      .map((row) => (row[position] === 1 ? row.map((bit, i) => bit ^ pivot[i]) : row));
  }
  return taken;
}

/** State each win condition separately. */
export function evaluateRecovery(
  vectors: readonly (readonly number[])[],
  sent: Encryption,
  shuffles: readonly (readonly number[])[]
): RecoveryEvaluation {
  const informationSets = shuffles.map((order) =>
    informationSet(sent.publicKey, order).sort((a, b) => a - b));
  const givesCodeword = (vector: readonly number[]): boolean => {
    const flipped = sent.ciphertext.map((bit, position) => bit ^ vector[position]);
    return binarySyndrome(CODE, inBobsOrder(sent.perm, flipped)).every((bit) => bit === 0);
  };
  const clashes = vectors.map((vector, i) =>
    (informationSets[i] ?? []).filter((position) => vector[position] === 1));
  const bob = pattersonDecode(CODE, inBobsOrder(sent.perm, sent.ciphertext));

  const returned = positionsOfOnes(vectors[vectors.length - 1] ?? []);
  const noCodeword = vectors.findIndex((vector) => !givesCodeword(vector)) + 1;
  const noFit = clashes.findIndex((positions) => positions.length > 0) + 1;
  const oneForEach = shuffles.length > 0 && vectors.length === shuffles.length;
  const allCodewords = noCodeword === 0;
  const allFit = noFit === 0;
  const rightWeight = returned.length === CODE.t;
  return {
    oneForEach,
    allCodewords,
    allFit,
    rightWeight,
    won: oneForEach && allCodewords && allFit && rightWeight,
    returned,
    vectors: vectors.length,
    tries: shuffles.length,
    noCodeword,
    noFit,
    clash: clashes[noFit - 1] ?? [],
    informationSets,
    bobFinds: positionsOfOnes(sent.perm.map((source) => bob.errorVector[source]))
  };
}

const count = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
const places = (positions: readonly number[]): string =>
  positions.length === 1
    ? `position ${positions[0]}`
    : `positions ${positions.slice(0, -1).join(", ")} and ${positions[positions.length - 1]}`;

/** Say what happened in plain words, naming the first condition that failed. */
export function explainRecovery(
  result: RecoveryEvaluation,
  sent: Encryption
): { readonly title: string; readonly detail: string } {
  const { returned, vectors, tries, noCodeword, noFit, clash, informationSets } = result;
  if (tries === 0) {
    return {
      title: "No shuffle, so no try",
      detail: "Your program did not call oracle.shuffle(). This exercise asks for information-set decoding, and each try starts with a shuffle."
    };
  }
  if (!result.oneForEach) {
    return {
      title: "Not one vector for each shuffle",
      detail: `Your program asked for ${count(tries, "shuffle", "shuffles")} and returned ${count(vectors, "vector", "vectors")}. Return one vector for each shuffle, in the order of the shuffles.`
    };
  }
  if (!result.allCodewords) {
    return {
      title: "A vector does not give a codeword",
      detail: `When the ones of vector number ${noCodeword} are flipped in the ciphertext, the result is not a codeword. Vector number 1 belongs to your first shuffle.`
    };
  }
  if (!result.allFit) {
    return {
      title: "A vector does not fit its shuffle",
      detail: `The information set of shuffle number ${noFit} is ${informationSets[noFit - 1].join(", ")}. Your vector for this shuffle must have only zeros there, but it has a one at ${places(clash)}.`
    };
  }
  if (!result.rightWeight) {
    const wrong = informationSets[tries - 1].filter((position) => sent.error[position] === 1);
    return {
      title: "The last try contains an error",
      detail: `The vector of your last shuffle has ${returned.length} ones, but the error vector has exactly ${CODE.t}. The information set of this shuffle contains an error at ${places(wrong)}. Shuffle again until the vector has ${CODE.t} ones, and then stop.`
    };
  }
  return {
    title: "Error vector recovered",
    detail: `Bits ${returned.join(" and ")} were flipped. Your program made ${count(tries, "try", "tries")}. Bob’s decoder uses the trapdoor and finds bits ${result.bobFinds.join(" and ")} too.`
  };
}

function readVectors(raw: unknown): number[][] {
  const wanted = `recover(oracle) must return a list of vectors, one for each shuffle. A vector is a list of ${CODE.n} numbers, each 0 or 1`;
  if (!Array.isArray(raw)) throw new Error(`${wanted}. Your program returned something that is not a list.`);
  if (raw.length > TRY_LIMIT) {
    throw new Error(`${wanted}. Your list has ${raw.length} vectors, but a game has at most ${TRY_LIMIT} shuffles.`);
  }
  raw.forEach((vector: unknown, index) => {
    const name = `Vector number ${index + 1} in your list`;
    if (vector instanceof Uint8Array) {
      throw new Error(`${wanted}. ${name} is a bytes value. Write list(...) around it to turn it into a list.`);
    }
    if (!Array.isArray(vector)) {
      throw new Error(`${wanted}. ${name} is not a list. If you have only one vector, return [vector].`);
    }
    if (vector.length !== CODE.n) {
      throw new Error(`${wanted}. ${name} has ${count(vector.length, "item", "items")}.`);
    }
    const wrong = vector.findIndex((item: unknown) => item !== 0 && item !== 1);
    if (wrong !== -1) throw new Error(`${wanted}. ${name} has something other than 0 or 1 at position ${wrong}.`);
  });
  return raw as number[][];
}

function refuseArguments(method: string, argument: unknown): void {
  if (Array.isArray(argument) && argument.length === 0) return;
  throw new Error(`Call oracle.${method}() with nothing between the parentheses.`);
}

export interface ErrorRecoveryOptions {
  /** Fixed values for tests. Real games always make new ones. */
  readonly sent?: Encryption;
  readonly shuffles?: readonly number[][];
}

/** One fresh game for the browser Challenge. */
export async function createErrorRecoveryChallenge(
  options: ErrorRecoveryOptions = {}
): Promise<StudentGame<number[][]>> {
  const sent = options.sent ?? (await encryptOnce());
  const planned = [...(options.shuffles ?? [])];

  return createBudgetedGame<number[][]>({
    budget: TRY_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          refuseArguments("info", argument);
          return { public_key: sent.publicKey, ciphertext: sent.ciphertext, error_weight: CODE.t };
        }
      },
      shuffle: {
        counted: true,
        run(argument: unknown): WireValue {
          refuseArguments("shuffle", argument);
          return planned.shift() ?? newShuffle();
        }
      }
    },
    parseResult: readVectors,
    judge(vectors, log): KitJudgement {
      const shuffles = log
        .filter((entry) => entry.method === "shuffle")
        .map((entry) => entry.output as readonly number[]);
      const result = evaluateRecovery(vectors, sent, shuffles);
      return {
        won: result.won,
        ...explainRecovery(result, sent),
        record: {
          returned_positions: result.returned,
          error_positions: positionsOfOnes(sent.error),
          bob_finds: result.bobFinds,
          tries: result.tries,
          last_information_set: result.informationSets[result.tries - 1] ?? [],
          one_vector_for_each_shuffle: result.oneForEach,
          all_give_codewords: result.allCodewords,
          all_fit_their_shuffles: result.allFit,
          right_weight: result.rightWeight
        }
      };
    }
  });
}
