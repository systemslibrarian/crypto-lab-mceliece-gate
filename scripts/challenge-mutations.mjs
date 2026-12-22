/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = "src/challenge/error-recovery.ts";
export const testFile = "src/challenge/error-recovery.test.ts";

const contract = "pins the limits and the public values that a program receives";
const independent = "agrees with the independent computation of the code, the encryptions and the information sets";
const decisions = "gives every fixture answer the required decision";
const conditions = "needs one vector for each shuffle, codewords, zeros on the information sets and the right weight, each on its own";
const oneTry = "lets one try succeed for exactly 28 of the 120 error patterns";
const waiting = "does not let a full search win by waiting for a good shuffle";
const newGame = "makes a new public key, message, error vector and order every time";
const words = "names the first thing that went wrong in plain words";
const errors = "stops the game on a wrong return type, an argument or too many calls";
const record = "records the positions, the tries and each decision after the game";

const win = "won: oneForEach && allCodewords && allFit && rightWeight,";

export const mutations = [
  // The win conditions, each dropped or loosened on its own.
  { name: "the number of vectors is dropped from the win", owner: conditions,
    before: win, after: "won: allCodewords && allFit && rightWeight," },
  { name: "the codeword check is dropped from the win", owner: conditions,
    before: win, after: "won: oneForEach && allFit && rightWeight," },
  { name: "the information sets are dropped from the win", owner: conditions,
    before: win, after: "won: oneForEach && allCodewords && rightWeight," },
  { name: "the weight is dropped from the win", owner: conditions,
    before: win, after: "won: oneForEach && allCodewords && allFit," },
  { name: "a full search may wait for a good shuffle", owner: waiting,
    before: win, after: "won: allCodewords && rightWeight && (clashes[clashes.length - 1] ?? []).length === 0," },
  { name: "a program may win without any shuffle", owner: conditions,
    before: "shuffles.length > 0 && vectors.length === shuffles.length;",
    after: "vectors.length === shuffles.length || shuffles.length === 0;" },
  { name: "missing vectors are accepted", owner: conditions,
    before: "vectors.length === shuffles.length;", after: "vectors.length <= shuffles.length;" },
  { name: "extra vectors are accepted", owner: conditions,
    before: "vectors.length === shuffles.length;", after: "vectors.length >= shuffles.length;" },
  { name: "any weight up to two is enough", owner: conditions,
    before: "const rightWeight = returned.length === CODE.t;",
    after: "const rightWeight = returned.length <= CODE.t;" },
  { name: "the first vector decides about the weight", owner: conditions,
    before: "positionsOfOnes(vectors[vectors.length - 1] ?? []);", after: "positionsOfOnes(vectors[0] ?? []);" },
  { name: "part of the parity check is ignored", owner: decisions,
    before: ".every((bit) => bit === 0);",
    after: ".some((bit) => bit === 0);" },
  { name: "the ciphertext is checked without the returned bits", owner: conditions,
    before: "bit ^ vector[position]);", after: "bit);" },
  { name: "Bob's column order is ignored", owner: conditions,
    before: "own[source] = word[position];", after: "own[position] = word[position];" },
  { name: "only the last vector must give a codeword", owner: conditions,
    before: "vectors.findIndex((vector) => !givesCodeword(vector)) + 1;",
    after: "vectors.findIndex((vector, i) => i === vectors.length - 1 && !givesCodeword(vector)) + 1;" },
  { name: "only the last vector must fit its shuffle", owner: conditions,
    before: "clashes.findIndex((positions) => positions.length > 0) + 1;",
    after: "clashes.findIndex((positions, i) => i === clashes.length - 1 && positions.length > 0) + 1;" },
  { name: "one position with a one in the information set is allowed", owner: conditions,
    before: "clashes.findIndex((positions) => positions.length > 0) + 1;",
    after: "clashes.findIndex((positions) => positions.length > 1) + 1;" },
  { name: "every vector is compared with the first shuffle", owner: decisions,
    before: "(informationSets[i] ?? [])", after: "(informationSets[0] ?? [])" },

  // The information set.
  { name: "dependent columns are not skipped", owner: independent,
    before: "if (!pivot) continue;",
    after: "if (!pivot) { if (taken.length < 8) taken.push(position); continue; }" },
  { name: "the rows are not reduced", owner: independent,
    before: "row.map((bit, i) => bit ^ pivot[i])", after: "row" },
  { name: "the order of the positions is ignored", owner: independent,
    before: "for (const position of order) {",
    after: "for (const position of order.slice().sort((a, b) => a - b)) {" },

  // What each game makes new and hands out.
  { name: "every game has the same public key", owner: newGame,
    before: "const seed = crypto.getRandomValues(new Uint32Array(1))[0];", after: "const seed = 1;" },
  { name: "every game has the same error vector", owner: newGame,
    before: "return { publicKey: gPub, perm, error: sent.errorVector, ciphertext: sent.ciphertext };",
    after: "const error = sent.codeword.map((_, i) => (i < 2 ? 1 : 0)); return { publicKey: gPub, perm, error, ciphertext: sent.codeword.map((bit, i) => bit ^ error[i]) };" },
  { name: "every game has the same message", owner: newGame,
    before: "error: sent.errorVector, ciphertext: sent.ciphertext };",
    after: "error: sent.errorVector, ciphertext: sent.errorVector };" },
  { name: "every shuffle gives the same order", owner: newGame,
    before: ".sort((a, b) => keys[a] - keys[b]);", after: ".sort((a, b) => a - b);" },
  { name: "a shuffle leaves a position out", owner: newGame,
    before: "const keys = crypto.getRandomValues(new Uint32Array(CODE.n));",
    after: "const keys = crypto.getRandomValues(new Uint32Array(CODE.n - 1));" },
  { name: "the unscrambled generator is published", owner: contract,
    before: "public_key: sent.publicKey,", after: "public_key: CODE.generator," },
  { name: "the codeword is shown instead of the ciphertext", owner: contract,
    before: "ciphertext: sent.ciphertext, error_weight",
    after: "ciphertext: sent.ciphertext.map((bit, i) => bit ^ sent.error[i]), error_weight" },
  { name: "the stated error weight is wrong", owner: contract,
    before: "error_weight: CODE.t };", after: "error_weight: CODE.t + 1 };" },
  { name: "the error vector is given away", owner: contract,
    before: "error_weight: CODE.t };", after: "error_weight: CODE.t, error: sent.error };" },
  { name: "the planned orders of a test are ignored", owner: contract,
    before: "return planned.shift() ?? newShuffle();", after: "return newShuffle();" },

  // The limits and the arguments.
  { name: "more free calls than the page says", owner: contract,
    before: "export const INFO_LIMIT = 8;", after: "export const INFO_LIMIT = 9;" },
  { name: "more tries than the page says", owner: contract,
    before: "export const TRY_LIMIT = 64;", after: "export const TRY_LIMIT = 65;" },
  { name: "the limit on tries is not used", owner: errors,
    before: "budget: TRY_LIMIT,", after: "budget: 1_000," },
  { name: "the limit on info calls is not used", owner: errors,
    before: "publicLimit: INFO_LIMIT,", after: "publicLimit: 1_000," },
  { name: "info() uses up a try", owner: errors,
    before: "counted: false,", after: "counted: true," },
  { name: "shuffle() is free", owner: errors,
    before: "counted: true,", after: "counted: false," },
  { name: "info() accepts an argument", owner: errors,
    before: 'refuseArguments("info", argument);', after: "" },
  { name: "shuffle() accepts an argument", owner: errors,
    before: 'refuseArguments("shuffle", argument);', after: "" },
  { name: "a list with items counts as no argument", owner: errors,
    before: "if (Array.isArray(argument) && argument.length === 0) return;",
    after: "if (Array.isArray(argument)) return;" },

  // Reading the answer.
  { name: "text is read as a list", owner: errors,
    before: "if (!Array.isArray(raw)) throw", after: 'if (!Array.isArray(raw) && typeof raw !== "string") throw' },
  { name: "more vectors than shuffles are read", owner: errors,
    before: "if (raw.length > TRY_LIMIT) {", after: "if (raw.length > TRY_LIMIT + 1) {" },
  { name: "a list of 64 vectors is refused", owner: errors,
    before: "if (raw.length > TRY_LIMIT) {", after: "if (raw.length >= TRY_LIMIT) {" },
  { name: "bytes get no hint", owner: errors,
    before: "if (vector instanceof Uint8Array) {", after: "if (vector instanceof Uint16Array) {" },
  { name: "text is read as a vector", owner: errors,
    before: "if (!Array.isArray(vector)) {", after: 'if (!Array.isArray(vector) && typeof vector !== "string") {' },
  { name: "a long vector is accepted", owner: errors,
    before: "if (vector.length !== CODE.n) {", after: "if (vector.length < CODE.n) {" },
  { name: "a short vector is accepted", owner: errors,
    before: "if (vector.length !== CODE.n) {", after: "if (vector.length > CODE.n) {" },
  { name: "other values than 0 and 1 are accepted", owner: errors,
    before: "item !== 0 && item !== 1);", after: 'typeof item !== "number");' },
  { name: "True counts as 1", owner: errors,
    before: "item !== 0 && item !== 1);", after: "item !== 0 && item !== 1 && item !== true);" },

  // What the page says after a game.
  { name: "info calls are counted as tries", owner: record,
    before: '.filter((entry) => entry.method === "shuffle")', after: ".filter(() => true)" },
  { name: "Bob's result is shown in his own order", owner: decisions,
    before: "positionsOfOnes(sent.perm.map((source) => bob.errorVector[source]))",
    after: "positionsOfOnes(bob.errorVector)" },
  { name: "the wrong error position is named", owner: words,
    before: "sent.error[position] === 1);", after: "sent.error[position] === 0);" },
  { name: "the wrong information set is named", owner: words,
    before: "informationSets[noFit - 1].join(", after: "informationSets[tries - 1].join(" },
  { name: "the wrong vector is named", owner: words,
    before: "vector number ${noCodeword} are flipped", after: "vector number ${noCodeword - 1} are flipped" },
  { name: "a missing shuffle is not named", owner: words,
    before: "if (tries === 0) {", after: "if (tries < 0) {" },
  { name: "the record shows the first information set", owner: record,
    before: "result.informationSets[result.tries - 1] ?? [],", after: "result.informationSets[0] ?? []," },
  { name: "the record hides the error positions", owner: record,
    before: "error_positions: positionsOfOnes(sent.error),", after: "error_positions: result.returned," }
];
