import { addNativeKitNotice } from "./native-kit-notice";
import "crypto-lab-hidden-bit/experiments/style.css";
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace
} from "crypto-lab-hidden-bit/experiments";

import solution from "../python/solutions/information_set.py?raw";
import starter from "../python/starters/information_set.py?raw";
import { INFO_LIMIT, TRY_LIMIT, createErrorRecoveryChallenge } from "./challenge/error-recovery";

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = "async function attack() { return []; }";

const API_HINT =
  'def recover(oracle) -> list[list[int]]. oracle.info() returns a dictionary with "public_key" (8 lists of 16 bits), "ciphertext" (a list of 16 bits) and "error_weight" (the number 2). oracle.shuffle() is one try: it returns the positions 0 to 15 in a new random order. Both calls take nothing between the parentheses.';

/** Replaces the line of the shared quick reference that says "recover returns bytes". */
const QUICK_REFERENCE =
  "Your entry point is <code>recover(oracle)</code>. It returns a list with one vector for each shuffle. A vector is a list of 16 numbers, each 0 or 1. For example, <code>[0] * 16</code> is a vector of sixteen zeros. To add two bits, use XOR: <code>x ^ y</code>.";

export const informationSetDecoding: StudentExercise<number[][]> = {
  id: "information-set",
  label: "Find the error vector by information-set decoding",
  description:
    "Two of the sixteen ciphertext bits were flipped, but most were not. If you guess eight suitable positions that were not flipped, they tell you the other eight.",
  inputHint:
    "Return a list with one vector for each shuffle, in the order of the shuffles. A vector is a list of 16 numbers, each 0 or 1. Item 0 of a vector stands for position 0. The last vector is your error vector: it has a 1 at each flipped position.",
  apiHint: API_HINT,
  metric: {
    kind: "recovery",
    explanation:
      "Success is the share of fresh games you won. A game counts as won only when you return the right vector for each shuffle and the last one is the error vector. The result is about this toy code with 16 positions. It says nothing about the security of the submitted Classic McEliece sizes."
  },
  card: {
    construction:
      "Bob publishes the public generator G_pub = S · G · P, a scrambled matrix as in Panel 1: 8 rows of 16 bits. Alice adds some of these rows, which gives a codeword. Then she flips exactly 2 bits. So the error vector e has weight 2, which means that it has two ones. The result is the ciphertext C = m · G_pub ⊕ e.",
    game:
      "The information set of a shuffle is eight positions. Read the order from left to right and take a position when its column in the public key is independent of the columns you took before, which means that it is not the sum of some of them. Eight such positions fix one codeword completely. Each shuffle has exactly one vector: it has only zeros on the information set, and flipping its ones in the ciphertext gives a codeword. Shuffle again until this vector is the error vector e, and then stop.",
    budget: `One call of oracle.shuffle() is one try, and you have up to ${TRY_LIMIT} tries per game. Reading oracle.info() is free, up to ${INFO_LIMIT} times. You return your list of vectors once, at the end of the game.`,
    predict:
      "Before you run anything, work out how often eight chosen positions out of sixteen miss both errors. How many tries will your program need on average?",
    notes: [
      "This code is so small that a full search is quick too: there are only 120 ways to choose two positions, and only 256 messages. A full search finds the error vector, but not the vectors of the tries that failed. That is why you return a vector for each shuffle. With a full search alone, you win only when the information set of your first shuffle already misses both errors.",
      "Information-set decoding needs about 4.3 tries here on average. For mceliece348864, the smallest submitted size in Panel 2, the same simple method needs about 2^143 tries. Better versions of the method need fewer, but real parameters stay far outside what this exercise can do."
    ],
    links: [
      {
        href: "https://doi.org/10.1109/TIT.1962.1057777",
        label: "Prange, “The use of information sets in decoding cyclic codes” (1962)"
      },
      {
        href: "https://ipnpr.jpl.nasa.gov/progress_report/42-44/44N.PDF",
        label: "McEliece, “A Public-Key Cryptosystem Based on Algebraic Coding Theory” (1978)"
      }
    ]
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: "Trust eight positions, then check the weight",
    prediction:
      "Every fresh game is won: 100% success. One try works in 7 of 30 cases, about 23%, so the program needs about 4.3 tries on average.",
    explanation:
      "For each shuffle, the program finds the one codeword that equals the ciphertext on the information set. The vector shows where this codeword and the ciphertext differ. If none of the eight bits was flipped, this is the codeword that Alice sent, and the vector is the error vector. If at least one of them was flipped, the program gets a different codeword. Two codewords of this code differ in at least 5 positions, so a wrong try gives a vector with at least 3 ones. That is why the weight tells the program when to stop. You could also find each codeword by testing all 256 messages, but adding rows works for long codes too. Bob needs no guessing, because his trapdoor lets him decode directly. Longer codes with more errors make this attack far too slow: at 3,488 positions and 64 errors, a random information set almost always contains an error."
  },
  createGame: () => createErrorRecoveryChallenge()
};

export function mountMcElieceChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add("student-workspace");
  return mountStudentWorkspace(panel, {
    exercises: [informationSetDecoding],
    kind: "Recover",
    level: "Advanced",
    heading: "Challenge",
    kicker: "STUDENT-WRITTEN PYTHON",
    goal: "Find the two flipped bits of a toy McEliece ciphertext without Bob’s trapdoor.",
    intro:
      "In Panel 3 the attacker tries the small error patterns one by one. Now you write an attack in Python that needs far fewer tries, and you measure it. Your program receives the scrambled public key and one ciphertext, just as an eavesdropper would. It guesses which positions were not flipped, works out the rest, and tries again until the answer fits. This method is called information-set decoding.",
    rules:
      "Every game makes a new public key, a new message and a new error vector for the 16-position code of this page. You win a game when all four of these are true. You return one vector for each shuffle, and you make at least one shuffle. For each vector, flipping its ones in the ciphertext gives a codeword. Each vector has only zeros on the information set of its shuffle (the card below explains this set). The last vector has exactly two ones. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.",
    runtimeHint:
      "Every game starts your program again from the beginning, with new values. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.",
    traceHint:
      "This shows the calls of the last game and what your program received. After a win, the result above names the flipped bits and the number of tries.",
    languages: ["python"],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Count the ways to choose two positions out of sixteen, and the ways that miss a fixed set of eight. Write down the chance that one try works.",
        "Run the starter without changing it. Explain why it never wins.",
        "Write a program that makes one shuffle and returns its vector, without checking the weight. Compare your measured success with your chance from step 1.",
        "Add the weight check and shuffle again until the vector has two ones. Use “Step one” several times, or the Python kit, and write down the number of tries of each game. Compare the average with 30 / 7.",
        "Explain why the same method does not work for a code with 3,488 positions and 64 errors."
      ],
      handIn: "Hand in your final program, the exported result, your list of tries and your answer to the last step."
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: "mceliece-gate-python-kit.zip", label: "Download the Python kit" },
    exportFilename: "mceliece-gate-challenge.json",
    onMount: (mounted) => {
      addNativeKitNotice(mounted);
      // The shared quick reference says that recover returns bytes. In this lab it returns a list of vectors.
      for (const item of mounted.querySelectorAll("#student-python-reference li")) {
        const text = item.textContent ?? "";
        if (text.includes("serialized bytes")) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes("byte format on the card")) item.remove();
      }
    }
  });
}
