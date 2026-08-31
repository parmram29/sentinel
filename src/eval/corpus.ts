/**
 * ===========================================================================
 *  EVAL 1  THE CORPUS - loading the ground truth
 * ===========================================================================
 *
 *  WHY THE CREDENTIALS ARE NOT IN THE FILES
 *    The corpus needs files that contain real-shaped credentials, because a
 *    detector that only works on made-up shapes is not a detector. But a
 *    repository must not contain anything shaped like a credential:
 *
 *      - GitHub push protection rejects the commit, correctly. It already
 *        did once, on the Slack and Stripe fixtures in secret.test.ts.
 *      - The override link GitHub offers is one click whether the string is
 *        fake or real, and taking it is the habit that eventually lets a
 *        real key through.
 *      - Anyone else's scanner pointed at this repository would light up on
 *        it, which is an unkind thing to do to a security tool's users.
 *
 *    So the corpus files hold PLACEHOLDERS, and this module substitutes the
 *    real shapes at load time. What reaches the detector is byte-identical
 *    to a file with a committed key in it. What is stored in git contains no
 *    credential at all.
 *
 *    Substitution preserves line numbers exactly - a placeholder is replaced
 *    in place, on its own line - so the labels stay correct.
 */
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CORPUS_DIR = path.resolve(HERE, "../../eval/corpus");
export const LABELS_PATH = path.resolve(HERE, "../../eval/labels.json");

/**
 * Structurally valid, never issued to anyone.
 *
 * Assembled from parts for the same reason as the fixtures in
 * secret.test.ts: no literal credential exists in any source file, including
 * this one.
 */
const PLACEHOLDERS: Record<string, string> = {
  __AWS_KEY__: ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
  __GITHUB_PAT__: ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join(""),
  __STRIPE_LIVE__: ["sk", "_live_", "51H8xQ2eZvKYlo2CabcdefghijK"].join(""),
  // NOT a run of X's. The first version of this fixture used
  // .../XXXXXXXXXXXXXXXXXXXXXXXX, and the evaluation scored it a MISS -
  // correctly, because the scanner's placeholder rule suppresses runs of X
  // and a real webhook token is random. An unrealistic fixture measures the
  // fixture rather than the detector.
  __SLACK_WEBHOOK__: [
    "https://hooks.slack.com/services/",
    "T7K2M9QP1/B4XN8VC2R/8fJ3nQ7pW2xL5vB9tK4mZ6cR",
  ].join(""),
  __GOOGLE_KEY__: ["AIza", "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"].join(""),
};

export interface Label {
  cwe: string;
  line: number;
  detector: "model" | "secret" | "dependency";
  note: string;
}

export interface Case {
  name: string;
  source: string;
  labels: Label[];
  /** True when the file is expected to produce nothing at all. */
  clean: boolean;
}

function substitute(source: string): string {
  let out = source;
  for (const [token, value] of Object.entries(PLACEHOLDERS)) {
    out = out.split(token).join(value);
  }
  return out;
}

export async function loadCorpus(): Promise<Case[]> {
  const raw = JSON.parse(await readFile(LABELS_PATH, "utf8"));
  const labelled: Record<string, Label[]> = raw.cases;

  const files = (await readdir(CORPUS_DIR)).sort();

  // A corpus file with no entry in labels.json would be scored as clean by
  // accident, which silently inflates the false-positive count on a file
  // nobody meant to be clean. Refuse instead.
  const unlabelled = files.filter((f) => !(f in labelled));
  if (unlabelled.length > 0) {
    throw new Error(
      `Corpus files with no entry in labels.json: ${unlabelled.join(", ")}. ` +
        `Add them, with an empty array if they are meant to be clean.`,
    );
  }

  // And the reverse: a label naming a file that does not exist means a case
  // silently stopped being measured.
  const missing = Object.keys(labelled).filter((n) => !files.includes(n));
  if (missing.length > 0) {
    throw new Error(
      `labels.json names files that are not in the corpus: ${missing.join(", ")}.`,
    );
  }

  return Promise.all(
    files.map(async (name) => {
      const source = substitute(await readFile(path.join(CORPUS_DIR, name), "utf8"));
      const labels = labelled[name];
      return { name, source, labels, clean: labels.length === 0 };
    }),
  );
}
