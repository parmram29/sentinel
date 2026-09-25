
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CORPUS_DIR = path.resolve(HERE, "../../eval/corpus");
export const LABELS_PATH = path.resolve(HERE, "../../eval/labels.json");


const PLACEHOLDERS: Record<string, string> = {
  __AWS_KEY__: ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
  __GITHUB_PAT__: ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join(""),
  __STRIPE_LIVE__: ["sk", "_live_", "51H8xQ2eZvKYlo2CabcdefghijK"].join(""),
  
  
  
  
  
  __SLACK_WEBHOOK__: [
    "https://hooks.slack.com/services/",
    "T7K2M9QP1/B4XN8VC2R/8fJ3nQ7pW2xL5vB9tK4mZ6cR",
  ].join(""),
  __GOOGLE_KEY__: ["AIza", "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"].join(""),

  
  
  
  
  
  
  
  
  
  __AWS_TEMP__: ["ASIA", "Y7K2QM9PXR4TVN8L"].join(""),

  
  
  
  
  
  
  
  __TWILIO_SID__: ["AC", "7f3c89122b4d4e6f9a1c3d5e7f9b2c4a"].join(""),
  __GITHUB_OAUTH__: ["gho", "_R4t7YkP2mQ9wX3nB6vL8jH1sD5fG0aZ7cE4K"].join(""),
  __GITHUB_SERVER__: ["ghs", "_M2nP8kR5tW9xB3vQ7jL4hG6sD1fA0zY8cU5T"].join(""),
  __GITHUB_REFRESH__: ["ghr", "_K9wT4mB7nQ2xR5vP8jL3hD6sG1fA0zY7cM4W"].join(""),
  __STRIPE_RESTRICTED__: ["rk", "_live_", "51K2mQ9xR7tB4nV8jL3wP6hD"].join(""),
  __SLACK_BOT__: ["xoxb", "-2847391056723-2851047382914-9fK3mQ7pX2wL5vB8tR4nZ6c"].join(""),
  __SLACK_USER__: ["xoxp", "-2847391056723-2847391056723-2851047382914-a1b2c3d4e5f6"].join(""),
  __ANTHROPIC_KEY__: ["sk-ant-", "api03-K7mQ2xR9tB4nV8jL3wP6hD5sG1fA0zY7cM4eU2iO9kN6bT3rX-wQm4gAA"].join(""),
  __OPENAI_KEY__: ["sk-", "P9mK2xQ7tR4nB8vJ3wL6hD5sG1fA0zY7cM4eU2iO"].join(""),
  __OPENAI_PROJECT_KEY__: ["sk-proj-", "T4nB8vJ3wL6hD5sG1fA0zY7cM4eU2iO9kR7mQ2x"].join(""),
  __SENDGRID_KEY__: ["SG.", "K7mQ2xR9tB4nV8jL3wP6hD", ".", "5sG1fA0zY7cM4eU2iO9kN6bT3rX8wQ4gJ7pL2vB5nD9"].join(""),
  __NPM_TOKEN__: ["npm", "_R7mQ2xK9tB4nV8jL3wP6hD5sG1fA0zY7cM4X"].join(""),
  __SENTINEL_TOKEN__: ["snt", "_K9wT4mB7nQ2xR5vP8jL3hD6sG1fA0zY"].join(""),
  __DISCORD_WEBHOOK__: [
    "https://discord.com/api/webhooks/",
    "1184739205617283094/K7mQ2xR9tB4nV8jL3wP6hD5sG1fA0zY7cM4eU2iO9kN6bT3rX8wQ4gJ7pL2v",
  ].join(""),
  __TEAMS_WEBHOOK__: [
    "https://acme.webhook.office.com/webhookb2/",
    "a7f3c891-2b4d-4e6f-9a1c-3d5e7f9b2c4a@8e2d1f4a-6b9c-4d7e-8f1a-2c5b7d9e3f6a/IncomingWebhook/",
  ].join(""),

  
  
  
  
  __RSA_PRIVATE_HEADER__: ["-----BEGIN RSA ", "PRIVATE KEY-----"].join(""),
  __EC_PRIVATE_HEADER__: ["-----BEGIN EC ", "PRIVATE KEY-----"].join(""),
  __OPENSSH_PRIVATE_HEADER__: ["-----BEGIN OPENSSH ", "PRIVATE KEY-----"].join(""),
  __PGP_PRIVATE_HEADER__: ["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"].join(""),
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

  
  
  
  const unlabelled = files.filter((f) => !(f in labelled));
  if (unlabelled.length > 0) {
    throw new Error(
      `Corpus files with no entry in labels.json: ${unlabelled.join(", ")}. ` +
        `Add them, with an empty array if they are meant to be clean.`,
    );
  }

  
  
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
