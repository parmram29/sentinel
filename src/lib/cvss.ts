


export type CvssSeverity = "None" | "Low" | "Medium" | "High" | "Critical";

export interface CvssScore {
  
  score: number;
  severity: CvssSeverity;
  
  version: string | null;
  vector: string;
}


const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };


function roundUp(value: number): number {
  const scaled = Math.round(value * 100000);
  if (scaled % 10000 === 0) return scaled / 100000;
  return (Math.floor(scaled / 10000) + 1) / 10;
}


export function severityOfScore(score: number): CvssSeverity {
  if (score <= 0) return "None";
  if (score < 4) return "Low";
  if (score < 7) return "Medium";
  if (score < 9) return "High";
  return "Critical";
}


function metricsOf(vector: string): {
  metrics: Record<string, string>;
  version: string | null;
} {
  const metrics: Record<string, string> = {};
  let version: string | null = null;

  for (const part of vector.trim().split("/")) {
    const [key, value] = part.split(":");
    if (!key || !value) continue;
    if (key.toUpperCase() === "CVSS") {
      version = value;
      continue;
    }
    metrics[key.toUpperCase()] = value.toUpperCase();
  }

  return { metrics, version };
}


export function scoreVector(vector: string | null | undefined): CvssScore | null {
  if (!vector) return null;

  const { metrics, version } = metricsOf(vector);

  
  
  if (version && !version.startsWith("3")) return null;

  const scope = metrics.S;
  if (scope !== "U" && scope !== "C") return null;

  const av = AV[metrics.AV];
  const ac = AC[metrics.AC];
  const pr = (scope === "C" ? PR_CHANGED : PR_UNCHANGED)[metrics.PR];
  const ui = UI[metrics.UI];
  const c = CIA[metrics.C];
  const i = CIA[metrics.I];
  const a = CIA[metrics.A];

  if ([av, ac, pr, ui, c, i, a].some((m) => m === undefined)) return null;

  
  
  
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const exploitability = 8.22 * av * ac * pr * ui;

  
  
  const score =
    impact <= 0
      ? 0
      : roundUp(
          Math.min(scope === "U" ? impact + exploitability : 1.08 * (impact + exploitability), 10),
        );

  return { score, severity: severityOfScore(score), version, vector: vector.trim() };
}


export function reportSeverity(severity: CvssSeverity): string {
  switch (severity) {
    case "Critical":
      return "Critical";
    case "High":
      return "High";
    case "Medium":
      return "Medium";
    case "Low":
      return "Low";
    default:
      
      
      
      return "Informational";
  }
}
