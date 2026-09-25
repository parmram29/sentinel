

export interface Candidate<T> {
  item: T;
  
  cost: number;
  
  value: number;
}

export interface Allocation<T> {
  chosen: T[];
  skipped: T[];
  totalCost: number;
  totalValue: number;
}


export function allocate<T>(
  candidates: Array<Candidate<T>>,
  capacity: number,
  unit = 500,
): Allocation<T> {
  const empty: Allocation<T> = {
    chosen: [],
    skipped: candidates.map((c) => c.item),
    totalCost: 0,
    totalValue: 0,
  };

  if (capacity <= 0 || candidates.length === 0) return empty;

  
  const weight = candidates.map((c) => Math.max(1, Math.ceil(c.cost / unit)));
  const C = Math.floor(capacity / unit);

  if (C <= 0) return empty;

  const n = candidates.length;

  
  const best = new Float64Array(C + 1);

  
  
  
  const take: Uint8Array[] = Array.from({ length: n }, () => new Uint8Array(C + 1));

  for (let i = 0; i < n; i++) {
    const w = weight[i];
    const v = candidates[i].value;
    if (w > C) continue; 

    
    for (let c = C; c >= w; c--) {
      const withItem = best[c - w] + v;
      if (withItem > best[c]) {
        best[c] = withItem;
        take[i][c] = 1;
      }
    }
  }

  
  const chosenIndices: number[] = [];
  let c = C;
  for (let i = n - 1; i >= 0; i--) {
    if (take[i][c] === 1) {
      chosenIndices.push(i);
      c -= weight[i];
    }
  }

  const chosenSet = new Set(chosenIndices);

  return {
    
    
    chosen: candidates.filter((_, i) => chosenSet.has(i)).map((x) => x.item),
    skipped: candidates.filter((_, i) => !chosenSet.has(i)).map((x) => x.item),
    totalCost: candidates
      .filter((_, i) => chosenSet.has(i))
      .reduce((sum, x) => sum + x.cost, 0),
    totalValue: candidates
      .filter((_, i) => chosenSet.has(i))
      .reduce((sum, x) => sum + x.value, 0),
  };
}


export function allocateGreedy<T>(
  candidates: Array<Candidate<T>>,
  capacity: number,
): Allocation<T> {
  const ordered = [...candidates]
    .map((c, i) => ({ c, i }))
    .sort((a, b) => b.c.value / b.c.cost - a.c.value / a.c.cost);

  const chosen = new Set<number>();
  let used = 0;
  for (const { c, i } of ordered) {
    if (used + c.cost <= capacity) {
      chosen.add(i);
      used += c.cost;
    }
  }

  return {
    chosen: candidates.filter((_, i) => chosen.has(i)).map((x) => x.item),
    skipped: candidates.filter((_, i) => !chosen.has(i)).map((x) => x.item),
    totalCost: used,
    totalValue: candidates
      .filter((_, i) => chosen.has(i))
      .reduce((s, x) => s + x.value, 0),
  };
}

export interface FileSignals {
  path: string;
  
  bytes: number;
  
  deterministicHits?: number;
  
  inChangedCode?: boolean;
}


export function estimateValue(file: FileSignals): number {
  const path = file.path.toLowerCase();

  if (/(^|\/)(node_modules|vendor|dist|build|\.min\.)/.test(path)) return 0.05;
  if (/(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum)$/.test(path))
    return 0.1;

  
  let value = Math.sqrt(Math.max(1, file.bytes) / 1000);

  
  if (file.deterministicHits) value *= 1 + file.deterministicHits;

  if (file.inChangedCode) value *= 1.5;

  
  if (/(auth|login|session|token|crypt|password|secret|admin|payment)/.test(path))
    value *= 1.6;

  return value;
}


export function estimateCost(bytes: number): number {
  return Math.ceil(bytes / 4);
}


export function planAudit(
  files: FileSignals[],
  tokenBudget: number,
): Allocation<FileSignals> {
  return allocate(
    files.map((f) => ({
      item: f,
      cost: estimateCost(f.bytes),
      value: estimateValue(f),
    })),
    tokenBudget,
  );
}
