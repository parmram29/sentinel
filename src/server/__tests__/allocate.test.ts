/**
 * Budget allocation (section L.6).
 *
 * HOW OPTIMALITY IS ESTABLISHED
 *   Not by asserting the answer for a few hand-picked inputs, which only
 *   proves the implementation agrees with whoever wrote the test. Instead:
 *
 *     1. against BRUTE FORCE over every subset, on inputs small enough to
 *        enumerate. Brute force is obviously correct and obviously too slow,
 *        which is exactly what a reference implementation should be.
 *     2. over hundreds of randomised cases, so the comparison is not made
 *        only where somebody thought to look.
 *
 *   The descending inner loop is a one-character difference from a program
 *   that solves the unbounded knapsack instead, takes items twice, and never
 *   throws. Randomised brute-force comparison is what catches that.
 */
import { describe, expect, it } from "vitest";
import {
  allocate,
  allocateGreedy,
  estimateCost,
  estimateValue,
  planAudit,
  type Candidate,
} from "../../lib/allocate.js";

/** Every subset. Correct by construction, exponential, and the reference. */
function bruteForce<T>(items: Array<Candidate<T>>, capacity: number) {
  let bestValue = 0;
  let bestCost = 0;

  for (let mask = 0; mask < 1 << items.length; mask++) {
    let cost = 0;
    let value = 0;
    for (let i = 0; i < items.length; i++) {
      if (mask & (1 << i)) {
        cost += items[i].cost;
        value += items[i].value;
      }
    }
    if (cost <= capacity && value > bestValue) {
      bestValue = value;
      bestCost = cost;
    }
  }
  return { bestValue, bestCost };
}

const c = (cost: number, value: number, label = `${cost}/${value}`): Candidate<string> => ({
  item: label,
  cost,
  value,
});

describe("L.6 the answer is optimal, not merely reasonable", () => {
  it("matches brute force on randomised inputs", () => {
    // Deterministic generator, so a failure is reproducible rather than a
    // flake that disappears on the next run.
    let seed = 987654321;
    const rand = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };

    for (let trial = 0; trial < 300; trial++) {
      const n = 1 + rand(9);
      const items = Array.from({ length: n }, () =>
        // Costs are multiples of the quantisation unit so the comparison is
        // exact. Rounding is tested separately below.
        c((1 + rand(8)) * 500, 1 + rand(20)),
      );
      const capacity = (1 + rand(20)) * 500;

      const dp = allocate(items, capacity, 500);
      const truth = bruteForce(items, capacity);

      expect(dp.totalValue, `trial ${trial}`).toBeCloseTo(truth.bestValue, 6);
      expect(dp.totalCost, `trial ${trial}`).toBeLessThanOrEqual(capacity);
    }
  });

  it("beats greedy on the case where greedy collapses", () => {
    // Capacity 100 units. Greedy takes A for its better ratio, then B no
    // longer fits, and stops at 2 out of an available 100.
    const items = [c(500, 2, "A"), c(50_000, 100, "B")];
    const capacity = 50_000;

    const greedy = allocateGreedy(items, capacity);
    const optimal = allocate(items, capacity, 500);

    expect(greedy.totalValue).toBe(2);
    expect(optimal.totalValue).toBe(100);
    expect(optimal.chosen).toEqual(["B"]);
  });

  it("never takes an item twice", () => {
    // The descending inner loop. Ascending would let best[c - w] already
    // include this item, silently solving the unbounded knapsack.
    const items = [c(1000, 10, "only")];
    const result = allocate(items, 10_000, 500);

    expect(result.chosen).toEqual(["only"]);
    expect(result.totalValue).toBe(10);
  });
});

describe("L.6 the constraint is never violated", () => {
  it("stays within capacity across randomised inputs", () => {
    let seed = 13579;
    const rand = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };

    for (let trial = 0; trial < 200; trial++) {
      const items = Array.from({ length: 1 + rand(12) }, () =>
        c(1 + rand(9000), 1 + rand(50)),
      );
      const capacity = rand(30_000);
      const result = allocate(items, capacity);

      expect(result.totalCost, `trial ${trial}`).toBeLessThanOrEqual(capacity);
    }
  });

  it("rounds cost up, so a plan never overruns", () => {
    // A 501-token file costs two units, not one. Rounding down would let the
    // plan claim something fits that does not, which is the only direction
    // that matters.
    const result = allocate([c(501, 10, "just over")], 500, 500);
    expect(result.chosen).toEqual([]);
  });

  it("takes nothing when the budget is spent", () => {
    expect(allocate([c(100, 5)], 0).chosen).toEqual([]);
    expect(allocate([c(100, 5)], -50).chosen).toEqual([]);
  });

  it("skips an item too large to ever fit", () => {
    const result = allocate([c(999_999, 1000, "huge"), c(500, 1, "tiny")], 1000, 500);
    expect(result.chosen).toEqual(["tiny"]);
  });

  it("copes with nothing to allocate", () => {
    const result = allocate<string>([], 10_000);
    expect(result.chosen).toEqual([]);
    expect(result.totalValue).toBe(0);
  });
});

describe("L.6 the output is usable", () => {
  it("accounts for every item exactly once", () => {
    const items = [c(1000, 5, "a"), c(2000, 8, "b"), c(3000, 2, "c")];
    const r = allocate(items, 3000, 500);
    expect([...r.chosen, ...r.skipped].sort()).toEqual(["a", "b", "c"]);
  });

  it("keeps the caller's order, so the plan reads against the diff", () => {
    const items = [c(500, 1, "first"), c(500, 1, "second"), c(500, 1, "third")];
    const r = allocate(items, 10_000, 500);
    expect(r.chosen).toEqual(["first", "second", "third"]);
  });
});

describe("L.6 the value heuristic, which is the weak part", () => {
  it("ranks a file with a confirmed finding above a plain one", () => {
    // The strongest signal available before spending anything: somebody was
    // already careless here, and carelessness clusters.
    const plain = estimateValue({ path: "src/util.ts", bytes: 4000 });
    const hit = estimateValue({
      path: "src/util.ts",
      bytes: 4000,
      deterministicHits: 1,
    });
    expect(hit).toBeGreaterThan(plain);
  });

  it("does not let one huge file dominate the plan", () => {
    // Sub-linear in size. A file twice as long holds more boilerplate, not
    // twice the vulnerabilities.
    const small = estimateValue({ path: "a.ts", bytes: 1_000 });
    const huge = estimateValue({ path: "b.ts", bytes: 100_000 });
    expect(huge / small).toBeLessThan(20);
  });

  it("all but ignores vendored and generated code", () => {
    // Nobody wrote it, so nobody will fix a finding in it.
    expect(estimateValue({ path: "node_modules/x/index.js", bytes: 50_000 })).toBeLessThan(0.2);
    expect(estimateValue({ path: "dist/bundle.min.js", bytes: 900_000 })).toBeLessThan(0.2);
    expect(estimateValue({ path: "package-lock.json", bytes: 200_000 })).toBeLessThan(0.2);
  });

  it("favours files where security decisions concentrate", () => {
    const auth = estimateValue({ path: "src/auth/session.ts", bytes: 4000 });
    const other = estimateValue({ path: "src/ui/colours.ts", bytes: 4000 });
    expect(auth).toBeGreaterThan(other);
  });

  it("is always positive, so nothing is unrankable", () => {
    for (const path of ["a.ts", "node_modules/x.js", "dist/y.js", ""]) {
      expect(estimateValue({ path, bytes: 1 })).toBeGreaterThan(0);
    }
  });
});

describe("L.6 planning a real pull request", () => {
  it("skips the vendored bundle and audits the small risky file", () => {
    // The situation the whole file exists for: arrival order would have
    // spent the budget on the bundle and never reached the config.
    const files = [
      { path: "dist/vendor.min.js", bytes: 400_000 },
      { path: "src/auth/config.ts", bytes: 1_600, deterministicHits: 1 },
      { path: "src/ui/button.tsx", bytes: 3_000 },
    ];

    const plan = planAudit(files, 2_000);
    const chosen = plan.chosen.map((f) => f.path);

    expect(chosen).toContain("src/auth/config.ts");
    expect(chosen).not.toContain("dist/vendor.min.js");
  });

  it("audits everything when the budget is ample", () => {
    const files = [
      { path: "a.ts", bytes: 1000 },
      { path: "b.ts", bytes: 1000 },
      { path: "c.ts", bytes: 1000 },
    ];
    expect(planAudit(files, 1_000_000).chosen).toHaveLength(3);
  });

  it("estimates cost at roughly four characters per token", () => {
    expect(estimateCost(4000)).toBe(1000);
    expect(estimateCost(1)).toBe(1);
  });
});
