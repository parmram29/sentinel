/**
 * Rate limiter - the operator exemption (4.3).
 *
 * WHY THIS CASE
 *   The audit rate limit is an ANONYMOUS abuse guard, but it was applied before
 *   we knew who was calling, so an operator running "Audit all" hit "Stopped
 *   after 10 files" on their own tool. The fix lets an authenticated operator
 *   past the count (their spend is bounded by the budget, not a request count).
 *   These cases pin both halves: a non-operator is still limited, and an
 *   operator with skipOperators is not - however many requests they make.
 *
 *   operatorStatus is mocked so the test needs no session or database, and
 *   DATABASE_URL is cleared so the limiter takes the synchronous in-memory path.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../05-auth/access.js", () => ({ operatorStatus: vi.fn() }));
vi.mock("../03-security/reputation.js", () => ({ strike: vi.fn() }));

const savedDb = process.env.DATABASE_URL;

beforeEach(() => {
  delete process.env.DATABASE_URL;
  vi.resetModules();
});
afterEach(() => {
  if (savedDb === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = savedDb;
});

interface FakeRes {
  statusCode: number;
  status(code: number): FakeRes;
  json(): FakeRes;
  setHeader(): void;
}

function fakeReq(ip: string) {
  return { ip, headers: {}, path: "/api/audit", baseUrl: "" } as never;
}
function fakeRes(): FakeRes {
  const res: FakeRes = {
    statusCode: 200,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json() {
      return this;
    },
    setHeader() {},
  };
  return res;
}

/** Drive `count` requests through the limiter; return how many called next(). */
async function drive(
  limiter: (req: never, res: never, next: () => void) => Promise<void>,
  ip: string,
  count: number,
): Promise<number> {
  let passed = 0;
  for (let i = 0; i < count; i++) {
    const res = fakeRes();
    await limiter(fakeReq(ip), res as never, () => {
      passed++;
    });
  }
  return passed;
}

describe("4.3 rate limiter: operator exemption", () => {
  it("limits a non-operator to the configured max", async () => {
    const { operatorStatus } = await import("../05-auth/access.js");
    (operatorStatus as ReturnType<typeof vi.fn>).mockResolvedValue(false);
    const { rateLimit } = await import("../04-http/rate-limit.js");

    const limiter = rateLimit(3, 60_000, { skipOperators: true });
    const passed = await drive(limiter as never, "9.9.9.1", 5);
    expect(passed).toBe(3); // 3 through, 4th and 5th refused
  });

  it("never limits an operator when skipOperators is set", async () => {
    const { operatorStatus } = await import("../05-auth/access.js");
    (operatorStatus as ReturnType<typeof vi.fn>).mockResolvedValue(true);
    const { rateLimit } = await import("../04-http/rate-limit.js");

    const limiter = rateLimit(3, 60_000, { skipOperators: true });
    const passed = await drive(limiter as never, "9.9.9.2", 20);
    expect(passed).toBe(20); // all pass, count ignored
  });

  it("still limits even an operator when skipOperators is NOT set", async () => {
    const { operatorStatus } = await import("../05-auth/access.js");
    (operatorStatus as ReturnType<typeof vi.fn>).mockResolvedValue(true);
    const { rateLimit } = await import("../04-http/rate-limit.js");

    const limiter = rateLimit(3, 60_000); // no exemption
    const passed = await drive(limiter as never, "9.9.9.3", 5);
    expect(passed).toBe(3);
  });
});
