/**
 * Route resolution (C1.2).
 *
 * WHY THIS IS WORTH TESTING AT ALL, GIVEN IT IS A SWITCH
 *   Because the failure it prevents is silent. The server serves index.html
 *   for every unrecognised path, so before this existed a typo in the address
 *   bar loaded the full application looking completely normal. A regression
 *   here would restore exactly that, and no error anywhere would say so.
 */
import { describe, expect, it } from "vitest";
import { routeFor } from "../01-config/route.js";

describe("C1.2 route resolution", () => {
  it("sends the root to the application", () => {
    expect(routeFor("/")).toBe("app");
    expect(routeFor("")).toBe("app");
    // A hard refresh in some setups lands here rather than on "/".
    expect(routeFor("/index.html")).toBe("app");
  });

  it("finds the privacy page", () => {
    expect(routeFor("/privacy")).toBe("privacy");
  });

  it("finds the admin overview", () => {
    // Gated to operators by App.tsx, not by this function - routeFor only
    // resolves the path, same as /privacy.
    expect(routeFor("/admin")).toBe("admin");
  });

  it("finds the tenant account screen", () => {
    // Gated to "sign in first" by the screen itself, not by this function -
    // same reasoning as /admin above.
    expect(routeFor("/account")).toBe("account");
  });

  it("forgives a trailing slash and a capital letter", () => {
    // Somebody typing /Privacy/ has not made a mistake worth a 404, and a
    // link with a trailing slash is the same page by every convention the
    // web has.
    expect(routeFor("/privacy/")).toBe("privacy");
    expect(routeFor("/Privacy")).toBe("privacy");
    expect(routeFor("/PRIVACY/")).toBe("privacy");
    expect(routeFor("/Admin/")).toBe("admin");
    expect(routeFor("/Account/")).toBe("account");
  });

  it("calls everything else unknown", () => {
    expect(routeFor("/dashbord")).toBe("unknown");
    expect(routeFor("/administrator")).toBe("unknown");
    expect(routeFor("/privacy-policy")).toBe("unknown");
    expect(routeFor("/a/b/c")).toBe("unknown");
  });

  it("does not treat a path that merely contains a route as that route", () => {
    // The bug a naive `includes` check would introduce.
    expect(routeFor("/not/privacy/really")).toBe("unknown");
  });
});
