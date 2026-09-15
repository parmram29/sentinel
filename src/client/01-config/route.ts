/**
 * ===========================================================================
 *  C1.2  ROUTES - three of them, and no router
 * ===========================================================================
 *
 *  WHY THERE IS NO ROUTING LIBRARY
 *    This application has one screen. It gained two more - a privacy page and
 *    a not-found page - and neither is part of the workflow: you arrive at
 *    them from a link or a typo and you leave again.
 *
 *    react-router would add a dependency, a provider component, and a second
 *    place where the list of valid paths lives, to express what fits in the
 *    switch below. The rule this project applies to every dependency is
 *    whether it earns the cost of being there, and for three static paths it
 *    does not.
 *
 *    THE POINT AT WHICH THAT STOPS BEING TRUE is worth naming so nobody has
 *    to guess: a route that takes a parameter (an audit id in the URL), or
 *    one that needs history and a back button to work properly. Either of
 *    those is a router. Add it then, not before.
 *
 *  WHY UNKNOWN IS AN EXPLICIT ROUTE RATHER THAN A FALLBACK TO HOME
 *    The server serves index.html for every unrecognised path so that a hard
 *    refresh works (8.1). That is correct, and it meant a mistyped URL
 *    silently loaded the whole application as though the address had been
 *    right. Returning "unknown" here is what lets the interface say so.
 */
export type Route = "app" | "privacy" | "unknown";

/**
 * Resolve a pathname to one of the three screens.
 *
 * A trailing slash is not a different page, and neither is a difference in
 * case: somebody typing /Privacy has not made a mistake worth a 404.
 */
export function routeFor(pathname: string): Route {
  const path = pathname.replace(/\/+$/, "").toLowerCase();

  if (path === "" || path === "/index.html") return "app";
  if (path === "/privacy") return "privacy";
  return "unknown";
}

/**
 * Move to a path without a full page load.
 *
 * pushState updates the address bar and the history entry, so the browser
 * back button returns where it should. The caller re-renders; nothing here
 * knows about React.
 */
export function navigate(path: string): void {
  window.history.pushState({}, "", path);
}
