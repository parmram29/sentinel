
export type Route = "app" | "privacy" | "admin" | "unknown";


export function routeFor(pathname: string): Route {
  const path = pathname.replace(/\/+$/, "").toLowerCase();

  if (path === "" || path === "/index.html") return "app";
  if (path === "/privacy") return "privacy";
  if (path === "/admin") return "admin";
  return "unknown";
}


export function navigate(path: string): void {
  window.history.pushState({}, "", path);
}
