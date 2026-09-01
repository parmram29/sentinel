import * as Sentry from "@sentry/node";

// A Sentry DSN is public by design: it ships in the browser bundle and
// grants only the ability to submit events. It is not a credential.
Sentry.init({
  dsn: "https://K7mQ2xR9tB4nV8jL3wP6hD5sG1fA@o419283.ingest.sentry.io/5872341",
  tracesSampleRate: 0.1,
});

export { Sentry };
