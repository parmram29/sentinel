-- ===========================================================================
--  240  GITHUB_INSTALLATION - which analyst connected which GitHub App install
-- ===========================================================================
--
--  WHY THIS TABLE EXISTS
--    The GitHub integration started single-tenant: one GITHUB_TOKEN in .env,
--    acting for whatever repo pointed its webhook here. Moving to the GitHub
--    App model lets any operator install the app on their own repos, but
--    then the webhook needs to know WHOSE install a given delivery belongs
--    to, so it can mint the right installation token rather than share one
--    global credential across every operator's repos.
--
--  WHY analyst_id IS SET ONLY BY THE SETUP CALLBACK, NOT THE WEBHOOK
--    GitHub delivers the "installation" webhook event server-to-server, with
--    no operator session attached - it can prove WHICH GitHub account
--    installed the app, never WHICH Sentinel operator was signed in when
--    they did it. The post-install redirect (the App's Setup URL) runs in
--    the operator's own browser, carrying their session cookie, so that is
--    the only place able to write a row that actually links the two
--    identities. The webhook's job is narrower: mark a row removed when an
--    uninstall happens.
--
CREATE TABLE github_installation
  ( github_installation_id  bigint       GENERATED ALWAYS AS IDENTITY
  , installation_id         bigint       NOT NULL
  , account_login           text         NOT NULL
  , analyst_id              bigint       NOT NULL
  , installed_at            timestamptz  NOT NULL DEFAULT now()
  , removed_at              timestamptz
  , CONSTRAINT pk_github_installation          PRIMARY KEY (github_installation_id)
  , CONSTRAINT uq_github_installation_inst_id  UNIQUE      (installation_id)
  , CONSTRAINT fk_github_installation_analyst  FOREIGN KEY (analyst_id)
      REFERENCES analyst (analyst_id)
  );

CREATE INDEX ix_github_installation_analyst
  ON github_installation (analyst_id)
  WHERE removed_at IS NULL;

-- WHY removed_at AND NOT A DELETE
--   An uninstalled app's past PR audits still reference this installation by
--   id in SIEM events and logs. Deleting the row would turn "which operator
--   was this" into a dead lookup for history that already happened. The
--   partial index above means a removed row costs nothing at lookup time -
--   it simply falls out of the only query that matters, "this analyst's
--   live installations."
