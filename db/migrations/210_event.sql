-- ===========================================================================
--  210  EVENT - the canonical log record, and the bridge from scanner to SIEM
-- ===========================================================================
--
--  WHAT THIS BEGINS
--    Every table before this one describes a point-in-time audit: code
--    arrives, four detectors look at it, a report is stored. That is a
--    scanner. A SIEM is the other shape: a continuous stream of events from
--    many sources, correlated across time. This table is the first row of
--    that stream, and docs/SIEM-ESCALATION.md is the external review that
--    argued the whole escalation starts exactly here - "everything else
--    depends on data flowing in continuously rather than one audit at a
--    time".
--
--  WHY A CANONICAL SCHEMA, AND WHY NOT INVENT ONE
--    Fifty log sources have fifty shapes. A firewall deny, a Windows logon, a
--    cloud API call and an nginx line share almost no fields, and the whole
--    value of a SIEM is asking one question across all of them. So they are
--    normalised into ONE row shape on the way in.
--
--    The shape is taken from OCSF (Open Cybersecurity Schema Framework), the
--    industry's answer to this exact problem, rather than from a format
--    invented here. The report's Part 5 makes the case plainly: adopt the
--    standard so a parser written for OCSF elsewhere maps onto this, and so
--    "which technique does this cover" is answerable against a shared
--    vocabulary. This is the same instinct that made findings carry a CWE
--    (190) rather than a private section number.
--
--    Only the fields that earn a column get one. The columns below are the
--    ones every query filters or groups by - time, source, actor, target,
--    action, outcome, severity. Everything else the source sent is kept
--    verbatim in `raw`, so nothing is lost and a parser improved later can
--    backfill from it.
--
--  WHY POSTGRESQL AND NOT CLICKHOUSE OR OPENSEARCH
--    The review is right that a production SIEM's hot data lives in a search
--    engine or column store for query speed at ingestion rates of millions of
--    events per second. It is also right that "your single-host PostgreSQL
--    design is appropriate for the current tool". This is the current tool.
--    The schema here is deliberately one a column store could later mirror -
--    a wide, flat, append-mostly table keyed by time - so the storage engine
--    can change without the event shape changing. Choosing the engine you can
--    run on the hardware you have, and naming the one you would move to, is
--    the same judgement docs/HERMES.md made about the local model.
--
--  APPEND-MOSTLY, AND NEVER EDITED
--    An event is a record of something that happened. It is not updated after
--    the fact - a correction is a new event, not a rewrite of the old one, so
--    the log cannot be quietly altered. There is no updated_at column on
--    purpose.
--
--  EDIT THIS FILE WHEN
--    - a field genuinely earns promotion from `raw` to a column because
--      queries filter on it constantly (measure first; `raw` is not a
--      failure, it is the default)
--    - a new event class or activity is recognised (widen the CHECKs, and
--      read why they are narrow before doing so)

CREATE TABLE event
  ( event_id        bigint         GENERATED ALWAYS AS IDENTITY
  , public_ref      uuid           NOT NULL DEFAULT gen_random_uuid()

  -- TENANT. A SIEM is the feature multi-tenancy exists for: two customers'
  -- log streams must never be one query away from each other. The column is
  -- here from the start so the query patterns and indexes are built for it,
  -- but there is no FOREIGN KEY yet - multi-tenancy is designed and not built
  -- (the report's Domain 7), so a real `tenant` table and its reference are a
  -- later migration. NULL is the single-tenant install, which is every
  -- install today. Adding the FK later constrains nothing retroactively,
  -- because every existing row is NULL.
  , tenant_id       bigint

  -- WHEN IT HAPPENED, versus WHEN WE HEARD ABOUT IT. Both, always, because
  -- they differ and the difference matters. A device buffers for an hour and
  -- ships late; correlation must use occurred_at, but detecting that a source
  -- has gone silent needs received_at. Conflating them hides both problems.
  , occurred_at     timestamptz    NOT NULL
  , received_at     timestamptz    NOT NULL DEFAULT now()

  -- WHERE IT CAME FROM. source_type is the kind of producer (the parser that
  -- understood it); source_name is the specific instance (this firewall, that
  -- host). Both text rather than a foreign key: a SIEM must accept an event
  -- from a source nobody pre-registered, or it drops exactly the log that
  -- mattered during an incident.
  , source_type     text           NOT NULL
  , source_name     text           NOT NULL

  -- THE OCSF SPINE. class is the broad category, activity the specific verb.
  -- Kept as a small controlled vocabulary rather than free text so that
  -- "show me every authentication failure across every source" is one
  -- predicate rather than a guess at how each source phrased it.
  , class           text           NOT NULL
  , activity        text           NOT NULL

  -- WHO did it, and TO WHAT. Nullable because not every event has both - a
  -- service restart has no actor. When present these are what entity pivoting
  -- (the investigation feature the review's Domain 3 asks for) will join on,
  -- which is why they are columns and not buried in raw.
  , actor           text
  , target          text
  , src_ip          inet
  , dst_ip          inet

  -- HOW IT TURNED OUT, and HOW BAD. outcome is the source's own verdict;
  -- severity is normalised to the same five-step scale the rest of Sentinel
  -- ranks on (gravity_order in 100), so an event and a finding can sit in one
  -- ordering. gravity_order 0..4, CRITICAL..INFO, exactly as weakness uses.
  , outcome         text
  , severity        smallint       NOT NULL DEFAULT 4

  -- A short human line, for a list view that must not have to parse raw.
  , message         text

  -- EVERYTHING THE SOURCE SENT. The promoted columns are a view onto this;
  -- this is the record of authority. A parser that learns to extract a new
  -- field can backfill a column from raw without the event having been lost.
  , raw             jsonb          NOT NULL DEFAULT '{}'::jsonb

  , CONSTRAINT pk_event         PRIMARY KEY (event_id)
  , CONSTRAINT uq_event_ref     UNIQUE      (public_ref)

  -- THE OCSF CLASSES SENTINEL UNDERSTANDS TODAY. Narrow on purpose: an
  -- unrecognised class is a parser that has not been written, and storing it
  -- as some catch-all would make "authentication" mean whatever each parser
  -- guessed. Widen this deliberately, alongside the parser that produces the
  -- new class, exactly as ck_step_stage (200) names stages before they ship.
  , CONSTRAINT ck_event_class
      CHECK (class IN ( 'authentication'   -- logon, logoff, failed logon
                      , 'network'          -- connection, firewall allow/deny
                      , 'process'          -- process start/stop, command run
                      , 'file'             -- file create/read/write/delete
                      , 'account'          -- account created, role changed
                      , 'audit'            -- config change, policy change
                      , 'application'      -- app-level event, generic
                      ))

  -- Severity shares the finding scale so events and findings rank together.
  , CONSTRAINT ck_event_severity CHECK (severity BETWEEN 0 AND 4)

  -- occurred_at cannot be meaningfully after we received it by more than a
  -- little clock skew. A source claiming an event from next week is either
  -- misconfigured or lying, and either way it must not sort to the top of a
  -- timeline. Ten minutes of tolerance absorbs real clock drift.
  , CONSTRAINT ck_event_not_future
      CHECK (occurred_at <= received_at + interval '10 minutes')
  );

-- THE INDEXES ARE THE QUERIES THIS TABLE EXISTS TO SERVE.
--
--   A SIEM is read far more than written, and always along the same axes:
--   a time range, narrowed by source or actor or address. Each index below
--   is one of those access patterns, and none is speculative.

-- The spine of every query: recent events first, within a tenant.
CREATE INDEX ix_event_time
    ON event (tenant_id, occurred_at DESC);

-- "Every authentication failure in the last hour", the canonical correlation
-- input. A partial index keyed by class keeps it small.
CREATE INDEX ix_event_class_time
    ON event (class, activity, occurred_at DESC);

-- Entity pivoting (Domain 3): from an address to everything it touched.
CREATE INDEX ix_event_src_ip
    ON event (src_ip, occurred_at DESC)
    WHERE src_ip IS NOT NULL;

CREATE INDEX ix_event_actor
    ON event (actor, occurred_at DESC)
    WHERE actor IS NOT NULL;

-- Full-text over the message, so an analyst can search the stream the way
-- 160 made findings searchable. GIN over a generated tsvector.
ALTER TABLE event
  ADD COLUMN message_search tsvector
  GENERATED ALWAYS AS (to_tsvector('english', coalesce(message, ''))) STORED;

CREATE INDEX ix_event_message_search
    ON event USING gin (message_search);
