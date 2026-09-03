-- ===========================================================================
--  020  ANALYST - a person who runs security audits
-- ===========================================================================
--
--  WHY THIS TABLE IS CREATED SECOND
--    Chapter 5, Activity 1 states the rule plainly: "Because of the foreign
--    key constraint, you should create the TUTOR table first, so that it will
--    be available to be referenced by the foreign key from the STUDENT table
--    when it is created."
--
--    ANALYST is this schema's TUTOR. Four later tables point at it:
--    ACCESS_GRANT, ENGAGEMENT, GUARD_EVENT and INSPECTION. None of them can
--    be created until this one exists.
--
--  WHY IT IS NOT CALLED "users"
--    "users" says nothing about this system. Chapter 5 names tables after the
--    thing they hold - MUSIC_COLLECTION, ARTIST, TUTOR, STUDENT - and it
--    names them in the singular, because a row is one artist, not one
--    "artists". A person who runs a security audit is an analyst, so the
--    table is ANALYST, and its key is ANALYST_ID.
--
--  WHY EVERY CONSTRAINT IS NAMED
--    Chapter 5: "if no constraint name is specified, most systems, including
--    Oracle, will allocate one, and this will not be in any way easy to
--    remember." PostgreSQL does the same. A violation then reports
--    "analyst_email_address_key" or worse, and dropping a constraint later
--    means looking up a name you never chose. Naming them costs one word and
--    buys a readable error message for the life of the schema.

CREATE TABLE analyst
  ( analyst_id       bigint       GENERATED ALWAYS AS IDENTITY
  , public_ref       uuid         NOT NULL DEFAULT gen_random_uuid()
  , email_address    citext       NOT NULL
  , secret_digest    text         NOT NULL
  , duty             text         NOT NULL DEFAULT 'reviewer'
  , enrolled_at      timestamptz  NOT NULL DEFAULT now()
  , last_seen_at     timestamptz
  , CONSTRAINT pk_analyst            PRIMARY KEY (analyst_id)
  , CONSTRAINT uq_analyst_public_ref UNIQUE      (public_ref)
  , CONSTRAINT uq_analyst_email      UNIQUE      (email_address)
  , CONSTRAINT ck_analyst_duty       CHECK       (duty IN ('reviewer', 'operator'))
  );

-- WHY public_ref EXISTS ALONGSIDE analyst_id
--   analyst_id is a small sequential number: fast to join on, cheap to index.
--   But a sequential number must never appear in a URL. /analyst/47 tells a
--   stranger roughly how many accounts exist and invites them to try 46, 45,
--   44. That is Insecure Direct Object Reference, and it would be an awkward
--   flaw to ship inside a security auditing tool.
--
--   So: join on the fast number internally, expose the unguessable uuid.

-- WHY secret_digest AND NOT "password"
--   The column never holds a password. It holds an argon2id digest of one.
--   Naming it "password" invites someone to write the password into it.

-- WHY duty IS text + CHECK AND NOT AN ENUM
--   A CHECK constraint is altered by one statement. Adding a value to a
--   PostgreSQL enum type is a heavier migration. At this size the
--   flexibility is worth more than the extra strictness, and the CHECK still
--   makes an invalid value impossible.
--
--   It is also not a boolean. is_operator cannot grow a third role; duty can.
