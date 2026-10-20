# The Sentinel schema

Everything about how this database is built, and why it is built that way.

Two documents in `docs/references/` set the rules used here:

| Source | What it decides in this directory |
| --- | --- |
| `chp05.pdf` - Advanced SQL (companion to Connolly & Begg, *Database Systems*, 5th edn.) | Table creation order, named constraints, singular table names, views as a security mechanism, drop-first rebuild scripts |
| `anatomy-of-sql-injection.pdf` - Dewa & Naiker, *Understanding the Anatomy of SQL* (Univ. of the Witwatersrand) | Sequential teaching order, NOT NULL discipline, null as absence rather than zero, one-clause-per-line formatting |

---

## I want to change X, open Y

| I want to... | Open |
| --- | --- |
| add a column to an existing table | a **new** file, `140_*.sql`. Never edit a migration that has run |
| change what an analyst is allowed to be | `020_analyst.sql`, constraint `ck_analyst_duty` |
| change a budget ceiling | `130_seed_spend_window.sql` for the first run; the roll-over job thereafter |
| change how the budget cap is enforced | `110_spend_entry.sql`, the statement in the closing comment |
| stop a column being readable by the app | `120_view.sql` - remove it from the view, revoke on the table |
| understand why findings are rows and events are blobs | `100_weakness.sql` and `080_guard_event.sql`, read together |
| reset a development database | `rebuild.sql`, then re-apply `migrations/` |
| check the budget cap still holds under load | `verify/budget-race.sh` |

---

## The tables, in the order they are created

Order is not alphabetical and not thematic. It is **dependency depth**, because
a foreign key cannot reference a table that does not exist yet.

> "Because of the foreign key constraint, you should create the TUTOR table
> first, so that it will be available to be referenced by the foreign key from
> the STUDENT table when it is created."
> - chp05, Activity 1

| # | Table | Depth | References |
| --- | --- | --- | --- |
| 010 | *(extension `citext`)* | - | - |
| 020 | `analyst` | 0 | - |
| 030 | `spend_window` | 0 | - |
| 040 | `origin_reputation` | 0 | - |
| 050 | `throttle_bucket` | 0 | - |
| 060 | `access_grant` | 1 | `analyst` |
| 070 | `engagement` | 1 | `analyst` |
| 080 | `guard_event` | 1 | `analyst` |
| 090 | `inspection` | 2 | `engagement`, `analyst` |
| 100 | `weakness` | 3 | `inspection` |
| 110 | `spend_entry` | 3 | `spend_window`, `inspection` |
| 120 | *(views)* | 4 | every table above |
| 130 | *(seed data)* | - | `spend_window` |

The deepest chain is four links:

```
analyst  ->  engagement  ->  inspection  ->  weakness
```

**This ordering is verified, not assumed.** Applying `100_weakness.sql` before
`090_inspection.sql` produces:

```
ERROR:  relation "inspection" does not exist
```

`rebuild.sql` walks the same graph backwards - children first - because
PostgreSQL refuses to drop a table while a foreign key still points at it.

---

## Numbering in tens

Files step 010, 020, 030. The gaps are deliberate: a migration inserted
between two existing ones becomes `075_`, with nothing renumbered. Renumbering
a migration that has already been applied somewhere means two databases
disagree about what has run, and there is no way to tell which is right.

**Migrations are forward-only.** A file that has run anywhere is never edited.
If `090` was wrong, `140` fixes it.

---

## Naming

### Tables are singular, and named for the thing they hold

chp05 uses `MUSIC_COLLECTION`, `ARTIST`, `TUTOR`, `STUDENT` - singular,
because one row is one artist, not one "artists".

Generic names were rejected for a second reason: they say nothing about this
system, and two of them actively collided.

| Rejected | Chosen | Why |
| --- | --- | --- |
| `users` | `analyst` | a person who runs security audits |
| `sessions` | `access_grant` | a login. **Not** the same thing as an engagement |
| `audit_sessions` | `engagement` | the industry's word for one body of contracted work |
| `audits` | `inspection` | "audit" already means three other things in this codebase |
| `findings` | `weakness` | matches CWE, the Common Weakness Enumeration |
| `budget_periods` | `spend_window` | - |
| `usage_ledger` | `spend_entry` | one row is one entry |
| `ip_reputation` | `origin_reputation` | - |
| `rate_limit_counters` | `throttle_bucket` | - |
| `security_events` | `guard_event` | - |

`access_grant` versus `engagement` is the one that mattered most. Both would
have been called "session" by default, they mean completely different things,
and the bug that eventually follows from that is very hard to see.

### Columns

- The primary key of `analyst` is `analyst_id`, so joins read as
  `USING (analyst_id)`.
- A column is never named for what it is *conceptually* if that invites the
  wrong value: `secret_digest`, not `password`, because nothing should ever
  write a password into it.

### Every constraint is named

> "if no constraint name is specified, most systems, including Oracle, will
> allocate one, and this will not be in any way easy to remember."
> - chp05

The prefixes are `pk_`, `uq_`, `fk_`, `ck_`, `ix_`, `ux_`. The payoff shows up
in real error messages:

```
ERROR:  new row for relation "weakness" violates check constraint "ck_weakness_order_match"
ERROR:  cannot drop table analyst because other objects depend on it
DETAIL:  constraint fk_access_grant_analyst on table access_grant depends on table analyst
```

One exception, and it is forced: `ux_inspection_cache_tenant` is a partial
unique **index**, because PostgreSQL has no partial unique *constraint*.

---

## Types

| Rule | Reason |
| --- | --- |
| `timestamptz`, never `timestamp` | a wall-clock reading with no zone is an incomplete fact, and misleading twice a year |
| `numeric(12,6)` for money, never a float | `0.1 + 0.2` is `0.30000000000000004`; errors accumulate until the books stop balancing |
| `inet` for addresses | validates on write, handles v4 and v6, supports subnet containment |
| `citext` for email | otherwise `Mark@` and `mark@` are two accounts and `UNIQUE` does not stop it |
| `bigint` key + `uuid` public reference | `/analyst/47` leaks volume and invites enumeration |
| `bytea` for digests | a digest is bytes, not text |

---

## Three deletion rules, chosen per relationship

chp05 gives the syntax. Which one to use is the design decision, and it
differs even for the same parent table:

| Rule | Used by | Because |
| --- | --- | --- |
| `CASCADE` | `access_grant`, `weakness` | the child is meaningless without its parent, and a live credential for a deleted account is dangerous |
| `SET NULL` | `guard_event`, `inspection` | the record must outlive its owner. Cascade here would let anyone erase their own security history by deleting their account |
| `RESTRICT` | `spend_entry` -> `spend_window` | financial history is not something a careless query gets to remove |

`SET NULL` is also the standard answer to a genuine conflict: privacy law says
a person may demand deletion, an audit obligation says the record must be
kept. **Anonymise rather than delete** satisfies both.

---

## Normalise what you query, keep whole what you only display

The two opposite decisions in this schema, made deliberately:

| Table | Shape | Why |
| --- | --- | --- |
| `weakness` | rows | findings are counted, filtered, sorted by severity, searched |
| `guard_event.detail` | `jsonb` + GIN index | every event carries a different shape of detail; columns would be 90% null |
| `weakness.remedy_steps` | `text[]` | printed in order, start to finish. Nothing will ask "whose third step mentions X" |

Normalising everything is as much a mistake as normalising nothing.

---

## Views are the security boundary

> "Views are an extremely useful mechanism for providing users with a subset of
> the underlying data tables. As such, they can provide a **security
> mechanism**."
> - chp05

`weakness.offending_code` is a fragment of somebody's private source and is the
most sensitive column here. `weakness_digest` does not expose it. In
deployment the application role is granted `SELECT` on the view and **not** on
the table, so a leak requires deliberately changing a query rather than
forgetting a column in a `SELECT *`.

All three views are deliberately non-updatable, by three of the four
conditions chp05 lists: based on a join, missing the primary key, and built on
aggregates.

---

## Formatting

Following the Anatomy paper, section H - the same statement written two ways
is not the same statement to a reader.

- One clause per line: `SELECT` / `FROM` / `JOIN` / `WHERE` / `GROUP BY`
- Leading commas in column lists, so adding a column is a one-line diff
- Constraints aligned in a column, so a mismatched type is visible
- Keywords upper case, identifiers lower case

---

## Running it

```bash
# development reset
psql -f db/rebuild.sql
for f in db/migrations/*.sql; do psql -v ON_ERROR_STOP=1 -f "$f"; done

# prove the budget cap still holds under concurrency
./db/verify/budget-race.sh
```

### Migrations are applied once, not made idempotent

Re-running the sequence over a database that already has it produces
`relation "analyst" already exists` and similar, for every `CREATE`. That is
correct, and it is why a runner is needed: the runner records each applied
version in a `schema_revision` table and skips what has already run.

The alternative - writing `CREATE TABLE IF NOT EXISTS` everywhere - looks
tidier and is worse. It makes a migration silently do nothing when the table
exists but is the *wrong shape*, which is precisely the situation a migration
should refuse to paper over.

Two files are exceptions, and both earn it:

- `010_extension.sql` uses `IF NOT EXISTS` - an extension is shared with the
  rest of the database and may legitimately already be installed.
- `130_seed_spend_window.sql` uses `ON CONFLICT DO NOTHING` - it must never
  overwrite a ceiling an operator has since raised by hand.

The `schema_revision` table is created by the runner rather than by a
migration, for the obvious reason: the table that records which migrations
have run cannot itself be recorded by one.

`rebuild.sql` is **not** in `migrations/`, on purpose. A runner applies
everything it finds in that directory, and this file destroys every row.

> "It is deceptively easy to issue this command, and unlike most systems one
> encounters today, there is no prompt at all about whether you wish to
> proceed."
> - chp05, on `DROP TABLE`
