-- ===========================================================================
--  120  VIEWS - the tailored, and restricted, way to read this schema
-- ===========================================================================
--
--  WHY VIEWS COME AFTER EVERY TABLE
--    A view is a stored query. It cannot be created before the tables it
--    selects from exist, which puts it at the end of the sequence for exactly
--    the same reason a child table comes after its parent. The dependency
--    rule from Chapter 5, Activity 1 does not stop at foreign keys.
--
--  WHAT CHAPTER 5 SAYS A VIEW IS FOR
--    "Views are an extremely useful mechanism for providing users with a
--     subset of the underlying data tables. As such, they can provide a
--     SECURITY MECHANISM, or simply be used to make the user's job easier by
--     reducing the rows and columns of irrelevant data to which users are
--     exposed."
--
--    That is not decoration in this schema. It is the mechanism by which the
--    application is prevented from reading the one column it must not leak.
--
--  AND WHAT A VIEW IS NOT
--    Chapter 5: a view "is not stored like a base table; its definition is
--    simply used to recreate it for use each time it is required." There is
--    no second copy of the data and nothing to keep in step. A view is a
--    saved question, not a saved answer.


-- ---------------------------------------------------------------------------
--  120.1  weakness_digest - every finding, without the code that produced it
-- ---------------------------------------------------------------------------
--
--  THE COLUMN THIS VIEW EXISTS TO WITHHOLD
--    weakness.offending_code is a fragment of somebody's private source, and
--    it is the most sensitive thing this system stores. Most screens do not
--    need it: a findings list, a severity count, a history row and a search
--    result are all perfectly useful without it.
--
--    So the application reads this view, and the base table is reached only
--    by the one code path that renders a single finding in detail. A leak
--    then requires someone to change a query deliberately, rather than merely
--    to forget a column in a SELECT *.
--
--    In deployment this is enforced rather than merely encouraged: the
--    application role is granted SELECT on this view and NOT on the
--    underlying table. Chapter 5 lists granting access rights as one of the
--    things the CREATE statement family exists for; this is that idea used
--    for its actual purpose.

CREATE VIEW weakness_digest AS
SELECT i.public_ref     AS inspection_ref
     , i.source_label
     , i.started_at
     , w.position_in_run
     , w.gravity
     , w.gravity_order
     , w.category
     , w.summary
     , w.remedy
     , w.remedy_steps
  FROM weakness   AS w
  JOIN inspection AS i
    ON i.inspection_id = w.inspection_id;

-- THIS VIEW IS NOT UPDATABLE, AND THAT IS THE POINT
--   Chapter 5 lists four situations in which base tables cannot be updated
--   through a view. Two of them apply here deliberately:
--
--     "When the view is based on a JOIN"  - it joins inspection to weakness
--     "When the view is based on one table but does not contain the primary
--      key of the table"                  - weakness_id is not exposed
--
--   A limitation of the view mechanism, used on purpose as a guarantee: this
--   is a read-only window, and no accident can turn it into a write.


-- ---------------------------------------------------------------------------
--  120.2  engagement_report - one line per engagement, worst first
-- ---------------------------------------------------------------------------
--
--  Chapter 5's other stated use: reducing irrelevant rows and columns so the
--  reader's job is easier. The history screen wants counts, not rows, and
--  computing them in the browser means shipping every finding to it first.

CREATE VIEW engagement_report AS
SELECT e.public_ref                        AS engagement_ref
     , e.title
     , e.opened_at
     , e.closed_at
     , coalesce(runs.inspection_count, 0)  AS inspection_count
     , coalesce(found.weakness_count, 0)   AS weakness_count
     , coalesce(found.critical_count, 0)   AS critical_count
     , coalesce(found.high_count, 0)       AS high_count
     , coalesce(runs.cost_usd, 0)          AS cost_usd
     , runs.last_activity_at
  FROM engagement AS e
  LEFT JOIN ( SELECT engagement_id
                   , count(*)          AS inspection_count
                   , sum(cost_usd)     AS cost_usd
                   , max(finished_at)  AS last_activity_at
                FROM inspection
               WHERE run_state IN ('succeeded', 'served_from_cache')
               GROUP BY engagement_id
            ) AS runs
    ON runs.engagement_id = e.engagement_id
  LEFT JOIN ( SELECT i.engagement_id
                   , count(*)                                     AS weakness_count
                   , count(*) FILTER (WHERE w.gravity_order = 0)   AS critical_count
                   , count(*) FILTER (WHERE w.gravity_order = 1)   AS high_count
                FROM weakness   AS w
                JOIN inspection AS i
                  ON i.inspection_id = w.inspection_id
               WHERE i.run_state IN ('succeeded', 'served_from_cache')
               GROUP BY i.engagement_id
            ) AS found
    ON found.engagement_id = e.engagement_id;

-- WHY TWO SUBQUERIES INSTEAD OF TWO JOINS - A BUG FOUND BY RUNNING IT
--   The obvious way to write this is to join engagement to inspection to
--   weakness and aggregate once. That version was written first, applied to a
--   real database, and reported a total cost of $0.001405 for two
--   inspections that had actually cost $0.000543.
--
--   The cause is JOIN FAN-OUT. One inspection had three weaknesses, so the
--   join produced three rows for it - one per weakness - and each of those
--   rows carried a full copy of that inspection's cost. sum() then added the
--   same $0.000431 three times:
--
--       0.000431 x 3  +  0.000112 x 1  =  0.001405
--
--   The count of weaknesses was right. The sum of money was silently wrong,
--   which is the worst combination, because the plausible number is the one
--   nobody checks.
--
--   THE RULE: never aggregate across two different one-to-many branches in a
--   single join. Each branch is grouped down to one row per engagement FIRST,
--   and only then joined. Now every engagement contributes exactly one row
--   from each side, and nothing can be counted twice.
--
--   This is also the argument for verifying a schema against real rows rather
--   than reading it. The query was valid SQL, it ran without complaint, and
--   it returned a number of exactly the right shape.

-- WHY LEFT JOIN, AND WHY coalesce ON EVERY AGGREGATE
--   An inner join would drop any engagement with no finished inspections, so
--   a newly opened one would vanish from the list until its first audit
--   completed - a disappearance that looks like an application bug.
--
--   LEFT JOIN keeps it, but then every aggregate arrives as null rather than
--   zero. The Anatomy paper's section I is the point exactly: null is the
--   absence of a value, not zero. "No inspections yet" and "inspections
--   costing nothing" are different facts, and only one of them should be
--   displayed as 0.00 in a cost column. coalesce makes that choice explicitly
--   here, once, instead of leaving it to whatever renders the screen.

-- THIS VIEW IS NOT UPDATABLE, FOR A THIRD REASON FROM THE CHAPTER
--   "When a view is based on a GROUP BY clause or aggregate function, because
--    there is no underlying row in which to place the update."
--
--   A count is not stored anywhere. There is nothing to write back to.


-- ---------------------------------------------------------------------------
--  120.3  spend_position - where the budget actually stands right now
-- ---------------------------------------------------------------------------
--
--  Every screen and every log line that asks "how much is left" should ask it
--  the same way. Defining the arithmetic once, here, is what stops one part
--  of the system counting held money against the cap while another does not.

CREATE VIEW spend_position AS
SELECT scope
     , period_label
     , ceiling_usd
     , held_usd
     , charged_usd
     , ceiling_usd - held_usd - charged_usd                       AS available_usd
     , round(100 * (held_usd + charged_usd) / ceiling_usd, 2)     AS consumed_pct
  FROM spend_window;

-- WHY HELD MONEY COUNTS AS CONSUMED
--   A hold is money that has been promised to an inspection currently
--   running. Treating it as still available would let a second inspection be
--   approved against the same dollars, which is the exact race that 110
--   exists to close. Closing it in the UPDATE and then reopening it in the
--   report would be a strange way to spend the effort.
--
--   ceiling_usd is constrained to be greater than zero in 030, so the
--   division here cannot fail. That constraint is not only about data
--   quality; it is what makes this expression safe to write without a guard.
