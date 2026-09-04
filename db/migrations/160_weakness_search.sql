-- ===========================================================================
--  160  FULL-TEXT SEARCH OVER FINDINGS
-- ===========================================================================
--
--  THE QUESTION THIS MAKES ANSWERABLE
--    "Every SQL injection I have ever found." Today that is impossible: the
--    only tool is LIKE '%injection%', which reads every row, cannot tell that
--    "injected" is the same word, and cannot rank anything.
--
--  WHY POSTGRESQL AND NOT A SEARCH ENGINE
--    Elasticsearch would be the reflex. It is also a second datastore to run,
--    secure, back up, monitor and keep in sync with the truth - and the
--    corpus here is one operator's findings, not the open web.
--
--    Same reasoning as choosing pg-boss over Redis: the interesting question
--    is not "what is the most powerful tool" but "what does this actually
--    need, and what does each extra moving part cost at three in the morning".
--
--  WHY LEXICAL SEARCH RATHER THAN EMBEDDINGS
--    Security vocabulary is precise and literal: "SQL injection", "CWE-89",
--    "prototype pollution", "SSRF". These are exact strings, and exact
--    strings are what lexical search is best at. A semantic search asked for
--    CWE-89 may helpfully return something adjacent, which in a security tool
--    is a wrong answer wearing a confident face.
--
--  WHY A GENERATED COLUMN AND NOT A TRIGGER
--    STORED GENERATED means PostgreSQL maintains it. There is no trigger to
--    forget, no backfill to run, and no way for the index to drift out of
--    step with the row it describes - the classic failure of the trigger
--    approach, where a bulk update bypasses the trigger and search silently
--    stops finding things written that day.
--
--    It costs disk and a little write time. That is the correct trade for a
--    guarantee that cannot be broken by a future query.

ALTER TABLE weakness
  ADD COLUMN search tsvector
  GENERATED ALWAYS AS (
      setweight(to_tsvector('english', coalesce(summary,  '')), 'A')
   || setweight(to_tsvector('english', coalesce(category, '')), 'B')
   || setweight(to_tsvector('english', coalesce(remedy,   '')), 'C')
  ) STORED;

-- WEIGHTS, AND WHY THEY ARE NOT ALL EQUAL
--   A     summary   - what is wrong. A match here is what the searcher meant.
--   B     category  - the kind of problem. Nearly as good.
--   C     remedy    - the fix. Often mentions the problem in passing
--                     ("do not concatenate SQL"), so a match here is weaker
--                     evidence and should not outrank a real one.
--
--   Without weights, a finding whose REMEDY happens to say "injection" ranks
--   equal to one that actually IS an injection. ts_rank reads these letters,
--   so ordering by relevance means something rather than being decorative.
--
-- WHAT IS DELIBERATELY NOT INDEXED
--   offending_code. It is a fragment of somebody's private source and the
--   most sensitive column in the schema; making it searchable would turn the
--   search endpoint into a way to read code back out one query at a time.
--   Searching for a variable name is not worth that.

CREATE INDEX ix_weakness_search
    ON weakness
 USING gin (search);

-- A GIN index is the index at the back of a textbook: instead of reading all
-- 400 pages it stores which rows contain which word-stems. Without it this
-- query reads every row and the tsvector has bought nothing.
