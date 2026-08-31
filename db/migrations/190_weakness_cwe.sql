-- ===========================================================================
--  190  WEAKNESS.CWE - the identifier that makes a finding checkable
-- ===========================================================================
--
--  WHAT WAS WRONG
--    The audit instruction used to say, in as many words: do not mention
--    OWASP, NIST, CIS or any external framework, and label findings with
--    opaque section numbers such as "Cryptography 2.3".
--
--    Those numbers refer to nothing. They cannot be looked up, they cannot
--    be compared against another scanner, and two findings sharing one
--    cannot be shown to be the same kind of problem. A private taxonomy is
--    indistinguishable from no taxonomy.
--
--    It also contradicted this schema. Migration 100 explains at length that
--    the table is called WEAKNESS because CWE - the Common Weakness
--    Enumeration - is the standard catalogue this kind of finding is
--    classified against. The database named the taxonomy the prompt banned.
--
--  WHY IT MATTERS MORE THAN IT LOOKS
--    Accuracy cannot be measured without a shared vocabulary. To say "this
--    file contains a SQL injection and Sentinel found it", the corpus and
--    the tool must agree on what a SQL injection is called. CWE-89 is that
--    agreement, maintained by MITRE and used by every scanner worth
--    comparing against.
--
--    Without this column, Phase 5e's precision and recall numbers could only
--    be produced by a human reading every finding and deciding by hand
--    whether it matched the label. With it, the comparison is a join.
--
--  WHY IT IS NULLABLE
--    Every row written before this migration has no CWE, and there is no
--    honest way to derive one from stored prose. A guessed identifier is
--    worse than an absent one: it would make an old finding look
--    cross-referenced when nothing checked it.
--
--    New findings that genuinely fit no catalogue entry record 'CWE-0',
--    which is explicitly "none applies" rather than a real weakness class.
--    That is different from NULL, which means "nobody asked".

ALTER TABLE weakness
  ADD COLUMN cwe text;

ALTER TABLE weakness
  ADD CONSTRAINT ck_weakness_cwe
      CHECK (cwe IS NULL OR cwe ~ '^CWE-[0-9]{1,5}$');

-- THE FORMAT IS ENFORCED, AND THAT IS THE POINT OF THE COLUMN.
--   A free-text column would accumulate "CWE 89", "cwe-89", "89",
--   "CWE-89: SQL Injection" and "SQL Injection (CWE-89)", and the join that
--   makes evaluation possible would match none of them to each other. The
--   regex means every row that exists is in one form, so equality works.
--
--   This is the same argument as gravity_order in 100: a value the database
--   guarantees is a value the application never has to clean up.

CREATE INDEX ix_weakness_cwe
    ON weakness (cwe)
 WHERE cwe IS NOT NULL;

-- "Every SQL injection we have ever found", and the grouping behind any
-- claim about which weakness class this codebase produces most often.
