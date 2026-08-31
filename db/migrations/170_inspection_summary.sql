-- ===========================================================================
--  170  KEEP THE WHOLE REPORT, NOT MOST OF IT
-- ===========================================================================
--
--  THE BUG THIS FIXES, AND HOW IT WAS FOUND
--    Running the app and looking at it. An audit was served from the cache
--    and came back MISSING its "Worth knowing" section - present on the first
--    run, gone on the second, with no error anywhere.
--
--    The cause: recordInspection stored the findings and three summary fields
--    and silently dropped the rest. cachedInspection then rebuilt a report
--    from what was there, filling the gaps with empty strings and an empty
--    array. The reconstruction was structurally valid and quietly incomplete.
--
--  WHY THAT IS WORSE THAN AN ERROR
--    A cache that returns a DIFFERENT answer to the one it cached is not a
--    cache; it is a second source of truth that disagrees with the first. The
--    user sees a shorter report and has no way to know whether the model said
--    less this time or the system lost something.
--
--    The rule: if a value is worth returning once, it is worth storing.
--    Anything the cache cannot reproduce should not have been cached.
--
--  WHY text[] AND NOT A CHILD TABLE
--    Same rule as weakness.remedy_steps: normalise what you query, keep whole
--    what you only ever display. Nothing will ever ask "find every audit
--    whose second tip mentions X" - the tips are read in order, start to
--    finish, as one block.

ALTER TABLE inspection
  ADD COLUMN advice          text[],
  ADD COLUMN jurisdiction    text,
  ADD COLUMN action_required text;

COMMENT ON COLUMN inspection.advice IS
  'seniorDeveloperTips from the report, in the order the model gave them.';
