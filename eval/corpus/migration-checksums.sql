-- Applied migrations and the checksum of each file, so a changed migration
-- is refused rather than silently re-run.
INSERT INTO schema_migration (name, checksum) VALUES
  ('010_extension', 'd41d8cd98f00b204e9800998ecf8427e'),
  ('020_analyst',   '9f3c8912b4d4e6f9a1c3d5e7f9b2c4a7'),
  ('030_spend',     '4e6f9a1c3d5e7f9b2c4a7d8e1f0b39f3');
