-- Desfaz 0011.
DROP TABLE api_usage;
DELETE FROM settings WHERE key IN ('ai.enabled', 'ai.key');
