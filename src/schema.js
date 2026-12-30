export const schema = [
  "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member', active INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL, expires INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires)",
  "CREATE TABLE IF NOT EXISTS links (slug TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), destination TEXT NOT NULL, clicks INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS links_owner ON links(user_id,created DESC)",
  "CREATE TABLE IF NOT EXISTS countries (slug TEXT NOT NULL REFERENCES links(slug), country TEXT NOT NULL, clicks INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(slug,country))",
  "CREATE TABLE IF NOT EXISTS api_keys (hash TEXT PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL REFERENCES users(id), created INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, hits INTEGER NOT NULL, expires INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS rate_expiry ON rate_limits(expires)",
  "CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL REFERENCES links(slug), reason TEXT NOT NULL, created INTEGER NOT NULL, resolved INTEGER NOT NULL DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS schema_version (id INTEGER PRIMARY KEY)",
  "CREATE TABLE IF NOT EXISTS verification_links (slug TEXT PRIMARY KEY REFERENCES links(slug), completed INTEGER NOT NULL DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS verification_attempts (token_hash TEXT PRIMARY KEY, slug TEXT NOT NULL REFERENCES verification_links(slug), ready_at INTEGER NOT NULL, expires INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS verification_attempts_expiry ON verification_attempts(expires)",
  "INSERT OR IGNORE INTO schema_version(id) VALUES(1)",
  "INSERT OR IGNORE INTO schema_version(id) VALUES(3)"
];
