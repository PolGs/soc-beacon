// One SQLite file holds everything except uploaded files, which are next to it in data/files.
import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync, type SQLInputValue } from 'node:sqlite'

export const DATA = path.resolve(process.env.DATA_DIR || 'data')
export const FILES = path.join(DATA, 'files')

const MIGRATIONS = [`
CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL, role TEXT NOT NULL, pass TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, seen TEXT);
CREATE TABLE sessions (hash TEXT PRIMARY KEY, user TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, created TEXT NOT NULL, expires TEXT NOT NULL);
CREATE TABLE keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, start TEXT NOT NULL, role TEXT NOT NULL, created TEXT NOT NULL, used TEXT);
CREATE TABLE cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new', verdict TEXT, score INTEGER, score_by TEXT, score_reason TEXT,
  assignee TEXT REFERENCES users(id) ON DELETE SET NULL, source TEXT NOT NULL DEFAULT '', key TEXT, alerts INTEGER NOT NULL DEFAULT 0, tags TEXT NOT NULL DEFAULT '[]', created TEXT NOT NULL, created_by TEXT NOT NULL, updated TEXT NOT NULL, started TEXT, closed TEXT);
CREATE INDEX cases_status ON cases(status, updated); CREATE INDEX cases_key ON cases(key);
CREATE TABLE observables (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, type TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', verdict TEXT, score INTEGER, created TEXT NOT NULL, created_by TEXT NOT NULL, UNIQUE(case_id, type, value));
CREATE INDEX observables_value ON observables(value);
CREATE TABLE files (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, stored TEXT NOT NULL, verdict TEXT, score INTEGER, created TEXT NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, text TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, done_by TEXT, created TEXT NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE activity (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, at TEXT NOT NULL, by_type TEXT NOT NULL, by_name TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL DEFAULT '', data TEXT);
CREATE INDEX activity_case ON activity(case_id, id);
CREATE TABLE analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, observable_id INTEGER REFERENCES observables(id) ON DELETE CASCADE, file_id INTEGER REFERENCES files(id) ON DELETE CASCADE, tool TEXT NOT NULL, tool_name TEXT NOT NULL, status TEXT NOT NULL, verdict TEXT, score INTEGER, summary TEXT NOT NULL DEFAULT '', link TEXT, result TEXT, at TEXT NOT NULL, by_name TEXT NOT NULL);
CREATE INDEX analyses_case ON analyses(case_id);
CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, agent TEXT NOT NULL, agent_name TEXT NOT NULL, status TEXT NOT NULL, why TEXT NOT NULL DEFAULT '', steps TEXT NOT NULL DEFAULT '[]', answer TEXT NOT NULL DEFAULT '', error TEXT, tokens_in INTEGER NOT NULL DEFAULT 0, tokens_out INTEGER NOT NULL DEFAULT 0, started TEXT NOT NULL, finished TEXT);
CREATE INDEX runs_case ON runs(case_id);
CREATE TABLE proposals (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, op TEXT NOT NULL, input TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', decided_by TEXT, at TEXT NOT NULL);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`, `
ALTER TABLE cases ADD COLUMN step TEXT;
ALTER TABLE cases ADD COLUMN fields TEXT NOT NULL DEFAULT '{}';
ALTER TABLE activity ADD COLUMN by_id TEXT NOT NULL DEFAULT '';
UPDATE activity SET by_id = coalesce((SELECT min(id) FROM users WHERE name = by_name HAVING count(*) = 1), '') WHERE by_type = 'user';
`]

export type Row = Record<string, any>
export class Db {
  raw: DatabaseSync
  constructor(file: string) {
    this.raw = new DatabaseSync(file)
    this.raw.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL;')
    const at = (this.raw.prepare('PRAGMA user_version').get() as Row).user_version as number
    for (let i = at; i < MIGRATIONS.length; i++) this.tx(() => { this.raw.exec(MIGRATIONS[i]); this.raw.exec(`PRAGMA user_version = ${i + 1}`) })
  }
  all(sql: string, ...a: SQLInputValue[]): Row[] { return this.raw.prepare(sql).all(...a) as Row[] }
  get(sql: string, ...a: SQLInputValue[]): Row | undefined { return this.raw.prepare(sql).get(...a) as Row | undefined }
  run(sql: string, ...a: SQLInputValue[]) { const r = this.raw.prepare(sql).run(...a); return { id: Number(r.lastInsertRowid), changes: Number(r.changes) } }
  depth = 0
  tx<T>(f: () => T): T {
    if (this.depth) return f()
    this.raw.exec('BEGIN IMMEDIATE'); this.depth++
    try { const r = f(); this.raw.exec('COMMIT'); return r } catch (e) { this.raw.exec('ROLLBACK'); throw e } finally { this.depth-- }
  }
  setting<T>(key: string, fallback: T): T { const r = this.get('SELECT value FROM settings WHERE key = ?', key); return r ? JSON.parse(r.value) : fallback }
  save(key: string, value: unknown) { this.run('INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', key, JSON.stringify(value)) }
}
export function openDb(dir = DATA) {
  fs.mkdirSync(path.join(dir, 'files'), { recursive: true, mode: 0o700 })
  return new Db(path.join(dir, 'socbeacon.db'))
}
/** Only the example cases of the demo move it, so that they have a past. */
export const clock = { shift: 0 }
export const now = () => new Date(Date.now() + clock.shift).toISOString()
export class Problem extends Error { status: number; constructor(status: number, message: string) { super(message); this.status = status } }
