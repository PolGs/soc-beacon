import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { Problem, now, type Db } from './db.ts'

export type Role = 'admin' | 'analyst' | 'reader'
export interface Actor { type: 'user' | 'key' | 'agent' | 'system'; id: string; name: string; role: Role }
export const SYSTEM: Actor = { type: 'system', id: '', name: 'SOC Beacon', role: 'admin' }
export const ROLES: Role[] = ['admin', 'analyst', 'reader']
const DAYS = 7

export const id = (n = 9) => randomBytes(n).toString('base64url')
export const sha = (s: string | Buffer) => createHash('sha256').update(s).digest('hex')
const derive = (p: string, salt: Buffer) => new Promise<Buffer>((ok, no) => scrypt(p.normalize('NFKC'), salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }, (e, k) => (e ? no(e) : ok(k))))

export async function hashPassword(p: unknown) {
  if (typeof p !== 'string' || p.length < 10 || p.length > 200) throw new Problem(400, 'The password needs at least 10 characters.')
  const salt = randomBytes(16)
  return `${salt.toString('base64')}:${(await derive(p, salt)).toString('base64')}`
}
async function check(p: string, stored: string) {
  const [s, k] = stored.split(':')
  return timingSafeEqual(await derive(p, Buffer.from(s, 'base64')), Buffer.from(k, 'base64'))
}

export function makeAuth(db: Db) {
  const fails = new Map<string, { n: number; until: number }>()
  const DUMMY = `${Buffer.alloc(16).toString('base64')}:${Buffer.alloc(32).toString('base64')}`
  const blocked = (k: string) => { const f = fails.get(k); return !!f && f.until > Date.now() && f.n >= 8 }
  const fail = (k: string) => { if (fails.size > 10_000) fails.clear(); const f = fails.get(k); if (!f || f.until < Date.now()) fails.set(k, { n: 1, until: Date.now() + 10 * 60_000 }); else f.n++ }
  function session(user: string) {
    const token = randomBytes(32).toString('base64url')
    db.run('DELETE FROM sessions WHERE expires < ?', now())
    db.run('INSERT INTO sessions VALUES(?, ?, ?, ?)', sha(token), user, now(), new Date(Date.now() + DAYS * 86400_000).toISOString())
    return token
  }
  return {
    session,
    /** Set on the first start, printed in the log: whoever finds an empty installation first cannot take it over. */
    setupCode: db.get('SELECT 1 FROM users') ? null as string | null : (process.env.SETUP_CODE || randomBytes(4).toString('hex')),
    async login(username: unknown, password: unknown, ip: string) {
      const name = String(username ?? '').trim().slice(0, 100), keys = ['ip:' + ip, 'u:' + name.toLowerCase()]
      if (keys.some(blocked)) throw new Problem(429, 'Too many attempts. Wait ten minutes.')
      keys.forEach(fail) // counted before the slow part, so many at once do not get through
      const u = db.get('SELECT * FROM users WHERE username = ?', name)
      const ok = await check(String(password ?? '').slice(0, 200), u?.pass ?? DUMMY)
      if (!u || !ok || u.disabled) throw new Problem(401, 'The name or the password is wrong.')
      keys.forEach((k) => fails.delete(k))
      db.run('UPDATE users SET seen = ? WHERE id = ?', now(), u.id)
      return session(u.id)
    },
    logout: (token: string) => db.run('DELETE FROM sessions WHERE hash = ?', sha(token)),
    bySession(token: string): Actor | null {
      const r = db.get('SELECT u.* FROM sessions s JOIN users u ON u.id = s.user WHERE s.hash = ? AND s.expires > ? AND u.disabled = 0', sha(token), now())
      return r ? { type: 'user', id: r.id, name: r.name, role: r.role } : null
    },
    byKey(token: string): Actor | null {
      const r = db.get('SELECT * FROM keys WHERE hash = ?', sha(token))
      if (!r) return null
      if (!r.used || Date.now() - Date.parse(r.used) > 60_000) db.run('UPDATE keys SET used = ? WHERE id = ?', now(), r.id)
      return { type: 'key', id: r.id, name: r.name, role: r.role }
    },
    newKey(name: unknown, role: unknown) {
      const n = String(name ?? '').trim().slice(0, 80)
      if (!n) throw new Problem(400, 'Give the key a name.')
      if (role !== 'analyst' && role !== 'reader') throw new Problem(400, 'A key can be “analyst” or “reader”.')
      const token = 'sb_' + randomBytes(30).toString('base64url')
      db.run('INSERT INTO keys VALUES(?, ?, ?, ?, ?, ?, NULL)', id(), n, sha(token), token.slice(0, 8), role, now())
      return token
    },
    async changePassword(user: string, old: unknown, next: unknown, keep: string) {
      const u = db.get('SELECT * FROM users WHERE id = ?', user)!
      if (!(await check(String(old ?? ''), u.pass))) throw new Problem(400, 'The old password is wrong.')
      db.run('UPDATE users SET pass = ? WHERE id = ?', await hashPassword(next), user)
      db.run('DELETE FROM sessions WHERE user = ? AND hash <> ?', user, sha(keep))
    },
  }
}
export type Auth = ReturnType<typeof makeAuth>
