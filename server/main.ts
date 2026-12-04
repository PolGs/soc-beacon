import path from 'node:path'
import { DATA } from './db.ts'
import { build } from './app.ts'

const root = path.join(import.meta.dirname, '..'), port = Number(process.env.PORT || 3000), hops = process.env.TRUST_PROXY
const x = build(DATA, { web: path.join(root, 'web/dist'), samples: path.join(root, 'agents'), baseUrl: (process.env.BASE_URL || '').replace(/\/+$/, ''), trustProxy: hops ? (Number(hops) || hops === 'true') : false })

// node server/main.ts password <user>: a new password for somebody who forgot it
if (process.argv[2] === 'password') {
  const { hashPassword, id } = await import('./auth.ts'), u = x.db.get('SELECT id FROM users WHERE username = ?', process.argv[3] ?? ''), p = id(12)
  if (!u) { console.error('There is no such user.'); process.exit(1) }
  x.db.run('UPDATE users SET pass = ?, disabled = 0 WHERE id = ?', await hashPassword(p), u.id); x.db.run('DELETE FROM sessions WHERE user = ?', u.id)
  console.log(`The new password of ${process.argv[3]} is: ${p}`); process.exit(0)
}
await x.app.listen({ port, host: process.env.HOST || '0.0.0.0' })
console.log(`SOC Beacon runs on port ${port}.`)
if (x.auth.setupCode) console.log(`\n  Open it in the browser to create the first account.\n  Code for the setup: ${x.auth.setupCode}\n`)
for (const s of ['SIGTERM', 'SIGINT'] as const) process.on(s, () => { setTimeout(() => process.exit(0), 3000).unref(); x.app.close().then(() => { x.db.raw.close(); process.exit(0) }) })
