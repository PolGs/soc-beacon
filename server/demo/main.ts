// The public demo: node server/demo/main.ts
// Every visitor gets an own copy with example cases and is its administrator, so everything can be tried and nobody sees what others write.
// A copy is gone an hour after it was last used. Nothing is sent to other computers: see answers.ts.
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { build } from '../app.ts'
import { id } from '../auth.ts'
import { answer } from './answers.ts'
import { ME, fill } from './cases.ts'

globalThis.fetch = answer as typeof fetch
const root = path.join(import.meta.dirname, '../..'), dir = process.env.DEMO_DIR || path.join(os.tmpdir(), 'socbeacon-demo'), port = Number(process.env.PORT || 3000), base = (process.env.BASE_PATH || '').replace(/\/+$/, '')
const MAX = Number(process.env.DEMO_MAX || 150), MINUTES = Number(process.env.DEMO_MINUTES || 60), PER_IP = 12, BYTES = 6 * 1024 * 1024, WRITES = 1500
type App = ReturnType<typeof build>
interface Copy { x: App; dir: string; token: string; used: number; bytes: number; writes: number; live: Set<http.ServerResponse> }
const copies = new Map<string, Copy>(), from = new Map<string, number>()

const opt = { trustProxy: true, samples: path.join(root, 'agents'), demo: { minutes: MINUTES } }
fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
const site = build(path.join(dir, 'site'), { ...opt, web: path.join(root, 'web/dist') }) // only for the files of the website
await site.app.ready()

/** The example cases are made again every 20 minutes, so that “11 minutes ago” stays true. */
let model = ''
async function make() {
  const d = path.join(dir, `model-${id(6)}`), x = build(d, opt)
  await fill(x); x.db.raw.exec('PRAGMA wal_checkpoint(TRUNCATE)'); await x.app.close(); x.db.raw.close()
  const old = model
  model = d
  if (old) fs.rmSync(old, { recursive: true, force: true })
}
await make()
setInterval(() => make().catch((e) => console.error('[demo]', e)), 20 * 60_000)

async function drop(k: string) { const c = copies.get(k); if (!c) return; copies.delete(k); for (const r of c.live) r.destroy(); await c.x.app.close().catch(() => {}); setTimeout(() => { try { c.x.db.raw.close() } catch { /* closed */ } fs.rmSync(c.dir, { recursive: true, force: true }) }, 5000) }
setInterval(() => { for (const [k, c] of copies) if (Date.now() - c.used > MINUTES * 60_000) void drop(k) }, 60_000)
setInterval(() => from.clear(), 3600_000)

async function start() {
  if (copies.size >= MAX) { const [k, c] = [...copies].sort((a, b) => a[1].used - b[1].used)[0]; if (Date.now() - c.used < 5 * 60_000) return null; await drop(k) }
  const k = id(24), d = path.join(dir, k)
  fs.cpSync(model, d, { recursive: true })
  const x = build(d, opt), c: Copy = { x, dir: d, token: x.auth.session(ME), used: Date.now(), bytes: 0, writes: 0, live: new Set() }
  copies.set(k, c) // before the wait, so that the limit holds
  await x.app.ready()
  return k
}
/** The address that the last proxy of ours saw. What a visitor writes into the header is to the left of it. */
const ip = (q: http.IncomingMessage) => String(q.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter((s) => s && !/^(::ffff:)?(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\.|^::1$/.test(s)).at(-1) ?? 'local'
const no = (r: http.ServerResponse, status: number, error: string) => { r.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Connection: 'close' }); r.end(JSON.stringify({ error })) }

const server = http.createServer(async (q, r) => {
  try {
    const u = (q.url ?? '/').split('?')[0], write = q.method !== 'GET' && q.method !== 'HEAD'
    if (u === '/api/health' || !(u.startsWith('/api/') || u.startsWith('/mcp'))) return void site.app.routing(q, r)
    if (u.startsWith('/mcp') || q.headers.authorization || q.headers['x-api-key']) return no(r, 403, 'The API and MCP are off in the demo. They work in your own SOC Beacon.')
    let k = /(?:^|;\s*)sb_demo=([\w-]+)/.exec(q.headers.cookie ?? '')?.[1] ?? ''
    if (u === '/api/session' && q.method === 'DELETE') { // “Start again”
      if (q.headers['sec-fetch-site'] !== 'same-origin') return no(r, 403, 'This request comes from another website.')
      await drop(k); r.writeHead(200, { 'Content-Type': 'application/json' }); return void r.end('{"ok":true}')
    }
    if (!copies.has(k)) {
      if (u !== '/api/session' || q.method !== 'GET') return no(r, 401, 'This copy of the demo is over. Load the page again.')
      const who = ip(q), n = (from.get(who) ?? 0) + 1
      if (n > PER_IP) return no(r, 429, 'That were many new copies. Try again in an hour.')
      from.set(who, n)
      const fresh = await start()
      if (!fresh) return no(r, 503, 'The demo is full right now. Try again in a few minutes.')
      k = fresh
      r.setHeader('Set-Cookie', `sb_demo=${k}; Path=${base || '/'}; HttpOnly; SameSite=Strict; Max-Age=86400${q.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''}`)
    }
    const c = copies.get(k)!
    if (write) {
      if (/^\/api\/(password|users|session|setup|keys)/.test(u)) return no(r, 403, 'Users, passwords and keys cannot be changed in the demo.')
      const size = Number(q.headers['content-length'] ?? (q.method === 'DELETE' ? 0 : NaN))
      if (!Number.isFinite(size)) return no(r, 411, 'The size is missing.')
      if (c.bytes + size > BYTES) return no(r, 413, 'The demo takes 6 MB in total. Your own SOC Beacon has no such limit.')
      if (++c.writes > WRITES) return no(r, 429, 'This copy of the demo is used up. Start again.')
      c.bytes += size
    }
    if (u === '/api/live') { c.live.add(r); r.on('close', () => c.live.delete(r)) } else c.used = Date.now()
    q.headers.cookie = `socbeacon=${c.token}`
    c.x.app.routing(q, r)
  } catch (e) { console.error('[demo]', e); if (!r.headersSent) no(r, 500, 'Something failed.') }
})
server.requestTimeout = 60_000
server.listen(port, process.env.HOST || '0.0.0.0', () => console.log(`The demo of SOC Beacon runs on port ${port}.`))
for (const s of ['SIGTERM', 'SIGINT'] as const) process.on(s, () => process.exit(0))
