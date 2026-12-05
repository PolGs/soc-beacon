import fs from 'node:fs'
import path from 'node:path'
import Fastify, { type FastifyReply, type FastifyRequest } from 'fastify'
import { makeAgents } from './agents.ts'
import { ROLES, SYSTEM, hashPassword, id as newId, makeAuth, sha, type Actor } from './auth.ts'
import { BOARDS, KINDS, cleanBoards } from './boards.ts'
import { clip, makeCases, one } from './cases.ts'
import { CHECKS, EVENTS, makeConfig } from './config.ts'
import { Problem, now, openDb, type Row } from './db.ts'
import { makeHooks } from './hooks.ts'
import { LOOK } from './look.ts'
import { mcp } from './mcp.ts'
import { makeOps } from './ops.ts'
import { latest, stats } from './stats.ts'
import { makeTools } from './tools.ts'

declare module 'fastify' { interface FastifyRequest { me: Actor; token: string } }
const COOKIE = 'socbeacon'
const MIME: Row = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.ico': 'image/x-icon', '.json': 'application/json' }

export function build(dir: string, opt: { web?: string; baseUrl?: string; trustProxy?: boolean | number; samples?: string; demo?: { minutes: number } } = {}) {
  const db = openDb(dir), auth = makeAuth(db), config = makeConfig(db), cases = makeCases(db, path.join(dir, 'files')), tools = makeTools(db, cases, config), ops = makeOps(cases, tools, () => config.read('look')), agents = makeAgents(db, cases, config, ops), hooks = makeHooks(db, cases, config, opt.baseUrl ?? '')
  const app = Fastify({ logger: false, bodyLimit: 2 * 1024 * 1024, trustProxy: typeof opt.trustProxy === 'number' ? (_a: string, hop: number) => hop < (opt.trustProxy as number) : opt.trustProxy ?? false, requestTimeout: 0 })
  const secure = (q: FastifyRequest) => q.protocol === 'https' || !!opt.baseUrl?.startsWith('https:')
  const cookie = (q: FastifyRequest, r: FastifyReply, token: string, age: number) => r.header('Set-Cookie', `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${secure(q) ? '; Secure' : ''}`)
  const b = (q: FastifyRequest) => (q.body && typeof q.body === 'object' ? q.body : {}) as Row
  const p = (q: FastifyRequest) => q.params as Row

  app.addHook('onRequest', async (q, r) => {
    r.headers({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cross-Origin-Opener-Policy': 'same-origin', 'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", ...(secure(q) ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}) })
    const api = q.url.startsWith('/api/') || q.url.startsWith('/mcp')
    if (!api) return
    r.header('Cache-Control', 'no-store')
    const h = q.headers, key = (typeof h.authorization === 'string' && /^Bearer (.+)$/i.exec(h.authorization)?.[1]) || (typeof h['x-api-key'] === 'string' ? h['x-api-key'] : '')
    if (key) { const a = auth.byKey(key); if (!a) throw new Problem(401, 'This API key is not valid.'); q.me = a; return }
    // Another website cannot send a request with the cookie of somebody who is signed in
    if (q.method !== 'GET' && q.method !== 'HEAD') { const o = h.origin; let same = false; try { const u = new URL(o ?? ''); same = u.host === new URL(`${u.protocol}//${q.host}`).host } catch { /* not an address */ } if (!same && h['sec-fetch-site'] !== 'same-origin') throw new Problem(403, 'This request comes from another website.') }
    q.token = /(?:^|;\s*)socbeacon=([\w-]+)/.exec(h.cookie ?? '')?.[1] ?? ''
    const open = ['/api/session', '/api/setup', '/api/health'].includes(q.url.split('?')[0])
    const a = q.token ? auth.bySession(q.token) : null
    if (a) q.me = a; else if (!open) throw new Problem(401, 'Sign in first.')
    if (q.url.startsWith('/mcp')) throw new Problem(401, 'Use an API key.')
  })
  const admin = (q: FastifyRequest) => { if (q.me?.type !== 'user' || q.me.role !== 'admin') throw new Problem(403, 'Only an administrator can do this.') }
  const person = (q: FastifyRequest) => { if (q.me?.type !== 'user') throw new Problem(403, 'This needs a person who is signed in.') }

  /* sign in */
  app.get('/api/health', async () => ({ ok: !!db.get('SELECT 1 one') }))
  const session = (a?: Actor) => ({ setup: auth.setupCode !== null, user: a ? { ...db.get('SELECT id, username, name, role FROM users WHERE id = ?', a.id) } : null, name: config.read('general').name, ...(opt.demo ? { demo: opt.demo } : {}) })
  app.get('/api/session', async (q) => session(q.me?.type === 'user' ? q.me : undefined))
  app.post('/api/session', async (q, r) => { const t = await auth.login(b(q).username, b(q).password, q.ip); cookie(q, r, t, 7 * 86400); return session(auth.bySession(t)!) })
  app.delete('/api/session', async (q, r) => { if (q.token) auth.logout(q.token); cookie(q, r, '', 0); return { ok: true } })
  let tries = 0
  app.post('/api/setup', async (q, r) => {
    if (auth.setupCode === null) throw new Problem(404, 'SOC Beacon is already set up.')
    if (++tries > 20) throw new Problem(429, 'Too many attempts. Restart SOC Beacon to get a new code.')
    if (sha(String(b(q).code ?? '').trim().toLowerCase()) !== sha(auth.setupCode.toLowerCase())) throw new Problem(400, 'The code is wrong. It is in the log of SOC Beacon.')
    const u = await addUser({ ...b(q), role: 'admin' })
    auth.setupCode = null
    const t = auth.session(u); cookie(q, r, t, 7 * 86400)
    return session(auth.bySession(t)!)
  })
  async function addUser(v: Row) {
    const username = clip(v.username, 60).toLowerCase()
    if (!/^[a-z0-9][a-z0-9._@-]{1,59}$/.test(username)) throw new Problem(400, 'A user name has 2 to 60 letters, numbers, dots or dashes.')
    if (db.get('SELECT 1 FROM users WHERE username = ?', username)) throw new Problem(409, 'This user name is taken.')
    const role = one(v.role, ROLES, 'role'), pass = await hashPassword(v.password), i = newId()
    db.run('INSERT INTO users(id, username, name, role, pass, created) VALUES(?, ?, ?, ?, ?, ?)', i, username, clip(v.name, 80) || username, role, pass, now())
    return i
  }
  app.post('/api/password', async (q) => { person(q); await auth.changePassword(q.me.id, b(q).old, b(q).next, q.token); return { ok: true } })

  /* cases, also for programs: see docs/api.md */
  const V = '/api/v1', C = V + '/cases'
  app.get(C, async (q) => cases.list({ ...(q.query as Row), ...((q.query as Row).assignee === 'me' ? { assignee: q.me.id } : {}) }))
  app.post(C, async (q, r) => { r.code(201); return cases.create(q.me, { ...b(q), alerts: 0 }) })
  app.post(V + '/alerts', async (q, r) => { const x = cases.alert(q.me, b(q)); r.code(x.created ? 201 : 200); return x })
  app.get(C + '/:n', async (q) => cases.get(p(q).n))
  app.patch(C + '/:n', async (q) => cases.update(q.me, p(q).n, b(q)))
  app.delete(C + '/:n', async (q) => cases.remove(q.me, p(q).n))
  app.get(C + '/:n/report.md', async (q, r) => r.header('Content-Type', 'text/markdown; charset=utf-8').header('Content-Disposition', `attachment; filename="case-${Number(p(q).n) || 0}.md"`).send(cases.report(p(q).n)))
  app.post(C + '/:n/comments', async (q) => {
    const { text, note, reply, ask } = b(q), a = ask ? config.read('agents').find((x: Row) => x.id === ask && x.on) : null
    if (ask && !a) throw new Problem(404, 'This agent is switched off.')
    if (a && clip(text, 10)) agents.start(q.me, p(q).n, a.id, `${q.me.name} asked in the conversation`, text) // first, so that nothing is posted when it cannot start
    return cases.comment(q.me, p(q).n, text, { note, reply, ask: a?.name })
  })
  app.patch(C + '/:n/comments/:i', async (q) => cases.editComment(q.me, p(q).n, p(q).i, b(q)))
  app.delete(C + '/:n/comments/:i', async (q) => cases.removeComment(q.me, p(q).n, p(q).i))
  app.post(C + '/:n/observables', async (q) => cases.addObservables(q.me, p(q).n, b(q).observables ?? b(q).value ?? ''))
  app.patch(C + '/:n/observables/:i', async (q) => cases.updateObservable(q.me, p(q).n, p(q).i, b(q)))
  app.delete(C + '/:n/observables/:i', async (q) => cases.removeObservable(q.me, p(q).n, p(q).i))
  app.post(C + '/:n/tasks', async (q) => cases.addTasks(q.me, p(q).n, b(q).tasks ?? b(q).text))
  app.patch(C + '/:n/tasks/:i', async (q) => cases.updateTask(q.me, p(q).n, p(q).i, b(q)))
  app.delete(C + '/:n/tasks/:i', async (q) => cases.removeTask(q.me, p(q).n, p(q).i))
  app.post(C + '/:n/playbook', async (q) => { const b1 = config.read('playbooks').find((x: Row) => x.id === b(q).id); if (!b1) throw new Problem(404, 'There is no such playbook.'); return cases.addTasks(q.me, p(q).n, b1.tasks) })
  app.post(C + '/:n/analyses', async (q) => b(q).tool_id ? { id: tools.start(q.me, p(q).n, b(q).tool_id, { observable: b(q).observable_id, file: b(q).file_id }).id } : cases.recordAnalysis(q.me, p(q).n, { ...b(q), tool_id: undefined }))
  app.post(C + '/:n/merge', async (q) => cases.merge(q.me, p(q).n, b(q).into))
  app.register(async (f) => { // the body of an upload is the file itself
    f.removeAllContentTypeParsers(); f.addContentTypeParser('*', (_q, payload, done) => done(null, payload))
    f.post(C + '/:n/files', { bodyLimit: 1100 * 1024 * 1024 }, async (q) => cases.addFile(q.me, p(q).n, (q.query as Row).name, q.body as NodeJS.ReadableStream, config.read('general').max_file_mb * 1024 * 1024))
  })
  app.get(C + '/:n/files/:i', async (q, r) => { const f = cases.readFile(p(q).n, p(q).i); return r.headers({ 'Content-Type': 'application/octet-stream', 'Content-Length': f.size, 'Content-Security-Policy': "sandbox; default-src 'none'", 'Content-Disposition': `attachment; filename="${f.name.replace(/[^\x20-\x7e]|["\\]/g, '_')}"; filename*=UTF-8''${encodeURIComponent(f.name)}` }).send(f.stream()) })
  app.delete(C + '/:n/files/:i', async (q) => cases.removeFile(q.me, p(q).n, p(q).i))
  app.post(C + '/:n/runs', async (q) => agents.start(q.me, p(q).n, b(q).agent, `${q.me.name} started it`, b(q).question))
  app.delete(C + '/:n/runs/:i', async (q) => agents.stop(q.me, p(q).n, p(q).i))
  app.post(C + '/:n/proposals/:i', async (q) => agents.decide(q.me, p(q).n, p(q).i, b(q).accept === true))
  app.get(V + '/numbers', async () => cases.numbers())
  app.get(V + '/stats', async (q) => stats(db, q.query as Row))
  app.get(V + '/activity', async (q) => ({ activity: latest(db, q.query as Row) }))

  /* dashboards: those of the team, and own ones */
  app.get('/api/boards', async (q) => { person(q); return { team: cleanBoards(db.setting('boards', BOARDS)), own: cleanBoards(db.setting(`boards:${q.me.id}`, [])), samples: cleanBoards(BOARDS), kinds: KINDS } })
  app.put('/api/boards/:who', async (q) => {
    const team = one(p(q).who, ['team', 'own'], 'list') === 'team'
    if (team) admin(q); else person(q)
    const v = cleanBoards(b(q).boards)
    if (team && !v.length) throw new Problem(400, 'The team needs at least one dashboard.')
    db.save(team ? 'boards' : `boards:${q.me.id}`, v)
    if (team) cases.tell(q.me, 'boards.changed', 0)
    return { boards: v }
  })
  /** What the website needs to know: who can take a case, which tools, agents and playbooks exist */
  app.get(V + '/context', async (q) => ({
    look: config.read('look'),
    users: db.all("SELECT id, username, name, role FROM users WHERE disabled = 0 AND role <> 'reader' ORDER BY name"), tools: tools.available(), agents: config.read('agents').filter((a: Row) => a.on).map((a: Row) => ({ id: a.id, name: a.name, about: a.about, mode: a.mode })), playbooks: config.read('playbooks').map((x: Row) => ({ id: x.id, name: x.name, count: x.tasks.length })),
    sources: db.all("SELECT DISTINCT source FROM cases WHERE source <> '' ORDER BY source LIMIT 50").map((t) => t.source),
    tags: db.all("SELECT value tag, count(*) n FROM cases, json_each(cases.tags) WHERE status <> 'closed' GROUP BY value ORDER BY n DESC LIMIT 30").map((t) => t.tag), me: q.me,
  }))

  /* settings */
  app.get('/api/settings', async (q) => { admin(q); return { ...config.view(), checks: CHECKS, events: EVENTS, ops: ops.all().map((o) => ({ id: o.tool ?? o.name, label: o.label, about: o.about, write: !!o.write, tool: !!o.tool })), samples: samples(), used: Object.fromEntries(config.read('agents').map((a: Row) => [a.id, agents.used(a.id)])) } })
  app.get('/api/settings/look/default', async (q) => { admin(q); return LOOK })
  app.put('/api/settings/:k', async (q) => { admin(q); return { value: config.save(p(q).k, b(q).value) } })
  app.post('/api/settings/hooks/:i/test', async (q) => { admin(q); return hooks.test(p(q).i) })
  const samples = () => { try { return fs.readdirSync(opt.samples ?? '').filter((f) => f.endsWith('.json')).sort().map((f) => JSON.parse(fs.readFileSync(path.join(opt.samples!, f), 'utf8'))) } catch { return [] } }
  app.get('/api/users', async (q) => { admin(q); return { users: db.all('SELECT id, username, name, role, disabled, created, seen FROM users ORDER BY name'), keys: db.all('SELECT id, name, start, role, created, used FROM keys ORDER BY created DESC') } })
  app.post('/api/users', async (q) => { admin(q); return { id: await addUser(b(q)) } })
  app.patch('/api/users/:i', async (q) => {
    admin(q)
    const u = db.get('SELECT * FROM users WHERE id = ?', p(q).i), v = b(q)
    if (!u) throw new Problem(404, 'There is no such user.')
    const role = v.role === undefined ? u.role : one(v.role, ROLES, 'role'), off = v.disabled === undefined ? u.disabled : v.disabled ? 1 : 0
    if (u.role === 'admin' && !u.disabled && (role !== 'admin' || off) && db.get("SELECT count(*) n FROM users WHERE role = 'admin' AND disabled = 0")!.n === 1) throw new Problem(400, 'This is the only administrator.')
    const pass = v.password ? await hashPassword(v.password) : u.pass
    db.run('UPDATE users SET name = ?, role = ?, disabled = ?, pass = ? WHERE id = ?', v.name === undefined ? u.name : clip(v.name, 80) || u.name, role, off, pass, u.id)
    if (off || v.password) db.run('DELETE FROM sessions WHERE user = ?', u.id)
    return { ok: true }
  })
  app.post('/api/keys', async (q) => { admin(q); return { key: auth.newKey(b(q).name, b(q).role) } })
  app.delete('/api/keys/:i', async (q) => { admin(q); db.run('DELETE FROM keys WHERE id = ?', p(q).i); return { ok: true } })

  /* live updates */
  const live = new Set<FastifyReply>()
  cases.on((e) => { const l = `data: ${JSON.stringify({ type: e.type, case: e.case })}\n\n`; for (const r of live) r.raw.write(l) })
  const beat = setInterval(() => { for (const r of live) r.raw.write(': \n\n') }, 25_000)
  beat.unref(); app.addHook('onClose', async () => clearInterval(beat))
  app.get('/api/live', async (q, r) => {
    r.hijack()
    r.raw.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no', 'X-Content-Type-Options': 'nosniff' }); r.raw.write(': \n\n')
    live.add(r)
    const end = setTimeout(() => r.raw.end(), 3600_000) // the browser connects again, and the sign-in is checked again
    q.raw.on('close', () => { clearTimeout(end); live.delete(r) })
  })

  app.post('/mcp', async (q, r) => { const x = await mcp(ops, q.me, q.body); return x === null ? r.code(202).send() : x })
  app.get('/mcp', async (_q, r) => r.code(405).header('Allow', 'POST').send({ error: 'Use POST.' }))

  /* the website */
  const web = opt.web ? path.resolve(opt.web) : '', files = new Map<string, { body: Buffer; type: string }>()
  if (web && fs.existsSync(web)) for (const f of fs.readdirSync(web, { recursive: true }) as string[]) { const x = path.join(web, f); if (fs.statSync(x).isFile()) files.set('/' + f.replaceAll('\\', '/'), { body: fs.readFileSync(x), type: MIME[path.extname(f)] ?? 'application/octet-stream' }) }
  app.setNotFoundHandler((q, r) => {
    const u = q.url.split('?')[0], f = files.get(u), index = files.get('/index.html')
    if (u.startsWith('/api/') || q.method !== 'GET') return r.code(404).send({ error: 'Not found' })
    if (f) return r.header('Content-Type', f.type).header('Cache-Control', u.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache').send(f.body)
    if (index && !path.extname(u)) return r.header('Content-Type', index.type).header('Cache-Control', 'no-cache').send(index.body)
    return r.code(404).send({ error: 'Not found' })
  })
  app.setErrorHandler((e: any, _q, r) => {
    if (r.sent) return
    if (e instanceof Problem) return r.code(e.status).send({ error: e.message })
    const s = e.statusCode >= 400 && e.statusCode < 500 ? e.statusCode : 500
    if (s === 500) console.error('[http]', e.stack ?? e.message)
    r.code(s).send({ error: s === 413 ? 'That is too much for one request.' : s === 500 ? 'Something failed. The log of SOC Beacon says more.' : 'The request is not valid.' })
  })
  return { app, db, auth, cases, config, tools, agents, ops, SYSTEM }
}
