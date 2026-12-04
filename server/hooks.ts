// Notifications to Slack, Discord, Teams workflows or any address that takes JSON.
import type { Actor } from './auth.ts'
import { SEVERITIES, type Cases } from './cases.ts'
import { secret, type Config } from './config.ts'
import { Problem, type Db, type Row } from './db.ts'

const SAY: Row = { 'case.created': 'New case', 'alert.added': 'Another alert', 'observable.added': 'New observables', 'file.added': 'New file', 'comment.added': 'New comment', 'case.updated': 'Changed', 'case.closed': 'Closed' }
export function makeHooks(db: Db, cases: Cases, config: Config, base: string) {
  async function send(h: Row, e: { type: string; case: number; by: string; data?: unknown }, c: Row) {
    const url = secret(h.url), link = base ? `${base}/cases/${c.id}` : '', flat = (s: string) => s.replace(/[<>*_`~|@[\]()]/g, ' ').replace(/\s+/g, ' ').slice(0, 250) // titles come from outside: no mentions, no links
    const text = `${SAY[e.type] ?? e.type}: case ${c.id}, ${c.severity}. ${flat(c.title)} (${flat(e.by)})${link ? `\n${link}` : ''}`
    const body = h.format === 'slack' ? { text } : h.format === 'discord' ? { content: text, allowed_mentions: { parse: [] } } : { event: e.type, by: e.by, link, data: e.data, case: { id: c.id, title: c.title, severity: c.severity, status: c.status, verdict: c.verdict, source: c.source, tags: JSON.parse(c.tags) } }
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15_000), redirect: 'error' })
    if (!r.ok) throw new Error(`status ${r.status}`)
  }
  cases.on((e, by: Actor) => {
    for (const h of config.read('hooks')) {
      if (!h.on || !h.events.includes(e.type)) continue
      const c = db.get('SELECT * FROM cases WHERE id = ?', e.case)
      if (c && SEVERITIES.indexOf(c.severity) >= SEVERITIES.indexOf(h.min_severity)) send(h, { ...e, by: by.name }, c).catch((x) => console.warn('[notification]', h.name, x.message))
    }
  })
  return { async test(id: unknown) { const h = config.read('hooks').find((x: Row) => x.id === id); if (!h) throw new Problem(404, 'Save it first.'); try { await send(h, { type: 'case.created', case: 0, by: 'test' }, { id: 0, title: 'This is a test', severity: 'low', status: 'new', verdict: null, source: 'test', tags: '[]' }) } catch (e) { throw new Problem(502, `It did not arrive: ${(e as Error).message}`) } return { ok: true } } }
}
