// SOC Beacon analyses nothing itself. It asks other tools and keeps their answers with the case.
import { readFile } from 'node:fs/promises'
import type { Actor } from './auth.ts'
import { clip, type Cases } from './cases.ts'
import { CHECKS, secret, type Config } from './config.ts'
import { Problem, now, type Db, type Row } from './db.ts'

interface Found { verdict: string | null; score: number | null; summary: string; link?: string | null; result?: unknown }
export interface ToolInfo { id: string; name: string; accepts: string[]; about: string; auto: boolean }
const at = (o: any, p: string) => p.split('.').reduce((x, k) => (x === null || x === undefined ? x : x[k]), o)
const MB = 1024 * 1024

export function makeTools(db: Db, cases: Cases, config: Config) {
  const available = (): ToolInfo[] => {
    const a = config.read('aprensec')
    return [...(a.on ? CHECKS.filter((c) => a.checks.includes(c.id)).map((c) => ({ ...c, id: 'aprensec.' + c.id, auto: a.auto.includes(c.id) })) : []), ...config.read('tools').filter((t: Row) => t.on).map((t: Row) => ({ id: 'tool.' + t.id, name: t.name, accepts: t.accepts, about: t.about, auto: t.auto }))]
  }

  async function ask(url: string, init: RequestInit, ms: number, name: string) {
    let r: Response
    try { r = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(ms) }) } catch (e) { throw new Error((e as Error).name === 'TimeoutError' ? `${name} did not answer in time.` : `${name} cannot be reached.`) }
    const parts: Uint8Array[] = []
    let size = 0
    if (r.body) for await (const b of r.body as any as AsyncIterable<Uint8Array>) { size += b.length; if (size > 4 * MB) throw new Error(`The answer of ${name} is too long.`); parts.push(b) }
    const text = Buffer.concat(parts).toString('utf8')
    let body: any = text
    try { body = JSON.parse(text) } catch { /* plain text is fine */ }
    if (!r.ok) throw new Error(`${name}: ${clip(body?.error?.message ?? body?.message ?? (typeof body?.error === 'string' ? body.error : '') , 300) || `status ${r.status}`}`)
    return body
  }

  async function aprensec(check: string, o: Row | undefined, f: Row | undefined): Promise<Found> {
    const a = config.read('aprensec'), key = secret(a.key), h: Record<string, string> = key ? { 'x-api-key': key } : {}, j = { ...h, 'content-type': 'application/json' }, v = o?.value ?? ''
    if (check === 'lookup') {
      const r = await ask(`${a.url}/lookup?q=${encodeURIComponent(v)}`, { headers: h }, 40_000, 'Aprensec')
      const l = (r.sources ?? []).filter((s: Row) => s.listed), silent = (r.sources ?? []).filter((s: Row) => s.answered === false).map((s: Row) => s.source)
      return { verdict: r.verdict === 'not_listed' ? 'unknown' : r.verdict, score: r.verdict === 'malicious' ? 90 : r.verdict === 'suspicious' ? 50 : null, summary: [l.length ? `On ${l.length} of ${r.sources.length} lists: ${l.map((s: Row) => `${s.source} (${s.detail})`).join(', ')}.` : 'On no list. That does not prove that it is safe.', r.owner ? `Belongs to ${r.owner}.` : '', silent.length ? `No answer from ${silent.join(', ')}.` : ''].filter(Boolean).join(' '), result: r }
    }
    if (check === 'url') {
      let r = await ask(`${a.url}/url`, { method: 'POST', headers: j, body: JSON.stringify({ url: v }) }, 130_000, 'URLScanner')
      for (let i = 0; i < 20 && r.status === 'running'; i++) { await new Promise((ok) => setTimeout(ok, 5000)); r = { ...(await ask(`${a.url}/url/${r.id}`, { headers: h }, 20_000, 'URLScanner')) } }
      if (r.status === 'running') throw new Error('URLScanner is still working. Try again in a minute.')
      const s = Number(r.safety_score)
      return { verdict: ['safe', 'suspicious', 'malicious'].includes(r.verdict) ? r.verdict : 'unknown', score: Number.isFinite(s) && r.safety_score !== null ? 100 - s : null, summary: r.summary ?? '', link: r.report, result: r }
    }
    if (check === 'email') {
      const r = await ask(`${a.url}/email?q=${encodeURIComponent(v)}`, { headers: h }, 20_000, 'MailCheck')
      const bad = r.disposable ?? r.is_disposable ?? r.isDisposable
      return { verdict: bad ? 'suspicious' : 'unknown', score: bad ? 50 : null, summary: bad ? 'This is a disposable mail service.' : 'Not a known disposable mail service.', result: r }
    }
    if (!f) throw new Error('This tool needs a file.')
    const bytes = await readFile(f.path)
    if (check === 'file') {
      if (f.size > 100 * MB) throw new Error('FileScanner takes files up to 100 MB.')
      const form = new FormData(); form.append('file', new Blob([bytes]), f.name)
      const r = await ask(`${a.url}/file`, { method: 'POST', headers: h, body: form }, 190_000, 'FileScanner')
      return { verdict: ({ clean: 'safe', low: 'safe', medium: 'suspicious', high: 'malicious', critical: 'malicious' } as Row)[r.verdict] ?? 'unknown', score: r.threat_score ?? null, summary: r.summary ?? '', link: r.report, result: r }
    }
    if (f.size > 3 * MB) throw new Error('The log analyzer takes files up to 3 MB. Cut out the hours that matter.')
    if (bytes.subarray(0, 2000).includes(0)) throw new Error('This is not a text file.')
    const r = await ask(`${a.url}/logs/analyze`, { method: 'POST', headers: j, body: JSON.stringify({ logs: [{ name: f.name, text: bytes.toString('utf8') }] }) }, 190_000, 'Log analyzer')
    return { verdict: r.score >= 70 ? 'malicious' : r.score >= 30 ? 'suspicious' : 'safe', score: r.score ?? null, summary: [r.headline, r.summary].filter(Boolean).join(' '), result: r }
  }

  async function custom(t: Row, o: Row): Promise<Found> {
    const fill = (s: string, enc: (x: string) => string) => s.replace(/\{\{(value|type)\}\}/g, (_, k) => enc(String(o[k])))
    const r = await ask(fill(t.url, encodeURIComponent), { method: t.method, headers: { ...(t.method === 'POST' ? { 'content-type': 'application/json' } : {}), ...Object.fromEntries(Object.entries(t.headers).map(([k, v]) => [k, secret(v)])) }, ...(t.method === 'POST' ? { body: fill(t.body || '{"value":"{{value}}"}', (x) => JSON.stringify(x).slice(1, -1)) } : {}) }, 60_000, t.name)
    const n = t.score ? Number(at(r, t.score)) : NaN, part = Number.isFinite(n) ? Math.min(100, Math.max(0, (n / t.score_max) * 100)) : null, score = part === null ? null : Math.round(t.score_safe ? 100 - part : part)
    const summary = t.summary ? t.summary.replace(/\{\{([\w.-]+)\}\}/g, (_: string, p: string) => clip(typeof at(r, p) === 'object' ? JSON.stringify(at(r, p)) : at(r, p), 300)) : typeof r === 'string' ? r : ''
    return { verdict: score === null ? 'unknown' : score >= t.bad ? 'malicious' : score >= t.odd ? 'suspicious' : 'safe', score, summary: clip(summary, 2000), link: t.link ? fill(t.link, encodeURIComponent) : null, result: r }
  }

  let active = 0
  const wait: (() => void)[] = []
  const slot = async () => { if (active >= 4) await new Promise<void>((ok) => wait.push(ok)); else active++ }
  const free = () => { const n = wait.shift(); if (n) n(); else active-- }

  /** Starts a tool. The promise ends when the result is stored. */
  function start(a: Actor, n: unknown, toolId: unknown, target: { observable?: unknown; file?: unknown }) {
    cases.write(a)
    const t = available().find((x) => x.id === toolId)
    if (!t) throw new Problem(404, 'This tool is not switched on.')
    const o = target.observable ? cases.part('observables', n, target.observable) : undefined, f = target.file ? cases.readFile(n, target.file) : undefined
    if (!o && !f) throw new Problem(400, 'Choose what to check.')
    if (!t.accepts.includes(f ? 'file' : o!.type)) throw new Problem(400, `${t.name} cannot check this.`)
    const c = (o ?? f)!.case_id, same = db.get(`SELECT id FROM analyses WHERE ${o ? 'observable_id' : 'file_id'} = ? AND tool = ? AND status = 'running'`, (o ?? f)!.id, t.id)
    if (same) throw new Problem(409, `${t.name} is already checking this.`)
    const id = db.run('INSERT INTO analyses(case_id, observable_id, file_id, tool, tool_name, status, at, by_name) VALUES(?, ?, ?, ?, ?, ?, ?, ?)', c, o?.id ?? null, f?.id ?? null, t.id, t.name, 'running', now(), a.name).id
    cases.tell(a, 'analysis.started', c)
    const done = (async () => {
      await slot()
      let x: Found | null = null, err = ''
      try { x = t.id.startsWith('aprensec.') ? await aprensec(t.id.slice(9), o, f) : await custom(config.read('tools').find((y: Row) => 'tool.' + y.id === t.id), o!) } catch (e) { err = clip((e as Error).message, 500) } finally { free() }
      const row = db.get('SELECT case_id FROM analyses WHERE id = ?', id) // the case may be merged or deleted by now
      if (!row) return { id, status: 'failed', error: 'The case is gone.' }
      db.tx(() => {
        if (x) {
          const s = typeof x.score === 'number' && Number.isFinite(x.score) ? Math.min(100, Math.max(0, Math.round(x.score))) : null
          const json = JSON.stringify(x.result ?? null)
          db.run("UPDATE analyses SET status = 'done', verdict = ?, score = ?, summary = ?, link = ?, result = ? WHERE id = ?", x.verdict, s, clip(x.summary, 4000), /^https?:\/\//.test(x.link ?? '') ? x.link! : null, json.length > 400_000 ? JSON.stringify({ note: 'The full answer was too long to keep.' }) : json, id)
          cases.rate(o, f)
          cases.log(a, row.case_id, 'analysis', clip(x.summary, 4000), { tool: t.name, target: o?.value ?? f?.name, verdict: x.verdict, score: s })
        } else db.run("UPDATE analyses SET status = 'failed', summary = ? WHERE id = ?", err, id)
        cases.touch(row.case_id)
      })
      cases.tell(a, 'analysis.done', row.case_id)
      const { result, ...r } = db.get('SELECT * FROM analyses WHERE id = ?', id)!
      return { ...r, result: result ? JSON.parse(result) : null } as Row
    })()
    done.catch((e) => console.error('[tool]', (e as Error).message))
    return { id, done }
  }
  db.run("UPDATE analyses SET status = 'failed', summary = 'SOC Beacon was restarted while the tool was working.' WHERE status = 'running'")

  // Tools that the administrator marked as automatic
  cases.on((e, by) => {
    const go = (t: ToolInfo, target: Row) => { try { start(by, e.case, t.id, target) } catch { /* already running or not possible */ } }
    if (by.role === 'reader') return
    if (e.type === 'observable.added') for (const o of (e.data?.added ?? []).slice(0, 25)) for (const t of available()) if (t.auto && t.accepts.includes(o.type)) go(t, { observable: o.id })
    if (e.type === 'file.added') for (const t of available()) if (t.auto && t.accepts.includes('file') && (t.id !== 'aprensec.logs' || /\.(log|txt|json|csv|xml)$/i.test(cases.readFile(e.case, e.data!.file).name))) go(t, { file: e.data!.file })
  })
  return { available, start }
}
export type Tools = ReturnType<typeof makeTools>
