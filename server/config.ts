// Settings that the administrator edits in the website: tools, AI services, agents, notifications, playbooks.
// Secrets are never sent to the browser. A secret can also be "env:NAME", then it is read from the environment.
import { id } from './auth.ts'
import { SEVERITIES, TYPES, clip, one } from './cases.ts'
import { Problem, type Db, type Row } from './db.ts'
import { LOOK, cleanLook, readLook } from './look.ts'

export const EVENTS = ['case.created', 'alert.added', 'observable.added', 'file.added', 'comment.added', 'case.updated', 'case.closed']
export const CHECKS = [
  { id: 'lookup', name: 'Reputation', accepts: ['ip', 'domain', 'url', 'hash'], about: 'What threat lists know about it. Does not use a scan.' },
  { id: 'url', name: 'URLScanner', accepts: ['url', 'domain'], about: 'Opens the link in an isolated browser. Uses one scan.' },
  { id: 'email', name: 'MailCheck', accepts: ['email'], about: 'Is it a disposable mail service? Uses one scan.' },
  { id: 'file', name: 'FileScanner', accepts: ['file'], about: 'Static malware analysis. The file is read, never run. Uses one scan.' },
  { id: 'logs', name: 'Log analyzer', accepts: ['file'], about: 'Finds an attack in a log file of up to 3 MB. Uses one scan.' },
]
export const DEFAULTS: Row = {
  look: LOOK,
  general: { name: '', max_file_mb: 100 },
  aprensec: { on: false, key: 'env:APRENSEC_API_KEY', url: 'https://www.aprensec.com/api/v1', checks: ['lookup', 'url', 'email', 'file', 'logs'], auto: [] },
  tools: [], services: [], agents: [], hooks: [], playbooks: [
    { id: 'phishing', name: 'Phishing email', tasks: ['Get the original email with its headers', 'Scan every link and attachment', 'Find who else received it, and who clicked', 'Delete it from all mailboxes and block the sender', 'Reset passwords and sessions of people who typed them in'] },
    { id: 'malware', name: 'Malware on a computer', tasks: ['Isolate the computer from the network, do not switch it off', 'Collect logs and indicators from it', 'Scan the suspicious files', 'Search the indicators on other computers', 'Decide: clean or install again', 'Change the passwords that were used on it'] },
    { id: 'account', name: 'Stolen account', tasks: ['Sign the account out everywhere and reset its password', 'Check new sign-in methods, mail rules and connected apps', 'List what was opened, sent or changed', 'Find out how the password was lost', 'Tell the people who are affected'] },
  ],
}
const SECRET = '•set•'
export const secret = (v: unknown) => { const s = String(v ?? ''); return s.startsWith('env:') ? process.env[s.slice(4)] || '' : s }
const hide = (v: unknown) => (typeof v === 'string' && v && !v.startsWith('env:') ? SECRET : v ?? '')
const keep = (next: unknown, old: unknown) => { const s = clip(next, 4000); if (s.startsWith('env:') && !/^env:[A-Z][A-Z0-9_]{0,60}$/.test(s)) throw new Problem(400, 'Write env:NAME with capital letters, for example env:ANTHROPIC_API_KEY.'); return s === SECRET ? (old ?? '') : s }
const web = (v: unknown, what: string) => { const s = clip(v, 2000); try { const u = new URL(s.replace(/\{\{\w+\}\}/g, 'x')); if ((u.protocol === 'https:' || u.protocol === 'http:') && !u.username) return s } catch { /* below */ } throw new Problem(400, `${what} has to be an address that begins with https:// or http://.`) }
const list = (v: unknown, from: string[], max = 100) => (Array.isArray(v) ? [...new Set(v.filter((x) => from.includes(x)))].slice(0, max) : [])
const int = (v: unknown, min: number, max: number, d: number) => { const n = Math.round(Number(v)); return Number.isFinite(n) && v !== '' && v !== null ? Math.min(max, Math.max(min, n)) : d }
const named = (v: Row, what: string) => { const n = clip(v?.name, 80); if (!n) throw new Problem(400, `${what} needs a name.`); return n }
const ident = (v: unknown) => (typeof v === 'string' && /^[\w-]{1,40}$/.test(v) ? v : id(6))
const headers = (next: unknown, old: Row = {}) => Object.fromEntries(Object.entries((next && typeof next === 'object' ? next : {}) as Row).slice(0, 20).map(([k, v]) => { const n = clip(k, 80); if (!/^[A-Za-z0-9-]+$/.test(n)) throw new Problem(400, `“${n}” is not a header name.`); const x = String(keep(v, old[n])); if (/[\r\n]/.test(x)) throw new Problem(400, 'A header has to be one line.'); return [n, x] }))

export function makeConfig(db: Db) {
  const read = (k: string) => { if (k === 'look') return readLook(db); const d = DEFAULTS[k], v = db.setting<any>(k, d); return Array.isArray(d) ? v : { ...d, ...v } }
  /** With {{...}} only where the tool fills it in */
  const clean: Record<string, (v: any) => any> = {
    look: cleanLook,
    general: (v) => ({ name: clip(v.name, 60), max_file_mb: int(v.max_file_mb, 1, 1000, 100) }),
    aprensec: (v) => { const old = read('aprensec'), url = web(v.url ?? old.url, 'The address').replace(/\/+$/, ''); if (url !== old.url && clip(v.key, 4000) === SECRET) throw new Problem(400, 'The address changed, so enter the key again.'); return { on: !!v.on, url, key: keep(v.key, old.key), checks: list(v.checks, CHECKS.map((c) => c.id)), auto: list(v.auto, CHECKS.map((c) => c.id)) } },
    tools: (v) => arr(v, 50).map((t) => {
      const name = named(t, 'A tool'), i = ident(t.id), old = read('tools').find((x: Row) => x.id === i) ?? {}, url = web(t.url, `The address of ${name}`)
      if (old.url && new URL(old.url.replace(/\{\{\w+\}\}/g, 'x')).origin !== new URL(url.replace(/\{\{\w+\}\}/g, 'x')).origin && Object.values(t.headers ?? {}).includes(SECRET)) throw new Problem(400, `The address of ${name} changed, so enter its keys again.`)
      if (/^https?:\/\/[^/]*\{\{/.test(url)) throw new Problem(400, 'The value can be in the path or the query, not in the host name.')
      const accepts = list(t.accepts, TYPES)
      if (!accepts.length) throw new Problem(400, `Choose what ${name} can check.`)
      return { id: i, name, on: !!t.on, about: clip(t.about, 300), accepts, auto: !!t.auto, method: t.method === 'POST' ? 'POST' : 'GET', url, headers: headers(t.headers, old.headers), body: clip(t.body, 5000), score: clip(t.score, 200), score_max: int(t.score_max, 1, 1_000_000, 100), score_safe: !!t.score_safe, summary: clip(t.summary, 500), link: t.link ? web(t.link, 'The link') : '', bad: int(t.bad, 1, 100, 70), odd: int(t.odd, 1, 100, 30) }
    }),
    services: (v) => arr(v, 10).map((s) => { const i = ident(s.id), old = read('services').find((x: Row) => x.id === i) ?? {}, type = one(s.type, ['anthropic', 'openai'], 'type'), url = s.url || type === 'openai' ? web(s.url, 'The address').replace(/\/+$/, '') : ''; if (old.type && url !== old.url && s.key === SECRET) throw new Problem(400, 'The address changed, so enter the key again.'); return { id: i, name: named(s, 'An AI service'), type, url, key: keep(s.key, old.key) } }),
    agents: (v) => arr(v, 50).map((a) => ({
      id: ident(a.id), name: named(a, 'An agent'), about: clip(a.about, 300), on: !!a.on, service: clip(a.service, 40), model: clip(a.model, 100), effort: ['low', 'medium', 'high'].includes(a.effort) ? a.effort : '', instructions: clip(a.instructions, 20_000),
      events: list(a.events, EVENTS), min_severity: SEVERITIES.includes(a.min_severity) ? a.min_severity : 'low', tags: arr(a.tags ?? [], 20).map((t) => clip(t, 40).toLowerCase()).filter(Boolean), sources: arr(a.sources ?? [], 20).map((t) => clip(t, 80)).filter(Boolean),
      tools: arr(a.tools ?? [], 100).map((t) => clip(t, 80)).filter((t) => /^[\w:.-]+$/.test(t)), mode: a.mode === 'apply' ? 'apply' : 'propose', max_steps: int(a.max_steps, 1, 50, 12), max_tokens: int(a.max_tokens, 500, 32_000, 8000), daily_runs: int(a.daily_runs, 1, 10_000, 50), daily_tokens: int(a.daily_tokens, 10_000, 1_000_000_000, 2_000_000),
    })),
    hooks: (v) => arr(v, 20).map((h) => { const i = ident(h.id), old = read('hooks').find((x: Row) => x.id === i) ?? {}, u = keep(h.url, old.url); return { id: i, name: named(h, 'A notification'), on: !!h.on, url: String(u).startsWith('env:') ? u : web(u, 'The address'), format: ['slack', 'discord', 'json'].includes(h.format) ? h.format : 'json', events: list(h.events, EVENTS), min_severity: SEVERITIES.includes(h.min_severity) ? h.min_severity : 'low' } }),
    playbooks: (v) => arr(v, 100).map((p) => ({ id: ident(p.id), name: named(p, 'A playbook'), tasks: arr(p.tasks, 50).map((t) => clip(t, 500)).filter(Boolean) })),
  }
  const arr = (v: unknown, max: number): any[] => { if (!Array.isArray(v)) throw new Problem(400, 'A list is missing.'); if (v.length > max) throw new Problem(400, `No more than ${max} entries.`); return v }
  const show = (k: string, v: any) =>
    k === 'aprensec' ? { ...v, key: hide(v.key), ready: !!secret(v.key) } : k === 'services' ? v.map((s: Row) => ({ ...s, key: hide(s.key), ready: !!secret(s.key) || s.type === 'openai' }))
      : k === 'tools' ? v.map((t: Row) => ({ ...t, headers: Object.fromEntries(Object.entries(t.headers).map(([n, x]) => [n, hide(x)])) })) : k === 'hooks' ? v.map((h: Row) => ({ ...h, url: hide(h.url) })) : v
  return {
    read, hidden: SECRET,
    view: () => Object.fromEntries(Object.keys(DEFAULTS).map((k) => [k, show(k, read(k))])),
    save(k: string, v: unknown) {
      if (!Object.hasOwn(clean, k)) throw new Problem(404, 'There is no such setting.')
      const x = clean[k](v ?? {})
      if (Array.isArray(x) && new Set(x.map((y) => y.id)).size !== x.length) throw new Problem(400, 'Two entries have the same id.')
      db.save(k, x)
      return show(k, read(k))
    },
  }
}
export type Config = ReturnType<typeof makeConfig>
