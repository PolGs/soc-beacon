// Everything that can happen to a case. The website, the API, the MCP server and the AI agents all go through here, so each change is in the history.
import { createReadStream, createWriteStream } from 'node:fs'
import { rm } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { pipeline } from 'node:stream/promises'
import path from 'node:path'
import { id as newId, type Actor } from './auth.ts'
import { Problem, now, type Db, type Row } from './db.ts'
import { SEVERITIES, STATUSES, VERDICTS, fieldValue, readLook } from './look.ts'

export { SEVERITIES, STATUSES, VERDICTS }
export const FOUND = ['malicious', 'suspicious', 'safe', 'unknown']
export const TYPES = ['ip', 'domain', 'url', 'hash', 'email', 'host', 'user', 'other']
export type Event = { type: string; case: number; data?: Row }

export const clip = (v: unknown, n: number) => String(v ?? '').replace(/\u0000/g, '').trim().slice(0, n)
export const one = (v: unknown, list: string[], what: string) => { if (typeof v !== 'string' || !list.includes(v)) throw new Problem(400, `${what} has to be one of: ${list.join(', ')}.`); return v }
export const score = (v: unknown) => { const n = Number(v); if (v === '' || typeof v === 'boolean' || !Number.isFinite(n) || n < 0 || n > 100) throw new Problem(400, 'A score is a number from 0 to 100. Higher is worse.'); return Math.round(n) }
const tags = (v: unknown) => [...new Set((Array.isArray(v) ? v : String(v ?? '').split(',')).map((t) => clip(t, 40).toLowerCase()).filter(Boolean))].slice(0, 20)

export const refang = (v: string) => v.trim().replace(/^hxxp/i, 'http').replace(/\[(\.|dot|:|@|at)\]/gi, (_, c) => (c === 'dot' ? '.' : c === 'at' ? '@' : c)).replace(/\[:\/\/\]/g, '://')
export function typeOf(v: string) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) && v.split('.').every((n) => +n < 256)) return 'ip'
  if (/^[0-9a-f:.]+$/i.test(v) && (v.match(/:/g)?.length ?? 0) > 1) return 'ip'
  if (/^(https?|ftp):\/\//i.test(v)) return 'url'
  if (/^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(v)) return 'hash'
  if (/^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i.test(v)) return 'email'
  if (/^([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i.test(v)) return 'domain'
  return 'other'
}

export function makeCases(db: Db, filesDir: string) {
  const listeners: ((e: Event, by: Actor) => void)[] = []
  const tell = (by: Actor, type: string, caseId: number, data?: Row) => { for (const l of listeners) try { l({ type, case: caseId, data }, by) } catch (e) { console.error('[event]', (e as Error).message) } }
  const write = (a: Actor) => { if (a.role === 'reader') throw new Problem(403, 'This account can only read.') }
  const need = (n: unknown) => { const c = db.get('SELECT * FROM cases WHERE id = ?', Number(n) || 0); if (!c) throw new Problem(404, `There is no case ${clip(n, 20)}.`); return c }
  const touch = (n: number) => db.run('UPDATE cases SET updated = ? WHERE id = ?', now(), n)
  const log = (a: Actor, n: number, kind: string, text = '', data?: unknown) => db.run('INSERT INTO activity(case_id, at, by_type, by_id, by_name, kind, text, data) VALUES(?, ?, ?, ?, ?, ?, ?, ?)', n, now(), a.type, a.id, a.name, kind, text, data === undefined ? null : JSON.stringify(data)).id

  const worst = (n: number) => db.get('SELECT max(s) m FROM (SELECT score s FROM observables WHERE case_id = ?1 UNION ALL SELECT score FROM files WHERE case_id = ?1 UNION ALL SELECT score FROM analyses WHERE case_id = ?1 AND observable_id IS NULL AND file_id IS NULL)', n)?.m ?? null
  const shape = (c: Row, steps: Row[] = readLook(db).steps) => ({ ...c, step: steps.some((s) => s.id === c.step) ? c.step : null, tags: JSON.parse(c.tags), fields: JSON.parse(c.fields), score: c.score ?? worst(c.id), score_by: c.score === null ? (worst(c.id) === null ? null : 'tools') : c.score_by, assignee_name: c.assignee ? db.get('SELECT name FROM users WHERE id = ?', c.assignee)?.name ?? null : null })

  function list(q: Row = {}) {
    const w = ['1=1'], a: any[] = []
    const status = clip(q.status, 200) || 'active'
    if (status === 'active') w.push("c.status <> 'closed'")
    else if (status !== 'all') { const steps = readLook(db).steps.map((s: Row) => s.id), l = status.split(',').map((s) => one(s, [...STATUSES, ...steps], 'status')); w.push(`(c.status IN (${l.map(() => '?')}) OR c.step IN (${l.map(() => '?')}))`); a.push(...l, ...l) }
    if (q.severity) { const l = clip(q.severity, 60).split(',').map((s) => one(s, SEVERITIES, 'severity')); w.push(`c.severity IN (${l.map(() => '?')})`); a.push(...l) }
    if (q.assignee === 'none') w.push('c.assignee IS NULL'); else if (q.assignee) { w.push('c.assignee = ?'); a.push(clip(q.assignee, 60)) }
    if (q.tag) { w.push('EXISTS (SELECT 1 FROM json_each(c.tags) WHERE value = ?)'); a.push(clip(q.tag, 40).toLowerCase()) }
    if (q.source) { w.push('c.source = ?'); a.push(clip(q.source, 80)) }
    const text = clip(q.q, 200)
    if (text) {
      const like = `%${refang(text).replace(/[\\%_]/g, (x) => '\\' + x)}%`, num = /^#?(\d{1,9})$/.exec(text)
      w.push(`(c.title LIKE ? ESCAPE '\\' OR c.description LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM json_each(c.fields) j WHERE j.value LIKE ? ESCAPE '\\') OR EXISTS (SELECT 1 FROM observables o WHERE o.case_id = c.id AND o.value LIKE ? ESCAPE '\\') OR EXISTS (SELECT 1 FROM files f WHERE f.case_id = c.id AND (f.name LIKE ? ESCAPE '\\' OR f.sha256 = ?)) OR EXISTS (SELECT 1 FROM activity v WHERE v.case_id = c.id AND v.kind = 'comment' AND v.text LIKE ? ESCAPE '\\')${num ? ' OR c.id = ?' : ''})`)
      a.push(like, like, like, like, like, text.toLowerCase(), like, ...(num ? [Number(num[1])] : []))
    }
    const order = { priority: "CASE c.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, c.created", newest: 'c.id DESC', updated: 'c.updated DESC' }[clip(q.sort, 20) || 'priority'] ?? 'c.id DESC'
    const limit = Math.min(200, Math.max(1, Number(q.limit) || 100)), offset = Math.max(0, Number(q.offset) || 0)
    const total = db.get(`SELECT count(*) n FROM cases c WHERE ${w.join(' AND ')}`, ...a)!.n
    const rows = db.all(`SELECT c.*, (SELECT count(*) FROM tasks t WHERE t.case_id = c.id) tasks, (SELECT count(*) FROM tasks t WHERE t.case_id = c.id AND t.done) tasks_done, (SELECT count(*) FROM activity v WHERE v.case_id = c.id AND v.kind = 'comment') comments, (SELECT count(*) FROM proposals p WHERE p.case_id = c.id AND p.status = 'open') proposals FROM cases c WHERE ${w.join(' AND ')} ORDER BY ${order} LIMIT ${limit} OFFSET ${offset}`, ...a)
    const steps = readLook(db).steps
    return { total, cases: rows.map((c) => { const { description, score_reason, ...r } = shape(c, steps) as Row; return r }) }
  }

  function get(n: unknown): Row {
    const c = need(n), i = c.id
    const parse = (r: Row) => ({ ...r, data: r.data ? JSON.parse(r.data) : null })
    const analyses = db.all('SELECT * FROM analyses WHERE case_id = ? ORDER BY id DESC', i).map((r) => ({ ...r, result: r.result ? JSON.parse(r.result) : null }))
    return {
      ...shape(c), observables: db.all('SELECT o.*, (SELECT group_concat(DISTINCT x.case_id) FROM observables x WHERE x.value = o.value AND x.type = o.type AND x.case_id <> o.case_id) also FROM observables o WHERE o.case_id = ? ORDER BY coalesce(o.score, -1) DESC, o.id', i).map((o) => ({ ...o, also: o.also ? o.also.split(',').map(Number).slice(0, 10) : [] })),
      files: db.all('SELECT id, case_id, name, size, sha256, verdict, score, created, created_by FROM files WHERE case_id = ? ORDER BY id', i), tasks: db.all('SELECT * FROM tasks WHERE case_id = ? ORDER BY id', i).map((t) => ({ ...t, done: !!t.done })),
      activity: db.all('SELECT * FROM activity WHERE case_id = ? ORDER BY id', i).map(parse), analyses,
      runs: db.all('SELECT * FROM runs WHERE case_id = ? ORDER BY id DESC LIMIT 30', i).map((r) => ({ ...r, steps: JSON.parse(r.steps) })), ...(() => { const l = db.all('SELECT * FROM proposals WHERE case_id = ? ORDER BY id', i).map((p): Row => ({ ...p, input: JSON.parse(p.input) })); return { proposals: l.filter((p) => p.status === 'open'), decided: l.filter((p) => p.status !== 'open') } })(),
    }
  }

  /** Own fields, by id or by name. Only what is sent changes. */
  function setFields(old: Row, v: unknown) {
    const next = { ...old }, diff: Row = {}, l = readLook(db).fields as Row[]
    if (v === undefined || v === null) return { next, diff }
    if (typeof v !== 'object' || Array.isArray(v)) throw new Problem(400, '“fields” has to be an object, for example {"customer": "Example Ltd"}.')
    for (const [k, x] of Object.entries(v as Row)) {
      const f = l.find((y) => y.id === k) ?? l.find((y) => y.name.toLowerCase() === k.toLowerCase())
      if (!f) throw new Problem(400, l.length ? `There is no field “${clip(k, 60)}”. The fields are: ${l.map((y) => y.id).join(', ')}.` : 'No own fields are set up.')
      const val = fieldValue(f, x), was = next[f.id] ?? null
      if (val === was) continue
      if (val === null) delete next[f.id]; else next[f.id] = val
      diff['field:' + f.name] = [was, val]
    }
    return { next, diff }
  }

  function create(a: Actor, v: Row) {
    write(a)
    const title = clip(v.title, 300)
    if (!title) throw new Problem(400, 'A case needs a title.')
    const fields = setFields({}, v.fields).next
    const n = db.tx(() => {
      const t = now(), r = db.run('INSERT INTO cases(fields, title, description, severity, source, key, alerts, tags, created, created_by, updated) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', JSON.stringify(fields), title, clip(v.description, 50_000), v.severity === undefined ? 'medium' : one(v.severity, SEVERITIES, 'severity'), clip(v.source, 80) || a.name, clip(v.key, 200) || null, v.alerts ?? 0, JSON.stringify(tags(v.tags ?? [])), t, a.name, t).id
      log(a, r, 'created')
      if (v.observables) addObservables(a, r, v.observables, true)
      return r
    })
    tell(a, 'case.created', n)
    return get(n)
  }

  /** What a SIEM, an EDR or a script sends. Alerts with the same key go into the same open case. */
  function alert(a: Actor, v: Row) {
    write(a)
    const key = clip(v.key, 200), title = clip(v.title, 300)
    if (!title) throw new Problem(400, 'An alert needs a title.')
    const raw = v.raw === undefined ? '' : clip(typeof v.raw === 'string' ? v.raw : JSON.stringify(v.raw, null, 1), 20_000)
    const open = key ? db.get("SELECT * FROM cases WHERE key = ? AND status <> 'closed' ORDER BY id DESC LIMIT 1", key) : undefined
    const data = { title, source: clip(v.source, 80) || a.name, severity: v.severity === undefined ? 'medium' : one(v.severity, SEVERITIES, 'severity'), description: clip(v.description, 5000), raw }
    if (!open) {
      const c = db.tx(() => { const x = create(a, { ...v, title, key, alerts: 1 }); log(a, x.id, 'alert', title, data); return x })
      return { case: c.id, created: true }
    }
    db.tx(() => {
      db.run('UPDATE cases SET alerts = alerts + 1, updated = ? WHERE id = ?', now(), open.id)
      const same = db.get("SELECT id, data FROM activity WHERE case_id = ? AND kind = 'alert' AND text = ? ORDER BY id DESC LIMIT 1", open.id, title)
      if (open.alerts >= 200 && same) db.run('UPDATE activity SET at = ? WHERE id = ?', now(), same.id) // a noisy rule does not fill the history
      else log(a, open.id, 'alert', title, data)
      if (SEVERITIES.indexOf(data.severity) > SEVERITIES.indexOf(open.severity)) update(a, open.id, { severity: data.severity })
      if (v.observables) addObservables(a, open.id, v.observables)
    })
    tell(a, 'alert.added', open.id)
    return { case: open.id, created: false }
  }

  function update(a: Actor, n: unknown, v: Row) {
    write(a)
    const c = need(n), set: Row = {}, diff: Row = {}
    if (v.title !== undefined) { set.title = clip(v.title, 300); if (!set.title) throw new Problem(400, 'A case needs a title.') }
    if (v.description !== undefined) set.description = clip(v.description, 50_000)
    if (v.severity !== undefined) set.severity = one(v.severity, SEVERITIES, 'severity')
    if (v.verdict !== undefined) set.verdict = v.verdict === null || v.verdict === '' ? null : one(v.verdict, VERDICTS, 'verdict')
    const look = readLook(db), own = setFields(JSON.parse(c.fields), v.fields)
    if (Object.keys(own.diff).length) set.fields = JSON.stringify(own.next)
    if (v.status !== undefined) { // a status, or one of the team's own steps inside a status
      const step = look.steps.find((s: Row) => s.id === v.status)
      set.status = step ? step.status : one(v.status, [...STATUSES, ...look.steps.map((s: Row) => s.id)], 'status')
      set.step = step?.id ?? null
      if (set.status === 'closed' && c.status !== 'closed') {
        if (!(set.verdict === undefined ? c.verdict : set.verdict)) throw new Problem(400, `To close a case, say what it was: ${VERDICTS.join(', ')}.`)
        const empty = look.fields.filter((f: Row) => f.need && (own.next[f.id] ?? null) === null).map((f: Row) => f.name)
        if (empty.length) throw new Problem(400, `Before the case can be closed, fill in: ${empty.join(', ')}.`)
      }
    }
    if (v.assignee !== undefined) {
      const who = v.assignee === null || v.assignee === '' ? null : db.get("SELECT id FROM users WHERE (id = ?1 OR username = ?1) AND disabled = 0 AND role <> 'reader'", clip(v.assignee, 100))
      if (who === undefined) throw new Problem(400, 'There is no such analyst.')
      set.assignee = who?.id ?? null
    }
    if (v.tags !== undefined) set.tags = JSON.stringify(tags(v.tags))
    if (v.score !== undefined) {
      set.score = v.score === null ? null : score(v.score)
      if (set.score !== null && (set.score !== c.score || v.score_reason !== undefined)) { set.score_by = a.name; set.score_reason = clip(v.score_reason, 1000) || null }
      if (set.score === null) { set.score_by = null; set.score_reason = null }
    }
    const place = (status: string, step: string | null) => look.steps.find((s: Row) => s.id === step)?.id ?? status
    const from = place(c.status, c.step), to = place(set.status ?? c.status, set.status ? set.step : c.step)
    for (const k of Object.keys(set)) if (set[k] === c[k]) delete set[k]; else if (!['score_by', 'score_reason', 'fields', 'status', 'step'].includes(k)) diff[k] = k === 'description' ? [null, null] : k === 'tags' ? [JSON.parse(c.tags), JSON.parse(set.tags)] : k === 'assignee' ? [c.assignee, set.assignee].map((x) => (x ? db.get('SELECT name FROM users WHERE id = ?', x)?.name ?? '' : null)) : [c[k], set[k]]
    Object.assign(diff, own.diff)
    if (from !== to) diff.status = [from, to]
    if (!Object.keys(set).length) return get(c.id)
    const work = a.type === 'user' && c.status === 'new' && set.status === undefined && set.assignee // taking a new case opens it
    if (work) { set.status = 'open'; set.step = null; diff.status = [from, 'open'] }
    if (set.status && set.status !== 'new' && !c.started) set.started = now()
    if (set.status) set.closed = set.status === 'closed' ? now() : null
    set.updated = now()
    db.tx(() => {
      db.run(`UPDATE cases SET ${Object.keys(set).map((k) => `${k} = ?`).join(', ')} WHERE id = ?`, ...Object.values(set), c.id)
      if (Object.keys(diff).length) log(a, c.id, 'change', clip(v.score !== undefined ? v.score_reason : v.reason, 1000), diff)
    })
    tell(a, set.status === 'closed' ? 'case.closed' : 'case.updated', c.id, diff)
    return get(c.id)
  }

  /** A message to the others, or a note: something to keep, which is also at the top of the report. */
  function comment(a: Actor, n: unknown, text: unknown, o: { note?: unknown; reply?: unknown; ask?: string } = {}) {
    write(a)
    const c = need(n), t = clip(text, 20_000)
    if (!t) throw new Problem(400, 'The message is empty.')
    const reply = o.reply === undefined || o.reply === null ? undefined : part('activity', n, o.reply).id, data = { ...(o.note ? { note: true } : {}), ...(reply ? { reply } : {}), ...(o.ask ? { ask: o.ask } : {}) }
    db.tx(() => { log(a, c.id, 'comment', t, Object.keys(data).length ? data : undefined); touch(c.id) })
    tell(a, 'comment.added', c.id, { text: t })
    return get(c.id)
  }
  const mine = (a: Actor, e: Row) => !!a.id && e.by_type === a.type && e.by_id === a.id
  const message = (n: unknown, i: unknown) => { const e = part('activity', n, i), data = e.data ? JSON.parse(e.data) : {}; if (e.kind !== 'comment' && e.kind !== 'agent') throw new Problem(400, 'This is not a message.'); if (data.removed) throw new Problem(409, 'This message was removed.'); return { e, data } }
  /** The text can only be changed by who wrote it, and what it said before stays readable. Everybody can make a note of a message. */
  function editComment(a: Actor, n: unknown, i: unknown, v: Row) {
    write(a)
    const { e, data } = message(n, i)
    let t = e.text
    if (v.note !== undefined) { if (v.note) data.note = true; else delete data.note }
    if (v.text !== undefined) {
      t = clip(v.text, 20_000)
      if (!t) throw new Problem(400, 'The message is empty.')
      if (t !== e.text) { if (e.kind !== 'comment' || !mine(a, e)) throw new Problem(403, 'Only who wrote a message can change it.'); data.was = [...(data.was ?? []), { until: now(), text: e.text }].slice(-20) }
    }
    db.run('UPDATE activity SET text = ?, data = ? WHERE id = ?', t, Object.keys(data).length ? JSON.stringify(data) : null, e.id)
    touch(e.case_id); tell(a, 'case.updated', e.case_id)
    return get(n)
  }
  /** The text is really gone, for example a password that somebody pasted. That there was a message stays in the history. */
  function removeComment(a: Actor, n: unknown, i: unknown) {
    write(a)
    const { e } = message(n, i)
    if (!mine(a, e) && !(a.type === 'user' && a.role === 'admin')) throw new Problem(403, 'Only who wrote a message, or an administrator, can remove it.')
    db.run("UPDATE activity SET text = '', data = ? WHERE id = ?", JSON.stringify({ removed: a.name }), e.id)
    touch(e.case_id); tell(a, 'case.updated', e.case_id)
    return get(n)
  }

  function addObservables(a: Actor, n: unknown, input: unknown, quiet = false) {
    write(a)
    const c = need(n), added: Row[] = []
    const items = (Array.isArray(input) ? input : typeof input === 'string' ? input.split(/[\n,;]+|\s{2,}/) : [input]).slice(0, 500)
    db.tx(() => {
      for (const it of items) {
        const o: Row = typeof it === 'object' && it ? it : { value: it }
        const value = refang(clip(o.value, 2000))
        if (!value) continue
        const type = o.type ? one(o.type, TYPES, 'type') : typeOf(value)
        const v = type === 'domain' || type === 'hash' || type === 'email' ? value.toLowerCase() : value
        const r = db.run('INSERT OR IGNORE INTO observables(case_id, type, value, note, created, created_by) VALUES(?, ?, ?, ?, ?, ?)', c.id, type, v, clip(o.note, 500), now(), a.name)
        if (r.changes) added.push({ id: r.id, type, value: v })
      }
      if (added.length && !quiet) { log(a, c.id, 'observables', '', added.slice(0, 20).map((x) => x.value).concat(added.length > 20 ? [`and ${added.length - 20} more`] : [])); touch(c.id) }
    })
    if (added.length) tell(a, 'observable.added', c.id, { added })
    return { added: added.length, observables: added }
  }
  const part = (table: string, n: unknown, i: unknown) => { const r = db.get(`SELECT * FROM ${table} WHERE id = ? AND case_id = ?`, Number(i) || 0, need(n).id); if (!r) throw new Problem(404, 'It is not in this case.'); return r }
  function updateObservable(a: Actor, n: unknown, i: unknown, v: Row) {
    write(a)
    const o = part('observables', n, i)
    db.run('UPDATE observables SET note = ?, verdict = ?, score = ? WHERE id = ?', v.note === undefined ? o.note : clip(v.note, 500), v.verdict === undefined ? o.verdict : v.verdict === null ? null : one(v.verdict, FOUND, 'verdict'), v.score === undefined ? o.score : v.score === null ? null : score(v.score), o.id)
    if (v.verdict !== undefined || v.score !== undefined) log(a, o.case_id, 'change', '', { [o.value]: [null, v.verdict ?? v.score] })
    touch(o.case_id); tell(a, 'case.updated', o.case_id)
    return get(n)
  }
  function removeObservable(a: Actor, n: unknown, i: unknown) { write(a); const o = part('observables', n, i); db.tx(() => { db.run('DELETE FROM observables WHERE id = ?', o.id); log(a, o.case_id, 'removed', o.value); touch(o.case_id) }); tell(a, 'case.updated', o.case_id); return get(n) }

  function addTasks(a: Actor, n: unknown, input: unknown) {
    write(a)
    const c = need(n), l = (Array.isArray(input) ? input : [input]).map((t) => clip(t, 500)).filter(Boolean).slice(0, 50)
    if (!l.length) throw new Problem(400, 'The task is empty.')
    db.tx(() => { for (const t of l) db.run('INSERT INTO tasks(case_id, text, created, created_by) VALUES(?, ?, ?, ?)', c.id, t, now(), a.name); log(a, c.id, 'tasks', '', l); touch(c.id) })
    tell(a, 'case.updated', c.id)
    return get(n)
  }
  function updateTask(a: Actor, n: unknown, i: unknown, v: Row) {
    write(a)
    const t = part('tasks', n, i), done = v.done === undefined ? t.done : v.done ? 1 : 0
    db.run('UPDATE tasks SET text = ?, done = ?, done_by = ? WHERE id = ?', v.text === undefined ? t.text : clip(v.text, 500) || t.text, done, done ? (t.done ? t.done_by : a.name) : null, t.id)
    if (done !== t.done) log(a, t.case_id, done ? 'task.done' : 'task.reopened', t.text)
    touch(t.case_id); tell(a, 'case.updated', t.case_id)
    return get(n)
  }
  function removeTask(a: Actor, n: unknown, i: unknown) { write(a); const t = part('tasks', n, i); db.tx(() => { db.run('DELETE FROM tasks WHERE id = ?', t.id); log(a, t.case_id, 'removed', t.text); touch(t.case_id) }); tell(a, 'case.updated', t.case_id); return get(n) }

  async function addFile(a: Actor, n: unknown, name: unknown, stream: NodeJS.ReadableStream, max: number) {
    write(a)
    const c = need(n), stored = newId(18), to = path.join(filesDir, stored), h = createHash('sha256')
    let size = 0
    try {
      await pipeline(stream, async function* (src) { for await (const b of src as AsyncIterable<Buffer>) { size += b.length; if (size > max) throw new Problem(413, `A file can be up to ${Math.round(max / 1048576)} MB.`); h.update(b); yield b } }, createWriteStream(to, { mode: 0o600 }))
      if (!size) throw new Problem(400, 'The file is empty.')
    } catch (e) { await rm(to, { force: true }); throw e }
    const clean = clip(path.basename(String(name ?? '').replaceAll('\\', '/')).replace(/[\u0000-\u001f\u007f"]/g, ''), 200) || 'file', sha256 = h.digest('hex')
    const r = db.run('INSERT INTO files(case_id, name, size, sha256, stored, created, created_by) VALUES(?, ?, ?, ?, ?, ?, ?)', c.id, clean, size, sha256, stored, now(), a.name)
    log(a, c.id, 'file', clean, { size, sha256 }); touch(c.id)
    tell(a, 'file.added', c.id, { file: r.id })
    return { id: r.id, name: clean, size, sha256 }
  }
  const readFile = (n: unknown, i: unknown) => { const f = part('files', n, i); return { ...f, path: path.join(filesDir, f.stored), stream: () => createReadStream(path.join(filesDir, f.stored)) } as Row }
  async function removeFile(a: Actor, n: unknown, i: unknown) { write(a); const f = part('files', n, i); db.tx(() => { db.run('DELETE FROM files WHERE id = ?', f.id); log(a, f.case_id, 'removed', f.name); touch(f.case_id) }); await rm(path.join(filesDir, f.stored), { force: true }); tell(a, 'case.updated', f.case_id); return get(n) }

  /** Stores what a tool found. Other tools can also write their own results here, through the API or MCP. */
  function recordAnalysis(a: Actor, n: unknown, v: Row) {
    write(a)
    const c = need(n)
    let o: Row | undefined, f: Row | undefined
    if (v.observable_id) o = part('observables', n, v.observable_id)
    else if (v.file_id) f = part('files', n, v.file_id)
    else if (v.value) { const val = refang(clip(v.value, 2000)); addObservables(a, n, [val]); o = db.get('SELECT * FROM observables WHERE case_id = ? AND value = ? COLLATE NOCASE', c.id, val) }
    const name = clip(v.tool, 80)
    if (!name) throw new Problem(400, 'Say which tool this result is from.')
    const s = v.score === undefined || v.score === null ? null : score(v.score), verdict = v.verdict === undefined || v.verdict === null ? null : one(v.verdict, FOUND, 'verdict')
    const r = db.tx(() => {
      const x = db.run('INSERT INTO analyses(case_id, observable_id, file_id, tool, tool_name, status, verdict, score, summary, link, result, at, by_name) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', c.id, o?.id ?? null, f?.id ?? null, clip(v.tool_id, 80) || name, name, 'done', verdict, s, clip(v.summary, 4000), /^https?:\/\//.test(v.link ?? '') ? clip(v.link, 1000) : null, v.result === undefined ? null : clip(JSON.stringify(v.result), 400_000), now(), a.name)
      rate(o, f); log(a, c.id, 'analysis', clip(v.summary, 4000), { tool: name, target: o?.value ?? f?.name ?? null, verdict, score: s }); touch(c.id)
      return x
    })
    tell(a, 'analysis.done', c.id)
    return { id: r.id }
  }
  /** The worst of the newest result of each tool decides. */
  function rate(o?: Row, f?: Row) {
    const t = o ?? f
    if (!t) return
    const l = db.all(`SELECT verdict, score FROM analyses WHERE id IN (SELECT max(id) FROM analyses WHERE ${o ? 'observable_id' : 'file_id'} = ? AND status = 'done' GROUP BY tool)`, t.id)
    const s = l.map((x) => x.score).filter((x) => x !== null), v = FOUND.find((x) => l.some((y) => y.verdict === x)) ?? null
    db.run(`UPDATE ${o ? 'observables' : 'files'} SET verdict = ?, score = ? WHERE id = ?`, v, s.length ? Math.max(...s) : null, t.id)
  }

  async function merge(a: Actor, n: unknown, into: unknown) {
    write(a)
    const c = need(n), t = need(into)
    if (c.id === t.id) throw new Problem(400, 'That is the same case.')
    db.tx(() => {
      for (const o of db.all('SELECT * FROM observables WHERE case_id = ?', c.id)) { const has = db.get('SELECT id FROM observables WHERE case_id = ? AND type = ? AND value = ?', t.id, o.type, o.value); if (has) { db.run('UPDATE analyses SET observable_id = ?, case_id = ? WHERE observable_id = ?', has.id, t.id, o.id); if (db.get("SELECT 1 FROM analyses WHERE observable_id = ? AND status = 'done'", has.id)) rate(has) } else db.run('UPDATE observables SET case_id = ? WHERE id = ?', t.id, o.id) }
      for (const x of ['files', 'tasks', 'analyses', 'activity']) db.run(`UPDATE ${x} SET case_id = ? WHERE case_id = ?`, t.id, c.id)
      db.run('UPDATE cases SET alerts = alerts + ?, updated = ? WHERE id = ?', c.alerts, now(), t.id)
      db.run("UPDATE cases SET status = 'closed', step = NULL, verdict = NULL, closed = ?, updated = ?, alerts = 0 WHERE id = ?", now(), now(), c.id)
      log(a, t.id, 'merged', `Case ${c.id}: ${c.title}`); log(a, c.id, 'moved', `Everything moved to case ${t.id}.`, { into: t.id })
    })
    tell(a, 'case.updated', t.id); tell(a, 'case.updated', c.id)
    return get(t.id)
  }
  async function remove(a: Actor, n: unknown) {
    if (a.role !== 'admin' || a.type !== 'user') throw new Problem(403, 'Only an administrator can delete a case.')
    const c = need(n), f = db.all('SELECT stored FROM files WHERE case_id = ?', c.id)
    db.run('DELETE FROM cases WHERE id = ?', c.id)
    for (const x of f) await rm(path.join(filesDir, x.stored), { force: true })
    tell(a, 'case.deleted', c.id)
    return { deleted: c.id }
  }

  function numbers() {
    const since = new Date(Date.now() - 30 * 86400_000).toISOString()
    const mid = (l: number[]) => (l.length ? l.sort((x, y) => x - y)[Math.floor((l.length - 1) / 2)] : null)
    const mins = (r: Row[], k: string) => mid(r.filter((x) => x[k]).map((x) => (Date.parse(x[k]) - Date.parse(x.created)) / 60_000))
    const recent = db.all('SELECT * FROM cases WHERE created >= ?', since), closed = db.all('SELECT * FROM cases WHERE closed >= ?', since)
    const days = Array.from({ length: 30 }, (_, i) => new Date(Date.now() - (29 - i) * 86400_000).toISOString().slice(0, 10))
    return {
      open: Object.fromEntries(SEVERITIES.map((s) => [s, db.get("SELECT count(*) n FROM cases WHERE status <> 'closed' AND severity = ?", s)!.n])), unassigned: db.get("SELECT count(*) n FROM cases WHERE status <> 'closed' AND assignee IS NULL")!.n, oldest: db.get("SELECT id, title, created FROM cases WHERE status <> 'closed' ORDER BY created LIMIT 1") ?? null,
      first_response_minutes: mins(recent, 'started'), close_minutes: mins(closed, 'closed'), days: days.map((d) => ({ day: d, created: recent.filter((c) => c.created.startsWith(d)).length, closed: closed.filter((c) => c.closed.startsWith(d)).length })),
      verdicts: Object.fromEntries(VERDICTS.map((v) => [v, closed.filter((c) => c.verdict === v).length])),
      sources: db.all("SELECT source, count(*) cases, sum(alerts) alerts, sum(verdict = 'false_positive') false_positives, sum(status = 'closed' AND verdict IS NOT NULL) closed FROM cases WHERE created >= ? GROUP BY source ORDER BY cases DESC LIMIT 12", since),
      analysts: db.all("SELECT u.name, sum(c.status <> 'closed') open, sum(c.closed >= ?) closed FROM users u JOIN cases c ON c.assignee = u.id GROUP BY u.id ORDER BY open DESC", since),
    }
  }

  function report(n: unknown) {
    const c = get(n) as Row, look = readLook(db), line = (s: unknown) => String(s ?? '').replace(/\s+/g, ' ').replace(/\|/g, '\\|')
    const t = (s: string) => s.slice(0, 16).replace('T', ' '), sev = (s: string) => look.severity.levels[s]?.name ?? s, stat = (s: string) => look.steps.find((x: Row) => x.id === s)?.name ?? look.statuses[s] ?? s, verd = (s: string | null) => (s ? look.verdicts[s]?.name ?? s : 'not decided'), yes = (v: unknown) => (v === true ? 'yes' : v === false ? 'no' : v)
    const val = (k: string, v: any) => (v === null || v === undefined || v === '' ? 'none' : k === 'severity' ? sev(v) : k === 'status' ? stat(v) : k === 'verdict' ? verd(v) : Array.isArray(v) ? v.join(', ') || 'none' : String(yes(v)))
    const notes = c.activity.filter((e: Row) => e.data?.note)
    return [`# Case ${c.id}: ${line(c.title)}`, '', `| | |`, `|---|---|`, `| Severity | ${line(sev(c.severity))} |`, `| Status | ${line(stat(c.step ?? c.status))} |`, `| Verdict | ${line(verd(c.verdict))} |`, `| Risk score | ${c.score ?? 'none'}${c.score_reason ? `, ${line(c.score_reason)}` : ''} |`, `| Analyst | ${c.assignee_name ?? 'nobody'} |`, `| Opened | ${t(c.created)} UTC |`, ...(c.closed ? [`| Closed | ${t(c.closed)} UTC |`] : []), ...look.fields.filter((f: Row) => c.fields[f.id] !== undefined).map((f: Row) => `| ${line(f.name)} | ${line(yes(c.fields[f.id]))} |`), '', ...(c.description ? ['## What happened', '', c.description, ''] : []),
      ...(notes.length ? ['## Notes', '', ...notes.map((e: Row) => `- ${line(e.text)} (${e.by_name}, ${t(e.at)})`), ''] : []),
      ...(c.observables.length ? ['## Indicators', '', '| Type | Value | Verdict | Score | Note |', '|---|---|---|---|---|', ...c.observables.map((o: Row) => `| ${o.type} | \`${line(o.value).replace(/\./g, '[.]').replace(/^http/i, 'hxxp')}\` | ${o.verdict ?? ''} | ${o.score ?? ''} | ${line(o.note)} |`), ''] : []),
      ...(c.files.length ? ['## Files', '', '| Name | SHA-256 | Verdict | Score |', '|---|---|---|---|', ...c.files.map((f: Row) => `| ${line(f.name)} | \`${f.sha256}\` | ${f.verdict ?? ''} | ${f.score ?? ''} |`), ''] : []),
      ...(c.tasks.length ? ['## Tasks', '', ...c.tasks.map((x: Row) => `- [${x.done ? 'x' : ' '}] ${line(x.text)}`), ''] : []),
      '## History (UTC)', '', ...c.activity.map((e: Row) => `- **${t(e.at)}** ${e.by_name}: ${e.data?.removed ? `message removed by ${e.data.removed}` : e.kind === 'change' ? Object.entries(e.data as Row).map(([k, v]) => (k === 'description' ? 'description edited' : `${k.replace(/^field:/, '')} ${val(k, (v as any)[0])} → ${val(k, (v as any)[1])}`)).join(', ') : e.kind === 'comment' ? '' : e.kind}${e.text ? ` ${line(e.text)}` : ''}${e.kind === 'analysis' ? ` (${e.data.tool}, ${e.data.target ?? 'case'}: ${e.data.verdict ?? ''} ${e.data.score ?? ''})` : ''}`), ''].join('\n')
  }
  return { on: (f: (e: Event, by: Actor) => void) => { listeners.push(f) }, tell, log, need, part, list, get, create, alert, update, comment, editComment, removeComment, addObservables, updateObservable, removeObservable, addTasks, updateTask, removeTask, addFile, readFile, removeFile, recordAnalysis, rate, merge, remove, numbers, report, touch, write }
}
export type Cases = ReturnType<typeof makeCases>
