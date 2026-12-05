// What programs and AI agents can do, in one list. The MCP server and the agents inside SOC Beacon both use it.
import { readFile } from 'node:fs/promises'
import type { Actor } from './auth.ts'
import { FOUND, SEVERITIES, STATUSES, TYPES, VERDICTS, type Cases } from './cases.ts'
import { Problem, type Row } from './db.ts'
import type { Tools } from './tools.ts'

export interface Op { name: string; label: string; about: string; write?: boolean; tool?: string; input: { properties: Record<string, Row>; required?: string[] }; run: (a: Actor, v: Row) => unknown }
const s = (description: string, more: Row = {}) => ({ type: 'string', description, ...more })
const num = (description: string) => ({ type: 'integer', description })
const CASE = num('Number of the case')

/** Small enough for a model to read: no raw results, and long texts are cut. */
export function brief(c: any) {
  const cut = (t: string, n: number) => (t && t.length > n ? t.slice(0, n) + '… (cut)' : t)
  return {
    case: c.id, title: c.title, severity: c.severity, status: c.step ?? c.status, verdict: c.verdict, fields: Object.keys(c.fields).length ? c.fields : undefined, score: c.score, score_by: c.score_by, score_reason: c.score_reason, analyst: c.assignee_name, source: c.source, tags: c.tags, alerts: c.alerts, created: c.created, closed: c.closed, description: cut(c.description, 6000),
    observables: c.observables.slice(0, 100).map((o: Row) => ({ id: o.id, type: o.type, value: o.value, verdict: o.verdict, score: o.score, note: o.note || undefined, also_in_cases: o.also.length ? o.also : undefined })),
    files: c.files.map((f: Row) => ({ id: f.id, name: f.name, size: f.size, sha256: f.sha256, verdict: f.verdict, score: f.score })), tasks: c.tasks.map((t: Row) => ({ id: t.id, text: t.text, done: t.done })),
    analyses: c.analyses.slice(0, 40).map((x: Row) => ({ tool: x.tool_name, target: c.observables.find((o: Row) => o.id === x.observable_id)?.value ?? c.files.find((f: Row) => f.id === x.file_id)?.name, status: x.status, verdict: x.verdict, score: x.score, summary: cut(x.summary, 800) })),
    history: c.activity.slice(-60).map((e: Row) => ({ at: e.at, by: e.by_name, what: e.data?.note ? 'note' : e.kind, text: cut(e.text, 2000) || undefined, data: e.kind === 'alert' ? { source: e.data?.source, description: cut(e.data?.description, 1500), raw: cut(e.data?.raw, 3000) } : e.kind === 'change' ? e.data : undefined })),
  }
}

export function makeOps(cases: Cases, tools: Tools, look: () => Row) {
  /** Read again each time, because the team can add its own steps and fields */
  const own = (): Op[] => {
    const l = look(), STEPS = l.steps.map((x: Row) => x.id), says = l.steps.length ? `. Own steps of this team: ${l.steps.map((x: Row) => `${x.id} (${x.name}, part of ${x.status})`).join(', ')}` : ''
    const FIELDS: Record<string, Row> = l.fields.length ? { fields: { type: 'object', description: 'Own fields of this team. Send only what changes', additionalProperties: false, properties: Object.fromEntries(l.fields.map((f: Row) => [f.id, { type: f.type === 'number' ? 'number' : f.type === 'yesno' ? 'boolean' : 'string', description: f.name + (f.type === 'date' ? ', as 2026-12-31' : f.type === 'link' ? ', an https address' : ''), ...(f.options.length ? { enum: f.options } : {}) }])) } } : {}
    return [
    { name: 'list_cases', label: 'Search cases', about: 'Lists cases. Without filters it lists every case that is not closed, the most urgent first. "query" searches titles, descriptions, comments, file names and observables, so it answers “have we seen this address before?” (use status "all").', input: { properties: { query: s('Text, address, domain, hash or case number'), status: s('active (default), all, or one of the statuses', { enum: ['active', 'all', ...STATUSES, ...STEPS] }), severity: s('Only this severity', { enum: SEVERITIES }), assignee: s('User name, or "none" for cases nobody took'), tag: s('Only with this tag'), limit: num('How many, up to 50') } }, run: (a, v) => { const r = cases.list({ q: v.query, status: v.status, severity: v.severity, assignee: v.assignee, tag: v.tag, limit: Math.min(50, v.limit || 20) }); return { total: r.total, cases: r.cases.map((c: any) => ({ case: c.id, title: c.title, severity: c.severity, status: c.step ?? c.status, verdict: c.verdict, score: c.score, analyst: c.assignee_name, source: c.source, tags: c.tags, alerts: c.alerts, created: c.created, updated: c.updated })) } } },
    { name: 'get_case', label: 'Read a case', about: 'Reads one case: description, alerts, observables with scores, files, tasks, results of tools and the last 60 entries of its history.', input: { properties: { case: CASE }, required: ['case'] }, run: (_a, v) => brief(cases.get(v.case)) },
    { name: 'read_file', label: 'Read text files', about: 'Reads a text file of a case, for example a log or an email. Up to 20,000 characters at a time.', input: { properties: { case: CASE, file: num('id of the file, from get_case'), offset: num('First character, 0 is the beginning') }, required: ['case', 'file'] }, run: async (_a, v) => { const f = cases.readFile(v.case, v.file), from = Math.max(0, v.offset || 0); if (f.size > 20_000_000) throw new Problem(413, 'This file is too large to read.'); const b = await readFile(f.path); if (b.subarray(0, 4000).includes(0)) throw new Problem(400, 'This is not a text file.'); const t = b.toString('utf8'); return { name: f.name, characters: t.length, from, text: t.slice(from, from + 20_000) } } },
    { name: 'create_case', label: 'Open a new case', write: true, about: 'Opens a case. With "key", an open case with the same key gets the alert instead, so the same problem does not open two cases.', input: { properties: { title: s('One line that says what happened'), description: s('Details, plain text or Markdown'), severity: s('How bad it could be', { enum: SEVERITIES }), source: s('Where it comes from'), key: s('Same key, same case'), tags: { type: 'array', items: { type: 'string' } }, observables: { type: 'array', items: { type: 'string' }, description: 'Addresses, domains, links, hashes, emails' }, ...FIELDS }, required: ['title'] }, run: (a, v) => cases.alert(a, v) },
    { name: 'update_case', label: 'Change severity, status, verdict, analyst, tags or own fields', write: true, about: 'Changes a case. Send only what changes. Closing needs a verdict.', input: { properties: { case: CASE, title: s('New title'), description: s('New description. It replaces the old one'), severity: s('How bad it is', { enum: SEVERITIES }), status: s('new, open (somebody works on it), waiting (for somebody else) or closed' + says, { enum: [...STATUSES, ...STEPS] }), verdict: s('true_positive: a real attack. harmless: it happened, but it was allowed. false_positive: the alert was wrong', { enum: VERDICTS }), assignee: s('User name of the analyst'), tags: { type: 'array', items: { type: 'string' }, description: 'All tags. It replaces the old ones' }, ...FIELDS, reason: s('Why, in one sentence') }, required: ['case'] }, run: (a, v) => brief(cases.update(a, v.case, pick(v, ['title', 'description', 'severity', 'status', 'verdict', 'assignee', 'tags', 'fields', 'reason']))) },
    { name: 'set_score', label: 'Set the risk score', write: true, about: 'Sets the risk score of a case, 0 to 100, higher is worse. Without a score of its own a case shows the worst score of its observables and files.', input: { properties: { case: CASE, score: num('0 to 100'), reason: s('The evidence behind it, in one or two sentences') }, required: ['case', 'score', 'reason'] }, run: (a, v) => brief(cases.update(a, v.case, { score: v.score, score_reason: v.reason })) },
    { name: 'add_comment', label: 'Write a message', write: true, about: 'Writes a message into the conversation of a case. Markdown works.', input: { properties: { case: CASE, text: s('The message'), note: { type: 'boolean', description: 'true for something to keep: it is marked, and it is at the top of the report' } }, required: ['case', 'text'] }, run: (a, v) => { cases.comment(a, v.case, v.text, { note: v.note }); return { ok: true } } },
    { name: 'add_observables', label: 'Add observables', write: true, about: 'Adds addresses, domains, links, hashes, emails, host names or user names to a case. The type is found by itself.', input: { properties: { case: CASE, observables: { type: 'array', items: { type: 'object', properties: { value: s('The value. hxxp and [.] are repaired'), type: s('Only if it cannot be seen from the value', { enum: TYPES }), note: s('Where it was seen') }, required: ['value'] } } }, required: ['case', 'observables'] }, run: (a, v) => cases.addObservables(a, v.case, v.observables) },
    { name: 'add_tasks', label: 'Add tasks', write: true, about: 'Adds steps for the analysts to the task list of a case.', input: { properties: { case: CASE, tasks: { type: 'array', items: { type: 'string' } } }, required: ['case', 'tasks'] }, run: (a, v) => { cases.addTasks(a, v.case, v.tasks); return { ok: true } } },
    { name: 'finish_task', label: 'Tick off a task', write: true, about: 'Marks a task as done.', input: { properties: { case: CASE, task: num('id of the task, from get_case') }, required: ['case', 'task'] }, run: (a, v) => { cases.updateTask(a, v.case, v.task, { done: true }); return { ok: true } } },
    { name: 'record_analysis', label: 'Store a result from another tool', write: true, about: 'Stores what another tool found, with its score. The observable is added if it is new. Without "value" the result is about the whole case.', input: { properties: { case: CASE, tool: s('Name of the tool'), value: s('What was checked'), verdict: s('What it found', { enum: FOUND }), score: num('0 to 100, higher is worse'), summary: s('The result in a few sentences'), link: s('Address of the full report') }, required: ['case', 'tool', 'summary'] }, run: (a, v) => cases.recordAnalysis(a, v.case, pick(v, ['tool', 'value', 'verdict', 'score', 'summary', 'link'])) },
    ]
  }
  /** One more per tool that is switched on */
  const all = (): Op[] => [...own(), ...tools.available().map((t): Op => {
    const file = t.accepts.includes('file')
    return {
      name: 'check_' + t.id.replace(/[^\w-]/g, '_'), tool: t.id, label: `Use ${t.name}`, about: `${t.name}: ${t.about || 'an external tool.'} Checks ${file ? 'a file' : t.accepts.join(', ')} of the case and waits for the result, which is stored with the case. The value leaves this system.`, input: { properties: { case: CASE, ...(file ? { file: num('id of the file, from get_case') } : { observable: num('id of the observable, from get_case') }) }, required: ['case', file ? 'file' : 'observable'] },
      run: async (a, v) => { const r = await tools.start(a, v.case, t.id, file ? { file: v.file } : { observable: v.observable }).done as Row; const raw = JSON.stringify(r.result ?? null); return { status: r.status, verdict: r.verdict, score: r.score, summary: r.summary, link: r.link, result: raw.length > 12_000 ? raw.slice(0, 12_000) + '… (cut)' : r.result } },
    }
  })]
  return { all, find: (name: string) => { const o = all().find((x) => x.name === name); if (!o) throw new Problem(404, `There is no tool ${name}.`); return o } }
}
export type Ops = ReturnType<typeof makeOps>
const pick = (v: Row, keys: string[]) => Object.fromEntries(keys.filter((k) => v[k] !== undefined).map((k) => [k, v[k]]))
export const schema = (o: Op, without: string[] = []) => ({ type: 'object' as const, properties: Object.fromEntries(Object.entries(o.input.properties).filter(([k]) => !without.includes(k))), required: (o.input.required ?? []).filter((k) => !without.includes(k)), additionalProperties: false })
/** Models and programs make mistakes: say which one instead of writing nonsense into a case. */
export function validate(o: Op, v: unknown): Row {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Problem(400, 'The input has to be an object.')
  for (const k of o.input.required ?? []) if ((v as Row)[k] === undefined) throw new Problem(400, `“${k}” is missing.`)
  for (const [k, x] of Object.entries(v as Row)) {
    const p = o.input.properties[k]
    if (!p) throw new Problem(400, `“${k}” is not known. Use: ${Object.keys(o.input.properties).join(', ')}.`)
    const ok = p.type === 'integer' ? Number.isInteger(x) : p.type === 'array' ? Array.isArray(x) : typeof x === p.type
    if (!ok) throw new Problem(400, `“${k}” has to be ${p.type === 'integer' ? 'a whole number' : p.type === 'array' ? 'a list' : 'a ' + p.type}.`)
    if (p.enum && !p.enum.includes(x)) throw new Problem(400, `“${k}” has to be one of: ${p.enum.join(', ')}.`)
  }
  return v as Row
}
