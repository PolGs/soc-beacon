// How a team wants its cases: names and looks of severities, the risk score, own steps, own fields, time limits, and what is where on the page.
// Only names, looks and additions can change. What is stored and what the API takes ("critical", "open", "true_positive") stays the same for everybody.
import { Problem, type Db, type Row } from './db.ts'

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical']
export const STATUSES = ['new', 'open', 'waiting', 'closed']
export const VERDICTS = ['true_positive', 'harmless', 'false_positive']
export const TONES = ['red', 'orange', 'amber', 'green', 'teal', 'blue', 'violet', 'pink', 'grey']
export const SEVERITY_STYLES = ['signs', 'labels', 'codes', 'arrows', 'dial', 'bars']
export const SCORE_STYLES = ['ring', 'gauge', 'scale', 'blocks', 'bar', 'number']
export const FIELD_TYPES = ['text', 'number', 'choice', 'yesno', 'date', 'link']
export const SECTIONS = ['summary', 'talk', 'observables', 'files', 'results', 'tasks', 'agents', 'fields', 'facts']
export const COLUMNS = ['score', 'status', 'time', 'assignee', 'age']

export const LOOK: Row = {
  severity: {
    style: 'signs', levels: {
      critical: { name: 'Critical', short: 'P1', tone: 'red', on: true }, high: { name: 'High', short: 'P2', tone: 'orange', on: true }, medium: { name: 'Medium', short: 'P3', tone: 'amber', on: true },
      low: { name: 'Low', short: 'P4', tone: 'grey', on: true }, info: { name: 'Info', short: 'P5', tone: 'blue', on: false },
    },
  },
  score: { style: 'ring', max: 100, odd: 30, bad: 70, words: ['Low', 'Raised', 'High'] },
  statuses: { new: 'New', open: 'Working on it', waiting: 'Waiting', closed: 'Closed' },
  verdicts: {
    true_positive: { name: 'Real attack', about: 'Somebody attacked you, whether it worked or not.' },
    harmless: { name: 'Happened, but allowed', about: 'The alert was right, but somebody was allowed to do it. For example a test.' },
    false_positive: { name: 'False alarm', about: 'The alert was wrong. Its rule should change.' },
  },
  steps: [], fields: [],
  times: { on: false, start: { critical: 15, high: 60, medium: 480, low: 1440, info: 0 }, close: { critical: 480, high: 1440, medium: 4320, low: 10080, info: 0 } },
  page: { main: ['summary', 'talk'], side: ['tasks', 'observables', 'files', 'results', 'fields', 'agents', 'facts'], talk: 'bubbles' },
  list: { columns: ['score', 'status', 'assignee', 'age'], dense: false, group: true },
}

const text = (v: unknown, n: number) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, n)
const from = (v: unknown, l: string[], d: string) => (typeof v === 'string' && l.includes(v) ? v : d)
const whole = (v: unknown, min: number, max: number, d: number) => { const n = Math.round(Number(v)); return v === '' || v === null || !Number.isFinite(n) ? d : Math.min(max, Math.max(min, n)) }
const some = (v: unknown, l: string[], d: string[]) => (Array.isArray(v) ? [...new Set(v.filter((x) => l.includes(x)))] as string[] : d)
const slug = (v: unknown, name: string, taken: string[]) => {
  const s = typeof v === 'string' && /^[a-z0-9_]{1,40}$/.test(v) ? v : name.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 30) || 'x'
  if (v === s && taken.includes(s)) throw new Problem(400, `Two entries have the id “${s}”.`)
  for (let i = 1, x = s; ; x = `${s}_${++i}`) if (!taken.includes(x)) { taken.push(x); return x }
}

/** Also fills in what an older version did not have, so it cleans what comes in and what is read. */
export function cleanLook(v: any): Row {
  const x = v && typeof v === 'object' && !Array.isArray(v) ? v : {}, g = (k: string) => (x[k] && typeof x[k] === 'object' ? x[k] : {}) as Row, sev = g('severity'), sc = g('score'), st = g('statuses'), ve = g('verdicts'), ti = g('times'), pa = g('page'), li = g('list')
  const levels = Object.fromEntries(Object.entries(LOOK.severity.levels as Row).map(([k, d]) => { const l = sev.levels?.[k] ?? {}; return [k, { name: text(l.name, 24) || d.name, short: text(l.short, 4) || d.short, tone: from(l.tone, TONES, d.tone), on: typeof l.on === 'boolean' ? l.on : d.on }] }))
  if (!Object.values(levels).some((l: any) => l.on)) throw new Problem(400, 'At least one severity has to be on.')
  const odd = whole(sc.odd, 1, 99, LOOK.score.odd), bad = whole(sc.bad, 2, 100, LOOK.score.bad)
  if (bad <= odd) throw new Problem(400, 'The highest band of the score has to begin above the middle one.')
  const list = (l: unknown, max: number, what: string) => { const a = Array.isArray(l) ? l : []; if (a.length > max) throw new Problem(400, `No more than ${max} ${what}.`); return a as Row[] }
  const ids = [...STATUSES, 'active', 'all'], fids: string[] = []
  const steps = list(x.steps, 30, 'steps').map((s) => { const name = text(s?.name, 40); if (!name) throw new Problem(400, 'A step needs a name.'); return { id: slug(s.id, name, ids), name, status: from(s.status, ['new', 'open', 'waiting'], 'open') } })
  const fields = list(x.fields, 40, 'fields').map((f) => {
    const name = text(f?.name, 60), type = from(f?.type, FIELD_TYPES, 'text'), options = type === 'choice' ? [...new Set(list(f.options, 100, 'choices').map((o) => text(o, 80)).filter(Boolean))] : []
    if (!name) throw new Problem(400, 'A field needs a name.')
    if (type === 'choice' && !options.length) throw new Problem(400, `Write the choices of “${name}”.`)
    return { id: slug(f.id, name, fids), name, type, options, need: !!f.need, list: !!f.list }
  })
  const main = some(pa.main, SECTIONS, LOOK.page.main), side = some(pa.side, SECTIONS, LOOK.page.side).filter((s) => !main.includes(s))
  const mins = (k: 'start' | 'close') => Object.fromEntries(SEVERITIES.map((s) => [s, whole(ti[k]?.[s], 0, 525_600, LOOK.times[k][s])]))
  return {
    severity: { style: from(sev.style, SEVERITY_STYLES, LOOK.severity.style), levels },
    score: { style: from(sc.style, SCORE_STYLES, LOOK.score.style), max: [5, 10, 100].includes(Number(sc.max)) ? Number(sc.max) : 100, odd, bad, words: LOOK.score.words.map((d: string, i: number) => text(sc.words?.[i], 20) || d) },
    statuses: Object.fromEntries(STATUSES.map((k) => [k, text(st[k], 40) || LOOK.statuses[k]])),
    verdicts: Object.fromEntries(VERDICTS.map((k) => [k, { name: text(ve[k]?.name, 60) || LOOK.verdicts[k].name, about: text(ve[k]?.about, 200) || LOOK.verdicts[k].about }])),
    steps, fields, times: { on: !!ti.on, start: mins('start'), close: mins('close') },
    page: { main, side, talk: from(pa.talk, ['bubbles', 'lines'], 'bubbles') },
    list: { columns: some(li.columns, COLUMNS, LOOK.list.columns), dense: !!li.dense, group: typeof li.group === 'boolean' ? li.group : true },
  }
}
export const readLook = (db: Db) => cleanLook(db.setting('look', LOOK))

/** The value of an own field as it is stored. null removes it. */
export function fieldValue(f: Row, v: unknown): string | number | boolean | null {
  if (v === null || v === undefined || v === '') return null
  const no = (why: string) => new Problem(400, `“${f.name}” has to be ${why}.`)
  if (f.type === 'number') { const n = Number(v); if (typeof v === 'boolean' || !Number.isFinite(n)) throw no('a number'); return n }
  if (f.type === 'yesno') { if (v === true || v === 'yes' || v === 'true') return true; if (v === false || v === 'no' || v === 'false') return false; throw no('yes or no') }
  const s = String(v).replace(/\u0000/g, '').trim().slice(0, 2000)
  if (f.type === 'choice') { const o = f.options.find((x: string) => x.toLowerCase() === s.toLowerCase()); if (!o) throw no(`one of: ${f.options.join(', ')}`); return o }
  if (f.type === 'date' && !(/^\d{4}-\d\d-\d\d$/.test(s) && !Number.isNaN(Date.parse(s)))) throw no('a date such as 2026-12-31')
  if (f.type === 'link' && !/^https?:\/\/\S+$/.test(s)) throw no('an address that begins with https://')
  return s || null
}
