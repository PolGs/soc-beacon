// Dashboards: which widgets they have, how large they are and what each one shows. The numbers come from stats.ts.
import { SEVERITIES, STATUSES } from './look.ts'
import { Problem, type Row } from './db.ts'

export const METRICS = ['open', 'urgent', 'unassigned', 'late', 'opened', 'closed', 'alerts', 'first_response', 'close', 'in_time', 'false_alarms']
const days = [1, 7, 14, 30, 90, 180, 365]
/** For each kind: the size it starts with, the smallest size, and its options. The first choice is the usual one. */
export const KINDS: Record<string, { w: number; h: number; min: [number, number]; options: Record<string, (string | number | boolean)[]> }> = {
  number: { w: 3, h: 3, min: [2, 2], options: { metric: METRICS, days: [30, ...days], chart: [true, false] } },
  trend: { w: 8, h: 6, min: [4, 4], options: { style: ['bars', 'lines', 'severity'], days: [30, ...days] } },
  severity: { w: 4, h: 6, min: [3, 3], options: { style: ['rows', 'ring', 'tiles', 'strip'] } },
  flow: { w: 6, h: 3, min: [4, 3], options: {} },
  cases: { w: 6, h: 8, min: [4, 4], options: { who: ['all', 'me', 'none'], severity: ['', ...SEVERITIES], status: ['active', ...STATUSES], sort: ['priority', 'newest', 'updated'], limit: [8, 5, 12, 20] } },
  verdicts: { w: 4, h: 6, min: [3, 3], options: { style: ['ring', 'rows', 'strip'], days: [30, ...days] } },
  sources: { w: 6, h: 6, min: [4, 4], options: { days: [30, ...days] } },
  analysts: { w: 6, h: 6, min: [4, 4], options: { days: [30, ...days] } },
  heat: { w: 6, h: 6, min: [5, 5], options: { days: [30, ...days] } },
  activity: { w: 4, h: 8, min: [3, 4], options: { limit: [20, 10, 40] } },
  indicators: { w: 6, h: 6, min: [4, 4], options: { days: [30, ...days] } },
  tags: { w: 4, h: 6, min: [3, 3], options: { days: [30, ...days] } },
  agents: { w: 4, h: 5, min: [3, 3], options: { days: [30, ...days] } },
  note: { w: 4, h: 4, min: [2, 2], options: {} },
}
const W = (kind: string, w: number, h: number, set: Row = {}, name = '') => ({ id: '', kind, w, h, name, set })
export const BOARDS: Row[] = [
  { id: 'overview', name: 'Overview', widgets: [
    W('number', 3, 3, { metric: 'open' }), W('number', 3, 3, { metric: 'unassigned' }), W('number', 3, 3, { metric: 'first_response' }), W('number', 3, 3, { metric: 'false_alarms' }),
    W('trend', 8, 6), W('severity', 4, 6), W('flow', 12, 3), W('cases', 7, 8, { severity: '', sort: 'priority' }), W('activity', 5, 8), W('sources', 6, 6), W('heat', 6, 6)] },
  { id: 'shift', name: 'Shift', widgets: [
    W('number', 4, 3, { metric: 'urgent', days: 7 }), W('number', 4, 3, { metric: 'unassigned', days: 7 }), W('number', 4, 3, { metric: 'opened', days: 1 }),
    W('cases', 7, 9, { who: 'none' }, 'Nobody has these'), W('analysts', 5, 9, { days: 7 }), W('note', 12, 4, { text: '**For the next shift**\n\nWrite here what the next person should know.' })] },
  { id: 'month', name: 'Month', widgets: [
    W('number', 3, 3, { metric: 'opened', days: 30 }), W('number', 3, 3, { metric: 'closed', days: 30 }), W('number', 3, 3, { metric: 'close', days: 30 }), W('number', 3, 3, { metric: 'false_alarms', days: 30 }),
    W('trend', 12, 6, { style: 'severity', days: 90 }), W('verdicts', 4, 6), W('sources', 8, 6), W('indicators', 6, 6), W('tags', 6, 6)] },
]
const text = (v: unknown, n: number) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, n), whole = (v: unknown, min: number, max: number, d: number) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : d }

/** Cleans what comes in and what is read. Unknown kinds and options of other versions are left out. */
export function cleanBoards(v: unknown): Row[] {
  if (!Array.isArray(v)) throw new Problem(400, 'A list of dashboards is missing.')
  if (v.length > 20) throw new Problem(400, 'No more than 20 dashboards.')
  const ids = new Set<string>()
  const id = (x: unknown, p: string) => { let s = typeof x === 'string' && /^[\w-]{1,40}$/.test(x) ? x : '', i = ids.size; while (!s || ids.has(s)) s = p + ++i; ids.add(s); return s }
  return v.map((b: any) => {
    const l = Array.isArray(b?.widgets) ? b.widgets.filter((w: any) => Object.hasOwn(KINDS, w?.kind)) : []
    if (l.length > 40) throw new Problem(400, 'No more than 40 widgets on a dashboard.')
    return { id: id(b?.id, 'b'), name: text(b?.name, 40) || 'Dashboard', widgets: l.map((w: any) => {
      const k = KINDS[w.kind], set = Object.fromEntries(Object.entries(k.options).map(([n, c]) => [n, c.includes(w.set?.[n]) ? w.set[n] : c[0]]))
      if (w.kind === 'note') set.text = String(w.set?.text ?? '').replace(/\u0000/g, '').slice(0, 4000)
      return { id: id(w.id, 'w'), kind: w.kind, name: text(w.name, 60), w: whole(w.w, k.min[0], 12, k.w), h: whole(w.h, k.min[1], 16, k.h), set }
    }) }
  })
}
