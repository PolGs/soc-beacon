// The numbers behind the dashboard, for a number of days and compared with the same number of days before.
import { SEVERITIES, STATUSES, VERDICTS, readLook } from './look.ts'
import type { Db, Row } from './db.ts'

const DAY = 86400_000
const middle = (l: number[]) => (l.length ? l.sort((a, b) => a - b)[Math.floor((l.length - 1) / 2)] : null)
const minutes = (r: Row[], k: string) => middle(r.filter((c) => c[k]).map((c) => (Date.parse(c[k]) - Date.parse(c.created)) / 60_000))
const zero = () => Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<string, number>

/** tz: minutes to add to UTC, so that days and hours are those of the person who looks */
export function stats(db: Db, q: Row = {}) {
  const span = Math.min(365, Math.max(1, Math.round(Number(q.days)) || 30)), tz = Math.min(840, Math.max(-840, Math.round(Number(q.tz)) || 0))
  const now = Date.now(), look = readLook(db), local = (t: string) => new Date(Date.parse(t) + tz * 60_000)
  // Whole days: today and the days before it
  const first = Math.floor((now + tz * 60_000) / DAY) * DAY - tz * 60_000 - (span - 1) * DAY, since = new Date(first).toISOString(), before = new Date(first - span * DAY).toISOString()
  const some = 'id, severity, status, step, verdict, assignee, source, alerts, tags, created, started, closed'
  const made = db.all(`SELECT ${some} FROM cases WHERE created >= ?`, before), done = db.all(`SELECT ${some} FROM cases WHERE closed >= ?`, before), open = db.all(`SELECT ${some} FROM cases WHERE status <> 'closed'`)
  const part = (l: Row[], k: string) => [l.filter((c) => c[k] >= since), l.filter((c) => c[k] < since)], [opened, openedOld] = part(made, 'created'), [closed, closedOld] = part(done, 'closed')
  const share = (l: Row[]) => { const x = l.filter((c) => c.verdict); return x.length ? Math.round((x.filter((c) => c.verdict === 'false_positive').length / x.length) * 100) : null }
  const limit = (c: Row) => { const k = !c.started && look.times.start[c.severity] > 0 ? 'start' : 'close', m = look.times[k][c.severity]; return look.times.on && m ? Date.parse(c.created) + m * 60_000 : null }
  const inTime = (l: Row[]) => { const x = l.filter((c) => look.times.close[c.severity] > 0); return look.times.on && x.length ? Math.round((x.filter((c) => Date.parse(c.closed) - Date.parse(c.created) <= look.times.close[c.severity] * 60_000).length / x.length) * 100) : null }
  const days = Array.from({ length: span }, (_, i) => ({ day: new Date(first + tz * 60_000 + i * DAY).toISOString().slice(0, 10), opened: 0, closed: 0, severity: zero() })), at = new Map(days.map((d) => [d.day, d]))
  const heat = Array.from({ length: 7 }, () => Array(24).fill(0) as number[])
  for (const c of opened) { const t = local(c.created), d = at.get(t.toISOString().slice(0, 10)); if (d) { d.opened++; d.severity[c.severity]++ } heat[(t.getUTCDay() + 6) % 7][t.getUTCHours()]++ }
  for (const c of closed) { const d = at.get(local(c.closed).toISOString().slice(0, 10)); if (d) d.closed++ }
  const by = (l: Row[], k: (c: Row) => string[]) => { const m = new Map<string, Row[]>(); for (const c of l) for (const x of k(c)) m.set(x, [...(m.get(x) ?? []), c]); return m }
  const levels = (l: Row[]) => { const z = zero(); for (const c of l) z[c.severity]++; return z }
  const places = [...STATUSES.filter((s) => s !== 'closed'), ...look.steps.map((s: Row) => s.id)]
  const people = db.all("SELECT id, name FROM users WHERE disabled = 0 AND role <> 'reader' ORDER BY name"), has = by(open, (c) => [c.assignee ?? '']), did = by(closed, (c) => [c.assignee ?? ''])
  return {
    days: span, since, opened: opened.length, opened_before: openedOld.length, closed: closed.length, closed_before: closedOld.length, alerts: opened.reduce((n, c) => n + c.alerts, 0),
    open: open.length, severity: levels(open), places: Object.fromEntries(places.map((p) => [p, open.filter((c) => (c.step ?? c.status) === p).length])), unassigned: open.filter((c) => !c.assignee).length, urgent: open.filter((c) => c.severity === 'critical' || c.severity === 'high').length,
    late: look.times.on ? open.filter((c) => { const t = limit(c); return t !== null && t < now }).length : null, in_time: inTime(closed), in_time_before: inTime(closedOld),
    first_response: minutes(opened, 'started'), first_response_before: minutes(openedOld, 'started'), close: minutes(closed, 'closed'), close_before: minutes(closedOld, 'closed'), false_alarms: share(closed), false_alarms_before: share(closedOld),
    series: days, heat, verdicts: Object.fromEntries(VERDICTS.map((v) => [v, closed.filter((c) => c.verdict === v).length])),
    sources: [...by(opened, (c) => [c.source || 'By hand'])].map(([name, l]) => ({ name, cases: l.length, alerts: l.reduce((n, c) => n + c.alerts, 0), false_alarms: share(l.filter((c) => c.status === 'closed')) })).sort((a, b) => b.cases - a.cases).slice(0, 20),
    tags: [...by(opened, (c) => JSON.parse(c.tags))].map(([name, l]) => ({ name, cases: l.length })).sort((a, b) => b.cases - a.cases).slice(0, 20),
    analysts: people.map((u) => ({ id: u.id, name: u.name, open: (has.get(u.id) ?? []).length, severity: levels(has.get(u.id) ?? []), closed: (did.get(u.id) ?? []).length })).sort((a, b) => b.open - a.open || b.closed - a.closed),
    indicators: db.all('SELECT o.type, o.value, count(DISTINCT o.case_id) cases, max(o.score) score, max(c.created) last FROM observables o JOIN cases c ON c.id = o.case_id WHERE c.created >= ? GROUP BY o.type, o.value HAVING cases > 1 ORDER BY cases DESC, last DESC LIMIT 20', since),
    agents: db.all("SELECT r.agent_name name, count(*) runs, sum(r.status = 'failed') failed, (SELECT count(*) FROM proposals p JOIN runs x ON x.id = p.run_id WHERE x.agent_name = r.agent_name AND x.started >= ?1 AND p.status = 'accepted') accepted, (SELECT count(*) FROM proposals p JOIN runs x ON x.id = p.run_id WHERE x.agent_name = r.agent_name AND x.started >= ?1 AND p.status = 'open') waiting, (SELECT count(*) FROM proposals p JOIN runs x ON x.id = p.run_id WHERE x.agent_name = r.agent_name AND x.started >= ?1) proposals FROM runs r WHERE r.started >= ?1 GROUP BY r.agent_name ORDER BY runs DESC LIMIT 20", since),
  }
}

/** The newest things that people, programs and agents did, over all cases. An alert that opens a case is there once, as the alert. */
export const latest = (db: Db, q: Row = {}) => db.all(`SELECT a.id, a.case_id, a.at, a.by_type, a.by_name, a.kind, substr(a.text, 1, 300) text, a.data, c.title, c.severity FROM activity a JOIN cases c ON c.id = a.case_id WHERE NOT (a.kind = 'created' AND a.by_type = 'key') ORDER BY a.id DESC LIMIT ?`, Math.min(100, Math.max(1, Number(q.limit) || 20))).map((r) => ({ ...r, data: r.data ? JSON.parse(r.data) : null }))
