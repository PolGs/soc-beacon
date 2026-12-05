// What a team can choose for its cases: how a severity, a status, a score and a time limit look. The choice comes from the settings (server/look.ts).
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { ago, type Row } from './lib.tsx'

const Look = createContext<Row>({})
export const LookIs = Look.Provider
export const useLook = () => useContext(Look)
export const SEV = ['critical', 'high', 'medium', 'low', 'info'] as const
export const STATUSES = ['new', 'open', 'waiting', 'closed'] as const
const color = (t: string) => `var(--t-${t})`
export const level = (l: Row, v: string) => ({ ...(l.severity.levels[v] ?? { name: v, short: '?', tone: 'grey' }), color: color(l.severity.levels[v]?.tone ?? 'grey') })
/** Levels that people can choose. One that is switched off stays visible where it is used. */
export const levels = (l: Row, also?: string) => SEV.filter((s) => l.severity.levels[s].on || s === also)
export const placeOf = (c: Row) => c.step ?? c.status
export const statusName = (l: Row, v: string) => l.steps.find((s: Row) => s.id === v)?.name ?? l.statuses[v] ?? v
export const verdictName = (l: Row, v: string | null) => (v ? l.verdicts[v]?.name ?? v : '')
/** Every status, with the team's own steps in it: those take the place of “Working on it” and “Waiting” in the choice, after the plain one. */
export const places = (l: Row): [string, string][] => STATUSES.flatMap((s) => [[s, l.statuses[s]] as [string, string], ...l.steps.filter((x: Row) => x.status === s).map((x: Row) => [x.id, x.name] as [string, string])])

/* ── severity ── Shape and weight say it as well as the colour, and the worst is always the heaviest. */
const weight = (v: string, c: string) => (v === 'critical' ? { background: c, color: 'var(--on-tone)', borderColor: c } : v === 'high' ? { background: `color-mix(in srgb, ${c} 20%, transparent)`, color: c, borderColor: `color-mix(in srgb, ${c} 55%, transparent)` } : { background: 'transparent', color: v === 'medium' ? c : 'var(--dim)', borderColor: v === 'medium' ? `color-mix(in srgb, ${c} 55%, transparent)` : 'var(--edge)' })
function Sign({ v, c, s }: { v: string; c: string; s: number }) {
  const on = 'var(--on-tone)'
  return <svg width={s} height={s} viewBox="0 0 20 20" aria-hidden="true" className="flex-none" strokeLinecap="round" strokeLinejoin="round">
    {v === 'critical' ? <><path d="M6.300 1h7.400L19 6.300v7.400L13.700 19H6.300L1 13.700V6.300Z" fill={c} /><path d="M10 5.300v5.400" stroke={on} strokeWidth="2.200" /><circle cx="10" cy="14.200" r="1.300" fill={on} /></>
      : v === 'high' ? <><path d="M10 2.300 18.600 17.300H1.400Z" fill={c} stroke={c} strokeWidth="1.600" /><path d="M10 7.500v4.300" stroke={on} strokeWidth="1.900" /><circle cx="10" cy="14.700" r="1.100" fill={on} /></>
        : v === 'medium' ? <><path d="M10 1.800 18.200 10 10 18.200 1.800 10Z" fill={c} fillOpacity=".18" stroke={c} strokeWidth="1.600" /><path d="M7 10h6" stroke={c} strokeWidth="1.900" /></>
          : v === 'low' ? <><circle cx="10" cy="10" r="7.200" fill="none" stroke={c} strokeWidth="1.600" /><path d="m7.200 9 2.800 2.800L12.800 9" fill="none" stroke={c} strokeWidth="1.700" /></>
            : <><circle cx="10" cy="10" r="7.200" fill="none" stroke={c} strokeWidth="1.400" strokeDasharray="2.400 2.100" /><path d="M10 9.300v4" stroke={c} strokeWidth="1.700" /><circle cx="10" cy="6.500" r="1" fill={c} /></>}
  </svg>
}
const ARROWS: Row = { critical: ['M4 10.500 10 5l6 5.500', 'M4 16 10 10.500 16 16'], high: ['M4 13 10 7.500 16 13'], medium: ['M4 8h12', 'M4 12.500h12'], low: ['M4 7.500 10 13l6-5.500'], info: ['M10 10v.010'] }
export function Sev({ v, text, s = 18 }: { v: string; text?: boolean; s?: number }) {
  const l = useLook(), x = level(l, v), style = l.severity.style, k = SEV.length - 1 - SEV.indexOf(v as any), out = (pic: ReactNode) => <span className="inline-flex items-center gap-2 whitespace-nowrap" title={text ? undefined : x.name}>{pic}{text ? <span className={v === 'critical' ? 'font-semibold' : 'font-medium'} style={{ color: ['critical', 'high', 'medium'].includes(v) ? x.color : undefined }}>{x.name}</span> : <span className="sr-only">{x.name}</span>}</span>
  if (style === 'labels') return <span className="inline-flex items-center rounded-[5px] border px-1.5 font-semibold whitespace-nowrap" style={{ ...weight(v, x.color), fontSize: s * 0.64, lineHeight: `${s}px` }}>{x.name}</span>
  if (style === 'codes') return out(<span aria-hidden="true" className="inline-grid flex-none place-items-center rounded-[5px] border px-1 font-mono font-bold tabular-nums" style={{ ...weight(v, x.color), fontSize: s * 0.64, lineHeight: `${s}px`, minWidth: s * 1.5 }}>{x.short}</span>)
  if (style === 'arrows') return out(<svg width={s} height={s} viewBox="0 0 20 20" aria-hidden="true" className="flex-none" fill="none" stroke={x.color} strokeWidth={v === 'critical' ? 2.8 : 2.3} strokeLinecap="round" strokeLinejoin="round">{ARROWS[v]?.map((d: string) => <path key={d} d={d} strokeWidth={v === 'info' ? 5 : undefined} />)}</svg>)
  if (style === 'dial') { const r = 4.4, round = 2 * Math.PI * r; return out(<svg width={s} height={s} viewBox="0 0 20 20" aria-hidden="true" className="flex-none -rotate-90"><circle cx="10" cy="10" r="8.600" fill="none" stroke={x.color} strokeWidth="1.500" /><circle cx="10" cy="10" r={r} fill="none" stroke={x.color} strokeWidth={r * 2} strokeDasharray={`${(round * k) / 4} ${round}`} /></svg>) }
  if (style === 'bars') return out(<svg width={s} height={s * 0.8} viewBox="0 0 18 14" aria-hidden="true" className="flex-none" style={{ color: x.color }}>{[1, 2, 3, 4].map((i) => <rect key={i} x={(i - 1) * 4.6} y={14 - i * 3.5} width="3.200" height={i * 3.5} rx="0.800" fill={i <= k ? 'currentColor' : 'var(--line)'} />)}</svg>)
  return out(<Sign v={v} c={x.color} s={s} />)
}

/* ── status ── */
export const Stat = ({ v }: { v: string }) => <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true" className="flex-none">{v === 'closed' ? <><circle cx="7" cy="7" r="6" fill="var(--good)" /><path d="m4.300 7.200 1.900 1.900 3.500-3.900" stroke="var(--bg)" strokeWidth="1.600" fill="none" /></> : <><circle cx="7" cy="7" r="5.300" fill="none" stroke={v === 'open' ? 'var(--accent)' : 'var(--faint)'} strokeWidth="1.500" strokeDasharray={v === 'new' ? '2 2.160' : undefined} />{v === 'open' && <path d="M7 3.500a3.500 3.500 0 0 1 0 7Z" fill="var(--accent)" />}{v === 'waiting' && <path d="M7 4v3l2 1.200" stroke="var(--faint)" strokeWidth="1.400" fill="none" />}</>}</svg>

/* ── risk score ── stored from 0 to 100, higher is worse. The number is always there, so nothing depends on the colour. */
const TONE = ['var(--good)', 'var(--medium)', 'var(--critical)']
export const band = (l: Row, v: number) => (v >= l.score.bad ? 2 : v >= l.score.odd ? 1 : 0)
export const shown = (l: Row, v: number) => (l.score.max === 100 ? String(v) : ((v * l.score.max) / 100).toFixed(1))
export function Score({ v, big }: { v: number | null | undefined; big?: boolean }) {
  const l = useLook(), style = l.score.style
  if (v === null || v === undefined) return big ? <span className="text-faint">No score yet</span> : <span className="sr-only">No score yet</span>
  const b = band(l, v), c = TONE[b], t = shown(l, v), say = `Risk ${t} of ${l.score.max}: ${l.score.words[b]}`, num = <span className={`font-semibold tabular-nums ${big ? 'text-[22px] leading-none' : ''}`}>{t}</span>
  const wrap = (x: ReactNode) => <span role="img" aria-label={say} title={say} className="inline-flex items-center gap-2 align-middle">{x}{big && <span className="text-[13px] font-medium" style={{ color: c }}>{l.score.words[b]}</span>}</span>
  if (style === 'ring') {
    const s = big ? 46 : 30, w = big ? 4.5 : 3, r = (s - w) / 2, round = 2 * Math.PI * r
    return wrap(<span className="relative inline-grid flex-none place-items-center" style={{ width: s, height: s }}><svg width={s} height={s} className="absolute inset-0 -rotate-90"><circle cx={s / 2} cy={s / 2} r={r} fill="none" stroke="var(--line)" strokeWidth={w} /><circle cx={s / 2} cy={s / 2} r={r} fill="none" stroke={c} strokeWidth={w} strokeLinecap="round" strokeDasharray={`${Math.max(0.02, v / 100) * round} ${round}`} /></svg><span className={`relative font-semibold tabular-nums ${big ? 'text-[15px]' : 'text-[11px] tracking-tight'}`}>{t}</span></span>)
  }
  if (style === 'gauge') {
    const at = (p: number, r: number) => { const a = Math.PI * (1 - p / 100); return `${(20 + Math.cos(a) * r).toFixed(2)} ${(20 - Math.sin(a) * r).toFixed(2)}` }, arc = (x: number, y: number) => `M${at(x, 16.5)}A16.500 16.500 0 0 1 ${at(y, 16.5)}`, cut = [0, l.score.odd, l.score.bad, 100]
    return wrap(<><svg width={big ? 64 : 34} height={big ? 37 : 20} viewBox="0 0 40 23" className="flex-none">{[0, 1, 2].map((i) => <path key={i} d={arc(cut[i] + (i ? 1.5 : 0), cut[i + 1] - (i < 2 ? 1.5 : 0))} fill="none" stroke={TONE[i]} strokeOpacity={i === b ? 1 : 0.28} strokeWidth="5" />)}<path d={`M20 20L${at(v, 12)}`} stroke="var(--ink)" strokeWidth="2.200" strokeLinecap="round" /><circle cx="20" cy="20" r="2.400" fill="var(--ink)" /></svg>{num}</>)
  }
  if (style === 'scale') {
    const w = big ? 120 : 46, h = big ? 7 : 5, o = (l.score.odd / 100) * w, d = (l.score.bad / 100) * w, x = Math.min(w - 3, Math.max(3, (v / 100) * w))
    return wrap(<>{num}<svg width={w} height={h + 7} className="flex-none">{([[0, o - 1], [o + 1, d - 1], [d + 1, w]] as const).map(([p, q], i) => <rect key={i} x={p} y="6" width={Math.max(1, q - p)} height={h} rx="1.500" fill={TONE[i]} opacity={i === b ? 1 : 0.3} />)}<path d={`M${x - 3.5} 0h7L${x} 5Z`} fill="var(--ink)" /></svg></>)
  }
  if (style === 'blocks') { const n = Math.max(1, Math.round(v / 10)), s = big ? 9 : 4; return wrap(<>{num}<svg width={10 * (s + 2) - 2} height={big ? 18 : 11} className="flex-none">{Array.from({ length: 10 }, (_, i) => <rect key={i} x={i * (s + 2)} width={s} height="100%" rx="1.200" fill={i < n ? c : 'var(--line)'} />)}</svg></>) }
  if (style === 'number') return wrap(<span className={`rounded-[5px] px-1.5 font-semibold tabular-nums ${big ? 'text-[22px] leading-8' : 'leading-5'}`} style={{ color: c, background: `color-mix(in srgb, ${c} 14%, transparent)` }}>{t}{big && <span className="ml-1 text-[12px] font-normal opacity-80">/ {l.score.max}</span>}</span>)
  return wrap(<>{num}<svg width={big ? 96 : 28} height={big ? 6 : 4} className="flex-none"><rect width="100%" height="100%" rx="2" fill="var(--line)" /><rect width={`${Math.max(4, v)}%`} height="100%" rx="2" fill={c} /></svg></>)
}

/* ── time limits ── */
export function due(l: Row, c: Row) {
  if (!l.times.on || c.status === 'closed') return null
  const start = !c.started && l.times.start[c.severity] > 0, m = l.times[start ? 'start' : 'close'][c.severity]
  return m ? { start, limit: m * 60_000, left: Date.parse(c.created) + m * 60_000 - Date.now() } : null
}
export const long = (ms: number) => { const m = Math.max(1, Math.round(Math.abs(ms) / 60_000)); return m < 60 ? `${m} min` : m < 2880 ? `${Math.floor(m / 60)} h${m < 600 && m % 60 ? ` ${m % 60} min` : ''}` : `${Math.round(m / 1440)} d` }
export function Due({ c, big }: { c: Row; big?: boolean }) {
  const l = useLook(), [, tick] = useState(0), d = due(l, c)
  useEffect(() => { const t = setInterval(() => tick((x) => x + 1), 30_000); return () => clearInterval(t) }, [])
  if (!d) return big ? <span className="text-faint">{c.status === 'closed' ? `closed after ${long(Date.parse(c.closed) - Date.parse(c.created))}` : `open for ${ago(c.created)}`}</span> : null
  const late = d.left < 0, soon = !late && d.left < d.limit * 0.25, tone = late ? 'var(--critical)' : soon ? 'var(--medium)' : 'var(--dim)', part = Math.min(1, Math.max(0.03, 1 - d.left / d.limit))
  return <span className={`inline-flex items-center gap-2 ${big ? 'leading-tight' : 'whitespace-nowrap'}`} title={`Limit to ${d.start ? 'start' : 'close it'}: ${long(d.limit)} after it was opened`}><svg width={big ? 22 : 14} height={big ? 22 : 14} viewBox="0 0 20 20" aria-hidden="true" className="flex-none -rotate-90"><circle cx="10" cy="10" r="8" fill="none" stroke="var(--line)" strokeWidth="3" /><circle cx="10" cy="10" r="8" fill="none" stroke={tone} strokeWidth="3" strokeDasharray={`${part * 50.27} 50.270`} /></svg><span><span className={big || late ? 'font-medium' : ''} style={{ color: tone }}>{long(d.left)} {late ? 'late' : 'left'}</span>{big && <span className="text-faint"> to {d.start ? 'start' : 'close'}</span>}</span></span>
}

/* ── own fields ── */
export const say = (v: unknown) => (v === true ? 'Yes' : v === false ? 'No' : v === null || v === undefined || v === '' ? '' : String(v))
/** In a form that is sent as a whole (live) each letter counts. On the page of a case it is saved when the person leaves the field. */
export function Own({ f, v, set, id, disabled, live }: { f: Row; v: any; set: (v: any) => void; id: string; disabled?: boolean; live?: boolean }) {
  const now = say(v), [t, setT] = useState(now)
  useEffect(() => setT(now), [now])
  const box = { id, disabled, className: 'input' }
  if (f.type === 'choice' || f.type === 'yesno') return <select {...box} value={f.type === 'yesno' ? (v === true ? 'yes' : v === false ? 'no' : '') : v ?? ''} onChange={(e) => set(e.target.value || null)}><option value="">Not set</option>{(f.type === 'yesno' ? [['yes', 'Yes'], ['no', 'No']] : f.options.map((o: string) => [o, o])).map(([k, n]: string[]) => <option key={k} value={k}>{n}</option>)}</select>
  return <input {...box} type={{ number: 'number', date: 'date', link: 'url' }[f.type as string] ?? 'text'} step="any" placeholder={f.type === 'link' ? 'https://' : 'Not set'} value={t} onChange={(e) => { setT(e.target.value); if (live || f.type === 'date') set(e.target.value || null) }} onBlur={() => { if (t !== now) set(t || null) }} onKeyDown={(e) => { if (e.key === 'Enter' && !live) { e.preventDefault(); e.currentTarget.blur() } }} />
}
