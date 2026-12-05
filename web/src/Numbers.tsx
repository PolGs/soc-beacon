import { useState } from 'react'
import { A, ago, many, n, span, useLoad, type Row } from './lib.tsx'
import { SEV, Sev, levels, useLook } from './look.tsx'

function Days({ days }: { days: Row[] }) {
  const [at, set] = useState<number | null>(null), max = Math.max(4, ...days.flatMap((d) => [d.created, d.closed])), W = 720, H = 130, s = W / days.length, x = at === null ? null : days[at]
  const sum = (k: string) => days.reduce((t, d) => t + d[k], 0), y = (v: number) => (v / max) * (H - 8), day = (d: string) => new Date(d + 'T12:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })
  return (
    <figure>
      <figcaption className="mb-3 flex flex-wrap items-center gap-x-5 gap-y-1"><span className="flex items-center gap-1.5"><span className="size-2.5 rounded-sm bg-faint" />Opened <span className="font-medium tabular-nums">{x ? x.created : sum('created')}</span></span><span className="flex items-center gap-1.5"><span className="size-2.5 rounded-sm bg-accent" />Closed <span className="font-medium tabular-nums">{x ? x.closed : sum('closed')}</span></span><span className="ml-auto text-faint">{x ? day(x.day) : 'last 30 days'}</span></figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} className="block w-full outline-none focus-visible:ring-1" tabIndex={0} role="img" aria-label={`Last 30 days: ${sum('created')} cases opened, ${sum('closed')} closed`} onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); set(Math.min(days.length - 1, Math.max(0, Math.floor(((e.clientX - r.left) / r.width) * days.length)))) }} onPointerLeave={() => set(null)} onBlur={() => set(null)} onKeyDown={(e) => { const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0; if (d) { e.preventDefault(); set((i) => Math.min(days.length - 1, Math.max(0, (i ?? days.length) + d))) } }}>
        <line x1="0" x2={W} y1={H - 0.5} y2={H - 0.5} stroke="var(--edge)" />{at !== null && <rect x={at * s} width={s} height={H} fill="var(--hover)" />}
        {days.map((d, i) => <g key={d.day}>{d.created > 0 && <rect x={i * s + 3} y={H - y(d.created)} width={s / 2 - 4} height={y(d.created)} rx="2" fill="var(--faint)" />}{d.closed > 0 && <rect x={i * s + s / 2 + 1} y={H - y(d.closed)} width={s / 2 - 4} height={y(d.closed)} rx="2" fill="var(--accent)" />}</g>)}
      </svg>
      <div className="mt-1 flex justify-between text-[12px] text-faint"><span>{day(days[0].day)}</span><span>today</span></div>
    </figure>
  )
}
export function Numbers() {
  const { data: d, error } = useLoad('/api/v1/numbers', () => true), l = useLook()
  if (!d) return <p className={error ? 'text-critical' : 'text-dim'}>{error || 'Counting…'}</p>
  const open = SEV.reduce((t, s) => t + d.open[s], 0), closed = Object.values(d.verdicts as Row).reduce((a: number, b: number) => a + b, 0) as number
  const Big = ({ t, v, sub }: { t: string; v: string; sub?: React.ReactNode }) => <div><p className="text-dim">{t}</p><p className="mt-0.5 text-2xl font-semibold tabular-nums">{v}</p>{sub && <p className="text-[13px] text-faint">{sub}</p>}</div>
  return (
    <div className="space-y-12">
      <div className="grid grid-cols-2 gap-x-8 gap-y-7 md:grid-cols-4">
        <Big t="Open cases" v={n(open)} sub={d.oldest ? <>the oldest is <A className="text-accent" to={`/cases/${d.oldest.id}`}>{ago(d.oldest.created)} old</A></> : 'all done'} /><Big t="Nobody has them" v={n(d.unassigned)} /><Big t="Until somebody starts" v={span(d.first_response_minutes)} sub="half of the cases are faster" /><Big t="Until closed" v={span(d.close_minutes)} sub="half of the cases are faster" />
      </div>
      <Days days={d.days} />
      <div className="grid gap-x-14 gap-y-10 md:grid-cols-2">
        <section><h2 className="h mb-3">Open now</h2><ul className="border-t border-line">{SEV.filter((s) => levels(l).includes(s) || d.open[s]).map((s) => <li key={s} className="flex items-center border-b border-line py-2"><A to={`/?severity=${s}`} className="flex-1"><Sev v={s} text /></A><span className="tabular-nums">{n(d.open[s])}</span></li>)}</ul></section>
        <section><h2 className="h mb-3">What the closed cases were</h2><ul className="border-t border-line">{Object.entries(l.verdicts as Row).map(([k, t]) => <li key={k} className="flex border-b border-line py-2"><span className="flex-1">{t.name}</span><span className="w-14 text-right text-faint tabular-nums">{closed ? Math.round((d.verdicts[k] / closed) * 100) : 0}%</span><span className="w-14 text-right tabular-nums">{n(d.verdicts[k])}</span></li>)}</ul></section>
        <section><h2 className="h mb-1">Where cases come from</h2><p className="mb-2 text-[13px] text-faint">Many false alarms mean that a rule there needs work.</p>{d.sources.length ? <table className="w-full"><thead className="text-left text-[13px] text-faint"><tr><th className="pb-1.5 font-normal">Source</th><th className="text-right font-normal">Cases</th><th className="text-right font-normal">Alerts</th><th className="text-right font-normal">False alarms</th></tr></thead><tbody>{d.sources.map((s: Row) => <tr key={s.source} className="border-t border-line"><td className="py-2 break-words">{s.source}</td><td className="text-right tabular-nums">{n(s.cases)}</td><td className="text-right tabular-nums">{n(s.alerts)}</td><td className="text-right tabular-nums">{s.closed ? `${Math.round((s.false_positives / s.closed) * 100)}%` : ''}</td></tr>)}</tbody></table> : <p className="text-faint">Nothing in 30 days.</p>}</section>
        <section><h2 className="h mb-3">Analysts</h2>{d.analysts.length ? <table className="w-full"><thead className="text-left text-[13px] text-faint"><tr><th className="pb-1.5 font-normal">Name</th><th className="text-right font-normal">Open</th><th className="text-right font-normal">Closed in 30 days</th></tr></thead><tbody>{d.analysts.map((s: Row) => <tr key={s.name} className="border-t border-line"><td className="py-2">{s.name}</td><td className="text-right tabular-nums">{n(s.open)}</td><td className="text-right tabular-nums">{n(s.closed)}</td></tr>)}</tbody></table> : <p className="text-faint">Nobody has a case yet. {many(d.unassigned, 'case')} waiting.</p>}</section>
      </div>
    </div>
  )
}
