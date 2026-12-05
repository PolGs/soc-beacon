// The drawings of the dashboard. All of them are drawn at their real size, and say their numbers as text too.
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { A, n, type Row } from './lib.tsx'

export function useSize<T extends HTMLElement>() {
  const ref = useRef<T>(null), [s, set] = useState({ w: 0, h: 0 })
  useLayoutEffect(() => { const e = ref.current; if (!e) return; const f = () => set({ w: e.clientWidth, h: e.clientHeight }); f(); const o = new ResizeObserver(f); o.observe(e); return () => o.disconnect() }, [])
  return [ref, s] as const
}
const round = (v: number) => { const p = 10 ** Math.floor(Math.log10(v)); return [1, 2, 4, 5, 10].map((x) => x * p).find((x) => x >= v)! }
const day = (d: string, long?: boolean) => new Date(d + 'T12:00').toLocaleDateString('en-GB', { ...(long ? { weekday: 'short' } : {}), day: 'numeric', month: 'short' })

export interface Series { id: string; name: string; color: string; pic?: ReactNode }
/** Columns next to each other, columns on top of each other, or lines. Days are put together when there are many. */
export function Trend({ data, series, style }: { data: Row[]; series: Series[]; style: 'bars' | 'lines' | 'stack' }) {
  const [ref, { w, h }] = useSize<HTMLDivElement>(), [at, set] = useState<number | null>(null), each = data.length > 180 ? 14 : data.length > 45 ? 7 : 1, groups: Row[] = []
  for (let i = data.length; i > 0; i -= each) { const part = data.slice(Math.max(0, i - each), i); groups.unshift({ from: part[0].day, to: part.at(-1)!.day, ...Object.fromEntries(series.map((s) => [s.id, part.reduce((t, d) => t + d[s.id], 0)])) }) }
  const top = Math.max(1, ...groups.map((g) => (style === 'stack' ? series.reduce((t, s) => t + g[s.id], 0) : Math.max(...series.map((s) => g[s.id]))))), max = top <= 4 ? 4 : round(top), L = 28, B = 20, T = 6, W = Math.max(10, w - L), H = Math.max(10, h - B - T), step = W / groups.length, y = (v: number) => T + H - (v / max) * H, mid = (i: number) => L + (i + 0.5) * step
  const x = at === null ? null : groups[at], sum = (k: string) => groups.reduce((t, g) => t + g[k], 0), bar = Math.min(26, step * 0.72), name = (g: Row) => (g.from === g.to ? day(g.from, true) : `${day(g.from)} to ${day(g.to)}`)
  const every = Math.max(1, Math.ceil(groups.length / Math.max(2, Math.floor(W / 74))))
  const cap = (X: number, v: number, bw: number, base: number) => { const t = y(v), b = y(base), r = Math.min(3, bw / 2, Math.max(0, b - t)); return `M${X} ${b}V${t + r}q0 ${-r} ${r} ${-r}h${bw - 2 * r}q${r} 0 ${r} ${r}V${b}Z` }
  return <div className="flex h-full min-h-0 flex-col">
    <div className="mb-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px]">{series.map((s) => <span key={s.id} className="inline-flex items-center gap-1.5">{s.pic ?? <span className="size-2.5 rounded-sm" style={{ background: s.color }} />}<span className="text-dim">{s.name}</span><span className="font-medium tabular-nums">{n(x ? x[s.id] : sum(s.id))}</span></span>)}<span className="ml-auto text-faint">{x ? name(x) : `${data.length} days`}</span></div>
    <div ref={ref} className="relative min-h-0 flex-1">{w > 0 && h > 40 && <svg width={w} height={h} tabIndex={0} role="img" aria-label={`${data.length} days. ${series.map((s) => `${s.name}: ${sum(s.id)}`).join(', ')}`} className="absolute inset-0 block touch-pan-y rounded"
      onPointerMove={(e) => { const i = Math.floor((e.clientX - e.currentTarget.getBoundingClientRect().left - L) / step); set(i >= 0 && i < groups.length ? i : null) }} onPointerLeave={() => set(null)} onBlur={() => set(null)} onKeyDown={(e) => { const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0; if (d) { e.preventDefault(); e.stopPropagation(); set((i) => Math.min(groups.length - 1, Math.max(0, (i ?? groups.length) + d))) } }}>
      {[0, 0.5, 1].map((p) => <g key={p}><line x1={L} x2={w} y1={y(max * p) + 0.5} y2={y(max * p) + 0.5} stroke={p ? 'var(--line)' : 'var(--edge)'} /><text x={L - 7} y={y(max * p) + 4} textAnchor="end" fontSize="11" fill="var(--faint)">{n(max * p)}</text></g>)}
      {at !== null && (style === 'lines' ? <line x1={mid(at)} x2={mid(at)} y1={T} y2={T + H} stroke="var(--edge)" /> : <rect x={L + at * step} y={T} width={step} height={H} fill="var(--hover)" />)}
      {groups.map((g, i) => i % every === (groups.length - 1) % every && <text key={g.from} x={mid(i)} y={h - 5} textAnchor={i === groups.length - 1 && step < 40 ? 'end' : 'middle'} fontSize="11" fill="var(--faint)">{i === groups.length - 1 && each === 1 ? 'today' : day(g.from)}</text>)}
      {style === 'lines' ? series.map((s) => <g key={s.id}><path d={groups.map((g, i) => `${i ? 'L' : 'M'}${mid(i).toFixed(1)} ${y(g[s.id]).toFixed(1)}`).join('')} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />{at !== null && <circle cx={mid(at)} cy={y(groups[at][s.id])} r="4" fill={s.color} stroke="var(--raise)" strokeWidth="2" />}</g>)
        : style === 'stack' ? groups.map((g, i) => { let base = 0; return series.map((s) => { const v = g[s.id], b = base; base += v; return v > 0 && <path key={g.from + s.id} d={cap(mid(i) - bar / 2, b + v, bar, b)} fill={s.color} stroke="var(--raise)" strokeWidth={bar > 6 ? 1.5 : 0.5} /> }) })
          : groups.map((g, i) => series.map((s, j) => { const bw = Math.max(1.5, (bar - 2 * (series.length - 1)) / series.length); return g[s.id] > 0 && <path key={g.from + s.id} d={cap(mid(i) - bar / 2 + j * (bw + 2), g[s.id], bw, 0)} fill={s.color} /> }))}
    </svg>}</div></div>
}

/** The small line under a number */
export function Spark({ values, color = 'var(--accent)' }: { values: number[]; color?: string }) {
  const [ref, { w, h }] = useSize<HTMLDivElement>(), max = Math.max(1, ...values), p = values.map((v, i) => `${((i / Math.max(1, values.length - 1)) * (w - 6) + 3).toFixed(1)} ${(h - 3 - (v / max) * (h - 7)).toFixed(1)}`)
  return <div ref={ref} aria-hidden="true" className="relative min-h-0 min-w-0 flex-1">{w > 0 && h > 12 && <svg width={w} height={h} className="absolute inset-0 block"><path d={`M${p.join('L')}L${w - 3} ${h}L3 ${h}Z`} fill={color} opacity=".09" /><path d={`M${p.join('L')}`} fill="none" stroke={color} strokeWidth="1.750" strokeLinejoin="round" strokeLinecap="round" /><circle cx={p.at(-1)!.split(' ')[0]} cy={p.at(-1)!.split(' ')[1]} r="3" fill={color} stroke="var(--raise)" strokeWidth="1.500" /></svg>}</div>
}

export interface Part { id: string; name: string; n: number; color: string; pic?: ReactNode; to?: string; hint?: string }
/** Parts of a whole: a ring, rows, tiles or one strip */
export function Parts({ list, style, total }: { list: Part[]; style: string; total: string }) {
  const all = list.reduce((t, x) => t + x.n, 0), max = Math.max(1, ...list.map((x) => x.n)), pct = (x: Part) => (all ? Math.round((x.n / all) * 100) : 0), [on, set] = useState('')
  const link = (x: Part, className: string, c: ReactNode) => x.to ? <A key={x.id} to={x.to} className={className} title={x.hint} onPointerEnter={() => set(x.id)} onPointerLeave={() => set('')}>{c}</A> : <div key={x.id} className={className} title={x.hint} onPointerEnter={() => set(x.id)} onPointerLeave={() => set('')}>{c}</div>
  const dot = (x: Part) => x.pic ?? <span className="size-2.5 flex-none rounded-sm" style={{ background: x.color }} />
  const lines = <div className="w-full min-w-0">{list.map((x) => link(x, `flex items-center gap-2 rounded-md px-2 py-1 ${x.to ? 'hover:bg-hover' : ''}`, <>{dot(x)}<span className="min-w-0 flex-1 truncate">{x.name}</span><span className="text-[12px] text-faint tabular-nums">{pct(x)}%</span><span className="min-w-7 text-right font-medium tabular-nums">{n(x.n)}</span></>))}</div>
  if (style === 'ring') {
    const r = 42, round = 2 * Math.PI * r, now = list.find((x) => x.id === on); let from = 0
    return <div className="@container h-full"><div className="flex h-full flex-col items-center justify-center gap-x-5 gap-y-3 @[300px]:flex-row"><div className="relative aspect-square w-[min(150px,60%)] flex-none @[300px]:w-[min(160px,44%)]"><svg viewBox="0 0 100 100" className="block -rotate-90" role="img" aria-label={list.map((x) => `${x.name}: ${x.n}`).join(', ')}><circle cx="50" cy="50" r={r} fill="none" stroke="var(--hover)" strokeWidth="11" />{list.filter((x) => x.n).map((x) => { const len = (x.n / all) * round, gap = len < round - 1 ? 1.6 : 0, s = from; from += len; return <circle key={x.id} cx="50" cy="50" r={r} fill="none" stroke={x.color} strokeWidth={on === x.id ? 14 : 11} strokeDasharray={`${Math.max(0.8, len - gap)} ${round}`} strokeDashoffset={-s} onPointerEnter={() => set(x.id)} onPointerLeave={() => set('')} /> })}</svg><div className="pointer-events-none absolute inset-0 grid place-content-center text-center"><span className="text-2xl leading-7 font-semibold tabular-nums">{n(now ? now.n : all)}</span><span className="max-w-20 truncate text-[12px] text-faint">{now ? now.name : total}</span></div></div>{lines}</div></div>
  }
  if (style === 'tiles') return <div className="grid h-full auto-rows-fr grid-cols-2 gap-2">{list.map((x, i) => link(x, `flex min-h-0 flex-col justify-between rounded-lg border px-3 py-2 ${list.length % 2 && i === 0 ? 'col-span-2' : ''} ${x.n ? '' : 'opacity-60'}`, <span className="contents"><span className="flex items-center gap-2 text-[13px] text-dim">{dot(x)}<span className="truncate">{x.name}</span></span><span className="text-2xl leading-8 font-semibold tabular-nums">{n(x.n)}</span></span>))}</div>
  if (style === 'strip') return <div className="flex h-full flex-col justify-center gap-3"><div className="flex h-6 gap-[2px] overflow-hidden rounded-md bg-hover" role="img" aria-label={list.map((x) => `${x.name}: ${x.n}`).join(', ')}>{list.filter((x) => x.n).map((x) => <span key={x.id} title={`${x.name}: ${x.n}`} className="min-w-1 transition-opacity" style={{ flex: x.n, background: x.color, opacity: on && on !== x.id ? 0.35 : 1 }} onPointerEnter={() => set(x.id)} onPointerLeave={() => set('')} />)}</div>{lines}</div>
  return <div className="flex h-full flex-col justify-around gap-1">{list.map((x) => link(x, `block rounded-md px-2 py-1 ${x.to ? 'hover:bg-hover' : ''}`, <><span className="flex items-center gap-2">{dot(x)}<span className="min-w-0 flex-1 truncate">{x.name}</span><span className="font-medium tabular-nums">{n(x.n)}</span></span><span className="mt-1.5 block h-1.5 overflow-hidden rounded-full bg-hover"><span className="block h-full rounded-full transition-[width]" style={{ width: `${(x.n / max) * 100}%`, background: x.color }} /></span></>))}</div>
}

const WEEK = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'], hour = (h: number) => `${String(h).padStart(2, '0')}:00`
/** Seven days, 24 hours */
export function Heat({ data }: { data: number[][] }) {
  const [at, set] = useState<[number, number] | null>(null), max = Math.max(1, ...data.flat()), best = data.flatMap((r, d) => r.map((v, h) => ({ v, d, h }))).sort((a, b) => b.v - a.v)[0]
  const tone = (v: number) => (v ? `color-mix(in srgb, var(--accent) ${Math.round(22 + (v / max) * 78)}%, var(--raise))` : 'var(--hover)')
  return <div className="flex h-full min-h-0 flex-col" onPointerLeave={() => set(null)}>
    <p className="mb-1.5 text-[13px] text-dim">{at ? <>{WEEK[at[0]]} {hour(at[1])}: <span className="font-medium text-ink tabular-nums">{n(data[at[0]][at[1]])} opened</span></> : best.v ? <>Most on {WEEK[best.d]} at {hour(best.h)}</> : 'No cases in this time'}</p>
    <div role="img" aria-label={best.v ? `Most cases are opened on ${WEEK[best.d]} at ${hour(best.h)}: ${best.v}` : 'No cases in this time'} className="grid min-h-0 flex-1 grid-cols-[30px_repeat(24,1fr)] grid-rows-[repeat(7,1fr)_16px] gap-[2px]">
      {data.map((r, d) => [<span key={d} className="self-center text-[11px] leading-none text-faint">{WEEK[d].slice(0, 3)}</span>, ...r.map((v, h) => <span key={`${d}-${h}`} onPointerEnter={() => set([d, h])} className="rounded-[3px]" style={{ background: tone(v), outline: at && at[0] === d && at[1] === h ? '2px solid var(--ink)' : undefined }} />)])}
      <span />{Array.from({ length: 24 }, (_, h) => <span key={h} className="text-[11px] leading-4 whitespace-nowrap text-faint">{h % 6 === 0 ? hour(h) : ''}</span>)}
    </div></div>
}
/** One thin bar out of several parts, for a row of a table */
export const Split = ({ parts, max }: { parts: { id: string; n: number; color: string; name: string }[]; max: number }) => { const all = parts.reduce((t, x) => t + x.n, 0); return <span className="flex h-2 w-full items-stretch" title={parts.filter((x) => x.n).map((x) => `${x.name}: ${x.n}`).join(', ')}><span className="flex gap-[2px] overflow-hidden rounded-full" style={{ width: `${(all / Math.max(1, max)) * 100}%` }}>{parts.filter((x) => x.n).map((x) => <span key={x.id} style={{ flex: x.n, background: x.color }} />)}</span></span> }

/** Widgets glide to their new place instead of jumping. */
export function useGlide(key: string) {
  const ref = useRef<HTMLDivElement>(null), was = useRef(new Map<string, DOMRect>()), y = useRef(0)
  useLayoutEffect(() => {
    const now = new Map<string, DOMRect>(), off = y.current - scrollY
    for (const e of ref.current?.querySelectorAll<HTMLElement>('[data-w]') ?? []) {
      const r = e.getBoundingClientRect(), o = was.current.get(e.dataset.w!); now.set(e.dataset.w!, r)
      if (o && !matchMedia('(prefers-reduced-motion: reduce)').matches) { const dx = o.left - r.left, dy = o.top + off - r.top; if (Math.abs(dx) + Math.abs(dy) > 2) e.animate([{ transform: `translate(${dx}px,${dy}px)` }, { transform: 'none' }], { duration: 180, easing: 'ease-out' }) }
    }
    was.current = now; y.current = scrollY
  }, [key])
  useEffect(() => { const f = () => { was.current = new Map([...ref.current?.querySelectorAll<HTMLElement>('[data-w]') ?? []].map((e) => [e.dataset.w!, e.getBoundingClientRect()])); y.current = scrollY }; addEventListener('resize', f); return () => removeEventListener('resize', f) }, [])
  return ref
}
