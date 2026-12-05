// Dashboards out of widgets. The team has some, and everybody can have own ones. Widgets are dragged to their place and pulled to their size.
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Dialog, Field, I, api, cap, go, leave, many, useDo, useLoad, usePath, type Row } from './lib.tsx'
import { useGlide } from './charts.tsx'
import { STATUSES, Stat, useLook } from './look.tsx'
import { Select, useSeverities, type Option } from './select.tsx'
import { METRICS, Stats, WIDGETS, Widget, daysOf, lastDays } from './widgets.tsx'

const ROW = 40, GAP = 12, RANGES = [7, 30, 90, 365]
const fresh = () => Math.random().toString(36).slice(2, 10)
const copyOf = (b: Row, name = b.name) => ({ id: fresh(), name, widgets: b.widgets.map((w: Row) => ({ ...w, id: fresh(), set: { ...w.set } })) })

/** Loads the numbers for one length of time, again after every change and every minute */
function Numbers({ days, put }: { days: number; put: (d: number, v: Row) => void }) {
  const { data, load } = useLoad(`/api/v1/stats?days=${days}&tz=${-new Date().getTimezoneOffset()}`, (e) => e.type !== 'boards.changed')
  useEffect(() => { if (data) put(days, data) }, [data])
  useEffect(() => { const t = setInterval(() => { if (!document.hidden) void load() }, 60_000); return () => clearInterval(t) }, [load])
  return null
}
const Seg = ({ value, set, options, label }: { value: string; set: (v: string) => void; options: [string, string][]; label: string }) => <div role="radiogroup" aria-label={label} className="flex flex-wrap gap-1 rounded-md bg-hover p-0.5">{options.map(([k, t]) => <button key={k} type="button" role="radio" aria-checked={value === k} onClick={() => set(k)} className={`flex-1 rounded-[5px] px-2 py-1 text-[13px] whitespace-nowrap ${value === k ? 'bg-bg font-medium shadow-sm' : 'text-dim hover:text-ink'}`}>{t}</button>)}</div>

/* ── the options of one widget ── */
const STYLES: Row = { trend: [['bars', 'Columns'], ['lines', 'Lines'], ['severity', 'By severity']], severity: [['rows', 'Rows'], ['ring', 'Ring'], ['tiles', 'Tiles'], ['strip', 'Strip']], verdicts: [['ring', 'Ring'], ['rows', 'Rows'], ['strip', 'Strip']] }
function Options({ w, kinds, change, remove, copy, done }: { w: Row; kinds: Row; change: (p: Row) => void; remove: () => void; copy: () => void; done: () => void }) {
  const k = WIDGETS[w.kind], o = kinds[w.kind].options, min = kinds[w.kind].min, s = w.set, set = (p: Row) => change({ set: { ...s, ...p } }), l = useLook(), severities = useSeverities(s.severity)
  const Step = ({ label, v, lo, hi, on }: { label: string; v: number; lo: number; hi: number; on: (v: number) => void }) => <div className="flex items-center justify-between"><span className="text-[13px] text-dim">{label}</span><span className="flex items-center gap-1"><button type="button" className="btn small" aria-label={`${label}: less`} disabled={v <= lo} onClick={() => on(v - 1)}>−</button><span className="w-7 text-center tabular-nums">{v}</span><button type="button" className="btn small" aria-label={`${label}: more`} disabled={v >= hi} onClick={() => on(v + 1)}>+</button></span></div>
  return <div className="space-y-4">
    <div className="flex items-center gap-2"><button type="button" className="btn quiet small !px-1" aria-label="Back to all widgets" onClick={done}><I n="back" /></button><h3 className="h">{k.name}</h3></div>
    {w.kind === 'number' && <Field label="Number" hint={METRICS[s.metric]?.about}>{(id) => <Select id={id} value={s.metric} onChange={(metric) => set({ metric })} options={Object.entries(METRICS).map(([id, m]) => ({ id, name: m.name, group: m.now ? 'Right now' : 'In a time' }))} />}</Field>}
    {STYLES[w.kind] && <div><span className="label">Shown as</span><Seg label="Shown as" value={s.style} set={(style) => set({ style })} options={STYLES[w.kind]} /></div>}
    {o.days && !(w.kind === 'number' && METRICS[s.metric]?.now && !METRICS[s.metric]?.line) && <Field label="Time">{(id) => <Select id={id} value={String(s.days)} onChange={(d) => set({ days: Number(d) })} options={[...new Set<number>(o.days)].sort((a, b) => a - b).map((d) => [String(d), cap(lastDays(d))] as [string, string])} />}</Field>}
    {w.kind === 'number' && METRICS[s.metric]?.line && <div><span className="label">Line below</span><Seg label="Line below" value={s.chart ? 'y' : 'n'} set={(v) => set({ chart: v === 'y' })} options={[['y', 'Shown'], ['n', 'Hidden']]} /></div>}
    {w.kind === 'cases' && <><Field label="Whose">{(id) => <Select id={id} value={s.who} onChange={(who) => set({ who })} options={[{ id: 'all', name: 'Everybody' }, { id: 'me', name: 'Of the person who looks' }, { id: 'none', name: 'Nobody has them' }]} />}</Field>
      <Field label="Severity">{(id) => <Select id={id} value={s.severity} onChange={(severity) => set({ severity })} options={[{ id: '', name: 'Every severity' }, ...severities] as Option[]} />}</Field>
      <Field label="Status">{(id) => <Select id={id} value={s.status} onChange={(status) => set({ status })} options={[{ id: 'active', name: 'Everything open' }, ...STATUSES.map((x) => ({ id: x, name: l.statuses[x], pic: <Stat v={x} /> }))]} />}</Field>
      <div><span className="label">First</span><Seg label="First" value={s.sort} set={(sort) => set({ sort })} options={[['priority', 'Most severe'], ['newest', 'Newest'], ['updated', 'Changed']]} /></div></>}
    {o.limit && <div><span className="label">How many</span><Seg label="How many" value={String(s.limit)} set={(x) => set({ limit: Number(x) })} options={[...o.limit].sort((a: number, b: number) => a - b).map((x: number) => [String(x), String(x)])} /></div>}
    {w.kind === 'note' && <Field label="Text" hint="**bold**, lists with -, links, and #12 for a case">{(id) => <textarea id={id} rows={9} maxLength={4000} className="input" value={s.text} onChange={(e) => set({ text: e.target.value })} />}</Field>}
    <Field label="Title">{(id) => <input id={id} className="input" maxLength={60} placeholder={k.title(s)} value={w.name} onChange={(e) => change({ name: e.target.value })} />}</Field>
    <div className="space-y-1.5 max-sm:hidden">{Step({ label: 'Width, of 12', v: w.w, lo: min[0], hi: 12, on: (x) => change({ w: x }) })}{Step({ label: 'Height', v: w.h, lo: min[1], hi: 16, on: (x) => change({ h: x }) })}</div>
    <div className="flex gap-2 border-t border-line pt-4"><button type="button" className="btn small" onClick={copy}><I n="copy" s={14} />Copy</button><button type="button" className="btn small quiet" onClick={remove}><I n="trash" s={14} />Remove</button></div>
  </div>
}

export function Dashboard({ me, ctx }: { me: Row; ctx: Row }) {
  const path = usePath(), want = new URLSearchParams(path.split('?')[1] ?? '').get('board') ?? '', { data, error, set: put, load } = useLoad('/api/boards', (e) => e.type === 'boards.changed' || e.type === 'again'), { busy, run } = useDo()
  const [by, setBy] = useState<Record<number, Row>>({}), [range, setRange] = useState(0), [edit, setEdit] = useState<Row | null>(null), [pick, setPick] = useState(''), [add, setAdd] = useState(false), [gone, setGone] = useState(false), [wall, setWall] = useState(false), past = useRef<Row[]>([]), drag = useRef(''), [hold, setHold] = useState(''), page = useRef<HTMLDivElement>(null)
  const all: Row[] = useMemo(() => (data ? [...data.team.map((b: Row) => ({ ...b, who: 'team' })), ...data.own.map((b: Row) => ({ ...b, who: 'own' }))] : []), [data])
  const key = (b: Row) => `${b.who === 'own' ? 'my-' : ''}${b.id}`, kept = (() => { try { return localStorage.board } catch { return '' } })(), saved = all.find((b) => key(b) === want) ?? all.find((b) => key(b) === kept) ?? all[0], b = edit ?? saved
  const open = (k: string) => { try { localStorage.board = k } catch { /* private window */ } go(`/dashboard?board=${k}`, true) }
  const keep = useCallback((d: number, v: Row) => setBy((x) => ({ ...x, [d]: v })), [])
  const glide = useGlide(b ? b.widgets.map((w: Row) => `${w.id}:${w.w}:${w.h}`).join() + !!edit : '')
  const change = (f: (b: Row) => Row, note = true) => setEdit((x) => { if (!x) return x; if (note) past.current = [...past.current.slice(-40), x]; leave.current = true; return f(x) })
  const widget = (id: string, p: Row) => change((x) => ({ ...x, widgets: x.widgets.map((w: Row) => (w.id === id ? { ...w, ...p } : w)) }))
  const move = (id: string, to: number, note = true) => change((x) => { const i = x.widgets.findIndex((w: Row) => w.id === id), l = [...x.widgets], [w] = l.splice(i, 1); l.splice(Math.max(0, Math.min(l.length, to)), 0, w); return { ...x, widgets: l } }, note)
  const start = (x: Row, isNew = false) => { past.current = []; leave.current = isNew; setPick(''); setRange(0); setEdit({ ...x, fresh: isNew }) }
  const stop = () => { leave.current = false; setEdit(null); setPick('') }
  const canEdit = saved && (saved.who === 'own' || me.role === 'admin')
  useEffect(() => () => { leave.current = false }, [])
  useEffect(() => { const f = () => { if (!document.fullscreenElement) setWall(false) }; document.addEventListener('fullscreenchange', f); return () => document.removeEventListener('fullscreenchange', f) }, [])

  /** Reads the newest lists first, so that only this dashboard changes */
  const write = async (who: string, f: (l: Row[]) => Row[]) => { const now = await api('GET', '/api/boards'), r = await api('PUT', `/api/boards/${who}`, { boards: f(now[who]) }); put({ ...now, [who]: r.boards }); return r.boards as Row[] }
  const save = () => run(async () => { const { who, fresh: isNew, was, ...x } = edit!; await write(who, (l) => (isNew || !l.some((y) => y.id === x.id) ? [...l, x] : l.map((y) => (y.id === x.id ? x : y)))); if (was && was !== who) await write(was, (l) => l.filter((y) => y.id !== x.id)); leave.current = false; setEdit(null); setPick(''); open(key({ ...x, who })) }, 'Saved.')
  const remove = () => run(async () => { await write(edit!.who, (l) => l.filter((y) => y.id !== edit!.id)); setGone(false); stop(); go('/dashboard', true) }, 'Removed.')

  /* dragging: listeners on the window, because the widget itself moves in the page */
  const grab = (e: React.PointerEvent, w: Row) => {
    if (e.button) return
    e.preventDefault(); drag.current = w.id; setHold(w.id); past.current = [...past.current.slice(-40), edit!]; let over = ''
    const on = (m: PointerEvent) => {
      const t = document.elementsFromPoint(m.clientX, m.clientY).map((x) => x.closest<HTMLElement>('[data-w]')).find((x) => x && x.dataset.w !== w.id), id = t?.dataset.w ?? ''
      if (m.clientY < 90) scrollBy(0, -14); else if (m.clientY > innerHeight - 60) scrollBy(0, 14)
      if (!t || id === over) { if (!t) over = ''; return }
      const r = t.getBoundingClientRect(); if (m.clientX < r.left + r.width * 0.15 || m.clientX > r.right - r.width * 0.15) return
      over = id; setEdit((x) => { if (!x) return x; const l = [...x.widgets], i = l.findIndex((y: Row) => y.id === w.id), j = l.findIndex((y: Row) => y.id === id); if (i < 0 || j < 0) return x; const [y] = l.splice(i, 1); l.splice(j, 0, y); leave.current = true; return { ...x, widgets: l } })
    }
    const off = () => { removeEventListener('pointermove', on); removeEventListener('pointerup', off); removeEventListener('pointercancel', off); drag.current = ''; setHold('') }
    addEventListener('pointermove', on); addEventListener('pointerup', off); addEventListener('pointercancel', off)
  }
  const pull = (e: React.PointerEvent, w: Row) => {
    if (e.button) return
    e.preventDefault(); e.stopPropagation(); setHold(w.id); past.current = [...past.current.slice(-40), edit!]
    const box = (e.currentTarget as HTMLElement).closest('[data-w]')!.getBoundingClientRect(), grid = glide.current!, cols = getComputedStyle(grid).gridTemplateColumns.split(' ').length, col = (grid.clientWidth + GAP) / cols, min = data!.kinds[w.kind].min, y0 = scrollY
    const on = (m: PointerEvent) => { const W = cols === 12 ? Math.max(min[0], Math.min(12, Math.round((m.clientX - box.left + GAP) / col))) : w.w, H = Math.max(min[1], Math.min(16, Math.round((m.clientY + scrollY - y0 - box.top + GAP) / (ROW + GAP)))); change((x) => (x.widgets.some((y: Row) => y.id === w.id && (y.w !== W || y.h !== H)) ? { ...x, widgets: x.widgets.map((y: Row) => (y.id === w.id ? { ...y, w: W, h: H } : y)) } : x), false) }
    const off = () => { removeEventListener('pointermove', on); removeEventListener('pointerup', off); removeEventListener('pointercancel', off); setHold('') }
    addEventListener('pointermove', on); addEventListener('pointerup', off); addEventListener('pointercancel', off)
  }
  const place = (kind: string) => { const k = data!.kinds[kind], w = { id: fresh(), kind, name: '', w: k.w, h: k.h, set: { ...Object.fromEntries(Object.entries(k.options as Row).map(([o, c]) => [o, c[0]])), ...(kind === 'note' ? { text: '' } : {}) } }; change((x) => ({ ...x, widgets: [...x.widgets, w] })); setPick(w.id); setTimeout(() => document.querySelector(`[data-w="${w.id}"]`)?.scrollIntoView({ block: 'center', behavior: 'smooth' }), 60) }

  if (!data || !b) return <p className={error ? 'text-critical' : 'text-dim'}>{error || 'Loading…'}</p>
  const times = [...new Set<number>(b.widgets.filter((w: Row) => !['cases', 'activity', 'note'].includes(w.kind)).map((w: Row) => daysOf(w.set, range)))], chosen = edit?.widgets.find((w: Row) => w.id === pick)
  const tab = (x: Row): ReactNode => <button key={key(x)} aria-current={x === saved ? 'page' : undefined} onClick={() => open(key(x))} className={`rounded-md px-2.5 py-1.5 whitespace-nowrap ${x === saved ? 'bg-hover font-medium' : 'text-dim hover:text-ink'}`}>{x.name}</button>
  return <Stats.Provider value={{ by, range, me, ctx }}>
    {times.map((d) => <Numbers key={d} days={d} put={keep} />)}
    {edit ? <div className="sticky top-13 z-10 -mx-4 mb-4 flex flex-wrap items-center gap-2 border-b border-line bg-bg px-4 py-2 sm:-mx-6 sm:px-6">
      <input aria-label="Name of the dashboard" className="input !w-52 font-medium" maxLength={40} value={edit.name} onChange={(e) => change((x) => ({ ...x, name: e.target.value }))} />
      {me.role === 'admin' && <Seg label="Who sees it" value={edit.who} set={(who) => change((x) => ({ ...x, who, was: x.fresh ? undefined : saved!.who }))} options={[['own', 'Only me'], ['team', 'The team']]} />}
      <button className="btn quiet" disabled={!past.current.length} onClick={() => { const l = past.current.pop(); if (l) setEdit({ ...l }) }}><I n="reply" s={14} />Undo</button>
      {!edit.fresh && !(edit.who === 'team' && data.team.length < 2) && <button className="btn quiet" onClick={() => setGone(true)}>Remove</button>}
      <span className="ml-auto flex gap-2"><button className="btn" onClick={stop}>Cancel</button><button className="btn main" disabled={busy || !edit.name.trim()} onClick={save}>Save</button></span></div>
      : <div className="mb-4 flex flex-wrap items-center gap-2">
        <nav aria-label="Dashboards" className="mr-auto flex max-w-full gap-1 overflow-x-auto">{all.filter((x) => x.who === 'team').map(tab)}{data.own.length > 0 && <span aria-hidden="true" className="mx-1 my-2 w-px flex-none bg-line" />}{all.filter((x) => x.who === 'own').map(tab)}<button className="btn quiet !px-2" aria-label="New dashboard" title="New dashboard" onClick={() => setAdd(true)}><I n="plus" s={14} /></button></nav>
        <Select label="Time" className={`sieve ${range ? 'on' : ''}`} value={range ? String(range) : ''} onChange={(v) => setRange(Number(v))} options={[{ id: '', name: 'Time of each widget' }, ...RANGES.map((d) => ({ id: String(d), name: cap(lastDays(d)) }))]} />
        <button className="btn max-sm:!hidden" title="For a screen on the wall. Escape ends it." onClick={() => { setWall(true); page.current?.requestFullscreen?.().catch(() => setWall(false)) }}><I n="eye" s={14} />Full screen</button>
        <button className="btn" onClick={() => (canEdit ? start(saved!) : start({ ...copyOf(saved!, `My ${saved!.name.toLowerCase()}`), who: 'own' }, true))}><I n="pen" s={14} />{canEdit ? 'Change' : 'Make it mine'}</button></div>}
    <div className={edit ? 'items-start gap-5 max-lg:pb-[46vh] lg:flex' : ''}>
      <div ref={page} className={`board-wrap min-w-0 flex-1 ${wall ? 'overflow-auto bg-bg p-5' : ''}`}>
        {wall && <p className="mb-4 flex items-baseline gap-3 text-lg font-semibold">{b.name}<span className="text-[13px] font-normal text-faint">updates by itself</span></p>}
        {b.widgets.length ? <div ref={glide} className="board">{b.widgets.map((w: Row, i: number) => <section key={w.id} data-w={w.id} data-kind={w.kind} aria-label={w.name || WIDGETS[w.kind].title(w.set)} style={{ '--w': w.w, '--h': w.h } as React.CSSProperties} onClick={() => edit && setPick(w.id)} className={`relative flex min-w-0 flex-col overflow-hidden rounded-xl border bg-raise ${edit ? (pick === w.id ? 'border-accent ring-1 ring-accent' : 'border-edge border-dashed') : 'border-line'} ${hold === w.id ? 'z-10 opacity-80 shadow-xl' : ''}`}>
          <Widget w={w}>{edit && <span className="flex flex-none items-center">
            <button type="button" aria-label={`Options of ${w.name || WIDGETS[w.kind].title(w.set)}`} title="Options" className="grid size-7 place-items-center rounded text-faint hover:bg-hover hover:text-ink" onClick={() => setPick(w.id)}><I n="pen" s={14} /></button>
            <button type="button" aria-label="Remove" title="Remove" className="grid size-7 place-items-center rounded text-faint hover:bg-hover hover:text-ink" onClick={(e) => { e.stopPropagation(); change((x) => ({ ...x, widgets: x.widgets.filter((y: Row) => y.id !== w.id) })); if (pick === w.id) setPick('') }}><I n="x" s={14} /></button>
            <button type="button" aria-label="Move. Drag it, or use the arrow keys" title="Drag to move" className="grid size-7 cursor-grab touch-none place-items-center rounded text-faint hover:bg-hover hover:text-ink active:cursor-grabbing" onPointerDown={(e) => grab(e, w)} onKeyDown={(e) => { const d = ['ArrowRight', 'ArrowDown'].includes(e.key) ? 1 : ['ArrowLeft', 'ArrowUp'].includes(e.key) ? -1 : 0; if (d) { e.preventDefault(); const t = e.currentTarget; move(w.id, i + d); requestAnimationFrame(() => t.focus()) } }}><I n="grip" s={14} /></button></span>}</Widget>
          {edit && <button type="button" aria-label="Size. Pull it, or use the arrow keys" title="Pull to change the size" className="absolute right-0 bottom-0 grid size-6 cursor-nwse-resize touch-none place-items-center text-faint hover:text-ink" onPointerDown={(e) => pull(e, w)} onKeyDown={(e) => { const m = data.kinds[w.kind].min, p: Row | undefined = ({ ArrowRight: { w: Math.min(12, w.w + 1) }, ArrowLeft: { w: Math.max(m[0], w.w - 1) }, ArrowDown: { h: Math.min(16, w.h + 1) }, ArrowUp: { h: Math.max(m[1], w.h - 1) } } as Row)[e.key]; if (p) { e.preventDefault(); widget(w.id, p) } }}><svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" stroke="currentColor" strokeWidth="1.500" strokeLinecap="round"><path d="M10.500 2.500v8h-8M10.500 6.500v4h-4" fill="none" /></svg></button>}
        </section>)}</div> : <div className="rounded-xl border border-dashed border-edge py-20 text-center"><p className="font-medium">Nothing on it yet</p><p className="mt-1 text-dim">{edit ? 'Choose a widget from the list.' : 'Change the dashboard to add widgets.'}</p></div>}
      </div>
      {edit && <aside aria-label={chosen ? 'Options of the widget' : 'Widgets'} className="z-20 overflow-y-auto border-line bg-bg max-lg:fixed max-lg:inset-x-0 max-lg:bottom-0 max-lg:max-h-[44vh] max-lg:border-t max-lg:p-4 max-lg:shadow-2xl lg:sticky lg:top-30 lg:max-h-[calc(100vh-140px)] lg:w-80 lg:flex-none lg:rounded-xl lg:border lg:p-4">
        {chosen ? <Options key={chosen.id} w={chosen} kinds={data.kinds} change={(p) => widget(chosen.id, p)} done={() => setPick('')} remove={() => { change((x) => ({ ...x, widgets: x.widgets.filter((y: Row) => y.id !== chosen.id) })); setPick('') }} copy={() => { const c = { ...chosen, id: fresh(), set: { ...chosen.set } }; change((x) => { const l = [...x.widgets]; l.splice(l.findIndex((y: Row) => y.id === chosen.id) + 1, 0, c); return { ...x, widgets: l } }); setPick(c.id) }} />
          : <><h3 className="h">Add a widget</h3><p className="mt-0.5 mb-3 text-[13px] text-faint">Drag a widget by its dots, pull its corner, or click on it for its options.</p><ul className="-mx-2">{Object.entries(WIDGETS).map(([k, x]) => <li key={k}><button type="button" disabled={b.widgets.length >= 40} onClick={() => place(k)} className="flex w-full items-center gap-3 rounded-lg px-2 py-2 text-left hover:bg-hover">{x.pic}<span className="min-w-0"><span className="block font-medium">{x.name}</span><span className="block text-[12.5px] leading-snug text-faint">{x.about}</span></span></button></li>)}</ul></>}</aside>}
    </div>
    {add && <Dialog title="New dashboard" onClose={() => setAdd(false)}><p className="mb-3 text-dim">It starts as your own. You can change everything.</p><ul className="space-y-2">{[...data.samples.map((x: Row) => ({ ...x, about: many(x.widgets.length, 'widget') })), { name: 'Empty', widgets: [], about: 'You choose every widget' }, { ...saved, name: `Copy of ${saved!.name}`, about: 'The one that is open now' }].map((x: Row) => <li key={x.name}><button className="flex w-full items-center gap-4 rounded-lg border border-line p-3 text-left hover:border-edge hover:bg-side" onClick={() => { setAdd(false); start({ ...copyOf(x, x.name === 'Empty' ? 'My dashboard' : x.name.startsWith('Copy of') ? x.name : `My ${x.name.toLowerCase()}`), who: 'own' }, true) }}><Mini widgets={x.widgets} /><span><span className="block font-medium">{x.name}</span><span className="block text-[13px] text-faint">{x.about}</span></span></button></li>)}</ul></Dialog>}
    {gone && <Dialog title={`Remove “${saved?.name}”?`} onClose={() => setGone(false)}><p className="mb-4 text-dim">{edit?.who === 'team' ? 'It is gone for the whole team.' : 'It is gone for you.'} The cases stay as they are.</p><button className="btn main" disabled={busy} onClick={remove}>Remove it</button></Dialog>}
  </Stats.Provider>
}
/** The shape of a dashboard, very small */
const Mini = ({ widgets }: { widgets: Row[] }) => <span aria-hidden="true" className="grid h-14 w-24 flex-none auto-rows-[3px] grid-cols-12 content-start gap-[2px] overflow-hidden rounded border border-line bg-side p-1">{widgets.map((w, i) => <span key={i} className="rounded-[1px] bg-edge" style={{ gridColumn: `span ${w.w}`, gridRow: `span ${Math.max(1, Math.round(w.h / 2))}` }} />)}</span>
