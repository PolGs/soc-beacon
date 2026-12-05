// Settings: how this team wants its cases. Every choice is shown as it really looks, and the example changes with it.
import { useEffect, useState, type ReactNode } from 'react'
import { Check, Field, I, Switch, api, cap, leave, useDo, type Row } from './lib.tsx'
import { Due, LookIs, SEV, STATUSES, Score, Sev, Stat, level, levels, placeOf, places, statusName } from './look.tsx'
import { Face } from './Talk.tsx'

const TONES = ['red', 'orange', 'amber', 'green', 'teal', 'blue', 'violet', 'pink', 'grey']
const SEVERITY = [['signs', 'Signs'], ['labels', 'Labels'], ['codes', 'Codes'], ['arrows', 'Arrows'], ['dial', 'Dial'], ['bars', 'Bars']], SCORES = [['ring', 'Ring'], ['gauge', 'Gauge'], ['scale', 'Scale'], ['blocks', 'Blocks'], ['bar', 'Bar'], ['number', 'Number']]
const PARTS: Row = { summary: 'What happened', talk: 'Conversation', observables: 'Observables', files: 'Files', results: 'Results about the case', tasks: 'Tasks', agents: 'AI agents', fields: 'Your own fields', facts: 'Details' }
const COLS: Row = { score: 'Risk', status: 'Status', time: 'Time left', assignee: 'Analyst', age: 'Age' }, TYPES: Row = { text: 'Text', number: 'Number', choice: 'Choice', yesno: 'Yes or no', date: 'Date', link: 'Link' }
const UNITS: [string, number][] = [['min', 1], ['hours', 60], ['days', 1440]]

/** Starting points. Each one only says what is different from how SOC Beacon comes. */
const named = (l: Row) => Object.fromEntries(Object.entries(l).map(([k, [name, short, tone, on]]: any) => [k, { name, short, tone, on }]))
const START: { name: string; about: string; look: Row }[] = [
  { name: 'Small team', about: 'How SOC Beacon comes: four severities, a conversation, no time limits.', look: {} },
  { name: 'SOC with time limits', about: 'P1 to P5, a limit to start and to close, escalation as a step.', look: {
    severity: { style: 'codes', levels: named({ critical: ['Critical', 'P1', 'red', true], high: ['High', 'P2', 'orange', true], medium: ['Medium', 'P3', 'amber', true], low: ['Low', 'P4', 'teal', true], info: ['Info', 'P5', 'grey', true] }) }, score: { style: 'gauge' },
    steps: [{ name: 'Triage', status: 'open' }, { name: 'Escalated to tier 2', status: 'open' }, { name: 'Waiting for the user', status: 'waiting' }], times: { on: true }, list: { columns: ['score', 'status', 'time', 'assignee'] },
    page: { main: ['summary', 'talk'], side: ['fields', 'tasks', 'observables', 'files', 'results', 'agents', 'facts'] }, fields: [{ name: 'Business unit', type: 'text' }, { name: 'Root cause', type: 'choice', options: ['Phishing', 'Stolen password', 'Vulnerability', 'Wrong setup', 'Insider', 'Not known'], need: true }] } },
  { name: 'Service provider', about: 'Every case has a customer and a ticket number, and both are in the list.', look: {
    severity: { style: 'labels' }, score: { style: 'number', max: 10 }, statuses: { open: 'In progress', waiting: 'With the customer' }, times: { on: true }, list: { columns: ['score', 'status', 'time', 'assignee'] },
    fields: [{ name: 'Customer', type: 'text', list: true, need: true }, { name: 'Ticket', type: 'text', list: true }, { name: 'Customer was told', type: 'yesno', need: true }], page: { main: ['summary', 'talk'], side: ['fields', 'tasks', 'observables', 'files', 'results', 'agents', 'facts'] } } },
  { name: 'Incident response', about: 'The steps of a response, from analysis to recovery. Evidence comes first.', look: {
    severity: { style: 'signs' }, score: { style: 'scale' }, steps: [{ name: 'Analysis', status: 'open' }, { name: 'Containment', status: 'open' }, { name: 'Removal', status: 'open' }, { name: 'Recovery', status: 'open' }, { name: 'Lessons learned', status: 'waiting' }],
    fields: [{ name: 'Systems affected', type: 'number' }, { name: 'Personal data affected', type: 'yesno', need: true }, { name: 'Authority was told', type: 'date' }], page: { main: ['summary', 'observables', 'files', 'results', 'talk'], side: ['tasks', 'fields', 'agents', 'facts'], talk: 'lines' } } },
]
const mix = (a: any, b: any): any => (b && typeof b === 'object' && !Array.isArray(b) ? { ...a, ...Object.fromEntries(Object.entries(b).map(([k, v]) => [k, mix(a?.[k], v)])) } : b === undefined ? a : b)

const Part = ({ t, about, children }: { t: string; about?: string; children: ReactNode }) => <section className="border-t border-line py-7"><h2 className="h">{t}</h2>{about && <p className="mt-0.5 mb-4 max-w-xl text-dim">{about}</p>}<div className={about ? '' : 'mt-4'}>{children}</div></section>
const Choice = ({ on, label, set, children }: { on: boolean; label: string; set: () => void; children: ReactNode }) => <button type="button" role="radio" aria-checked={on} onClick={set} className={`flex min-h-[86px] flex-col justify-between gap-3 rounded-lg border p-3 text-left ${on ? 'border-accent bg-sel' : 'border-line hover:border-edge'}`}><span className="flex min-h-9 flex-wrap items-center gap-x-2.5 gap-y-1.5">{children}</span><span className={`text-[13px] ${on ? 'font-medium' : 'text-dim'}`}>{label}</span></button>
const Colors = ({ v, set, label }: { v: string; set: (t: string) => void; label: string }) => <span className="relative inline-flex h-[34px] flex-none items-center gap-1.5 rounded-md border border-edge px-2"><span className="size-4 rounded" style={{ background: `var(--t-${v})` }} /><I n="down" s={12} className="text-faint" /><select aria-label={label} value={v} onChange={(e) => set(e.target.value)} className="absolute inset-0 w-full cursor-pointer opacity-0">{TONES.map((t) => <option key={t} value={t}>{cap(t)}</option>)}</select></span>
function Time({ v, set, label }: { v: number; set: (m: number) => void; label: string }) {
  const best = v && v % 1440 === 0 ? 1440 : v && v % 60 === 0 ? 60 : 1, [unit, setUnit] = useState(best)
  useEffect(() => { if (v % unit) setUnit(1) }, [v])
  return <span className="flex"><input aria-label={label} type="number" min={0} className="input !w-16 !rounded-r-none" placeholder="none" value={v ? v / unit : ''} onChange={(e) => set(Math.round(Number(e.target.value) * unit))} /><select aria-label={`${label}, unit`} className="input !w-auto !rounded-l-none !border-l-0 !px-1 text-[13px]" value={unit} onChange={(e) => { const u = Number(e.target.value); set((v / unit) * u); setUnit(u) }}>{UNITS.map(([t, u]) => <option key={t} value={u}>{t}</option>)}</select></span>
}

/** Where the parts of a case are. Drag them, or use the arrows. */
function Places({ page, set }: { page: Row; set: (p: Row) => void }) {
  const [drag, setDrag] = useState(''), [over, setOver] = useState(''), off = Object.keys(PARTS).filter((k) => !page.main.includes(k) && !page.side.includes(k))
  const put = (k: string, to: string, i: number) => { const was = [...page[to === 'off' ? 'main' : to]].indexOf(k), m = page.main.filter((x: string) => x !== k), s = page.side.filter((x: string) => x !== k), l = to === 'main' ? m : to === 'side' ? s : null; if (l) l.splice(was >= 0 && was < i ? i - 1 : i, 0, k); set({ ...page, main: m, side: s }) }
  const List = ({ to, title, list }: { to: string; title: string; list: string[] }) => <div onDragOver={(e) => { if (drag) { e.preventDefault(); setOver(to) } }} onDrop={(e) => { e.preventDefault(); if (drag) put(drag, to, list.length); setDrag(''); setOver('') }} className={`rounded-lg border p-2 ${over === to && drag ? 'border-accent' : 'border-line'}`}><p className="px-1.5 pb-1.5 text-[13px] text-faint">{title}</p>
    <ul className="min-h-9 space-y-1">{list.map((k, i) => <li key={k} draggable onDragStart={(e) => { setDrag(k); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', k) }} onDragEnd={() => { setDrag(''); setOver('') }} onDrop={(e) => { if (drag) { e.preventDefault(); e.stopPropagation(); put(drag, to, i); setDrag(''); setOver('') } }} className={`flex items-center gap-1 rounded-md border border-line bg-raise py-1 pr-1 pl-1.5 ${drag === k ? 'opacity-40' : ''}`}><I n="grip" s={14} className="cursor-grab text-faint" /><span className="min-w-0 flex-1 truncate">{PARTS[k]}</span>
      {to !== 'off' && i > 0 && <button type="button" aria-label={`${PARTS[k]} up`} className="p-1 text-faint hover:text-ink" onClick={() => put(k, to, i - 1)}><I n="down" s={12} className="rotate-180" /></button>}
      <span className="relative p-1 text-faint hover:text-ink"><I n="down" s={12} className="-rotate-90" /><select aria-label={`Move ${PARTS[k]}`} value={to} onChange={(e) => put(k, e.target.value, 99)} className="absolute inset-0 w-full cursor-pointer opacity-0"><option value="main">Wide column</option><option value="side">Narrow column</option><option value="off">Not shown</option></select></span></li>)}</ul></div>
  return <div className="grid gap-3 sm:grid-cols-[1.4fr_1.1fr_1fr]">{List({ to: 'main', title: 'Wide column', list: page.main })}{List({ to: 'side', title: 'Narrow column', list: page.side })}{List({ to: 'off', title: 'Not shown', list: off })}</div>
}

const T = Date.now(), EX: Row[] = [
  { id: 41, title: 'Sign-in worked after 43 failures on web1', severity: 'critical', status: 'open', score: 92, source: 'Wazuh', assignee_name: 'Marta Ruiz', started: 'x', created: new Date(T - 5.2 * 3600_000).toISOString() },
  { id: 40, title: 'New administrator in the domain', severity: 'high', status: 'new', score: 55, source: 'Entra ID', assignee_name: null, started: null, created: new Date(T - 50 * 60_000).toISOString() },
  { id: 38, title: 'Outdated VPN client on 12 laptops', severity: 'low', status: 'waiting', score: 12, source: 'Scanner', assignee_name: 'Kenji Mori', started: 'x', created: new Date(T - 40 * 3600_000).toISOString() },
]
function Example({ v }: { v: Row }) {
  const c: Row = { ...EX[0], step: v.steps.find((s: Row) => s.status === 'open' && s.id)?.id ?? null }, step = v.steps.find((s: Row) => s.status === 'open')?.name, right = v.page.talk === 'bubbles'
  const cell = (t: string, x: ReactNode) => <div className="min-w-0 px-3 py-2"><p className="text-[11px] text-faint">{t}</p><div className="flex min-h-8 items-center">{x}</div></div>
  return <LookIs value={v}><div className="overflow-hidden rounded-xl border border-line bg-bg" aria-label="Example">
    <p className="border-b border-line bg-side px-3 py-1.5 text-[12px] text-faint">Example, changes while you choose</p>
    <div className="divide-y divide-line">{EX.map((x) => <div key={x.id} className={`flex items-center gap-2.5 px-3 ${v.list.dense ? 'py-1' : 'py-2'}`}><Sev v={x.severity} s={19} /><span className="min-w-0 flex-1"><span className="block truncate font-medium">{x.title}</span><span className="block truncate text-[12px] text-faint">{x.source}{v.fields.filter((f: Row) => f.list).map((f: Row) => `, ${f.name}`).join('')}{v.list.columns.includes('time') && <span className="ml-2"><Due c={x} /></span>}</span></span>{v.list.columns.includes('score') && <Score v={x.score} />}</div>)}</div>
    <div className="border-t-8 border-side px-3 pt-3"><p className="text-[16px] leading-tight font-semibold">{c.title}</p></div>
    <div className="m-3 grid grid-cols-2 divide-line rounded-lg border border-line [&>*:nth-child(2n)]:border-l [&>*:nth-child(n+3)]:border-t [&>*]:border-line">{cell('Severity', <Sev v={c.severity} text s={20} />)}{cell('Status', <span className="flex min-w-0 items-center gap-2 font-medium"><Stat v="open" /><span className="truncate">{step || statusName(v, placeOf(c))}</span></span>)}{cell('Risk', <Score v={c.score} big />)}{cell('Time', <Due c={c} big />)}</div>
    <div className="space-y-2 px-3 pb-3 text-[13px]"><div className="flex items-start gap-2"><Face type="agent" name="" s={24} /><p className={right ? 'rounded-2xl rounded-tl-md bg-hover px-3 py-1.5' : 'pt-0.5'}>A new user was created four minutes after the sign-in.</p></div><div className={`flex items-start gap-2 ${right ? 'justify-end pl-10' : ''}`}>{!right && <Face type="user" name="Marta Ruiz" s={24} />}<p className={right ? 'rounded-2xl rounded-tr-md bg-sel px-3 py-1.5' : 'pt-0.5'}>I isolated web1. Can you check the other servers?</p></div></div>
  </div></LookIs>
}

export function Design({ start, save }: { start: Row; save: (v: Row) => Promise<unknown> }) {
  const [v, setV] = useState<Row>(start), { busy, run } = useDo(), dirty = JSON.stringify(v) !== JSON.stringify(start), l = v
  const set = (k: string, p: Row) => setV((o) => ({ ...o, [k]: Array.isArray(p) ? p : { ...o[k], ...p } })), row = (k: string, i: number, p: Row | null) => setV((o) => ({ ...o, [k]: p ? o[k].map((x: Row, j: number) => (j === i ? { ...x, ...p } : x)) : o[k].filter((_: unknown, j: number) => j !== i) }))
  const swap = (k: string, i: number) => setV((o) => { const a = [...o[k]]; [a[i - 1], a[i]] = [a[i], a[i - 1]]; return { ...o, [k]: a } })
  const lev = (s: string, p: Row) => set('severity', { levels: { ...v.severity.levels, [s]: { ...v.severity.levels[s], ...p } } })
  useEffect(() => setV(start), [JSON.stringify(start)])
  useEffect(() => { leave.current = dirty; return () => { leave.current = false } }, [dirty])
  const begin = async (x: Row) => { const base = await api('GET', '/api/settings/look/default'); setV(mix(base, x)) }
  const down = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(v, null, 2)], { type: 'application/json' })); a.download = 'socbeacon-case-design.json'; a.click() }
  const up = (f?: File) => f && run(async () => { let x; try { x = JSON.parse(await f.text()) } catch { throw new Error('This file is not a case design.') } if (!x?.severity) throw new Error('This file is not a case design.'); await begin(x) })
  const more = (k: string, n: Row, t: string) => <button type="button" className="btn small mt-2" onClick={() => setV((o) => ({ ...o, [k]: [...o[k], n] }))}><I n="plus" s={13} />{t}</button>
  const tools = (k: string, i: number) => <span className="flex">{i > 0 && <button type="button" aria-label="Up" className="btn quiet small !px-1.5" onClick={() => swap(k, i)}><I n="down" s={13} className="rotate-180" /></button>}<button type="button" aria-label="Remove" className="btn quiet small !px-1.5" onClick={() => row(k, i, null)}><I n="x" s={13} /></button></span>
  return (
    <LookIs value={l}><form onSubmit={(e) => { e.preventDefault(); void run(() => save(v), 'Saved. Everybody sees it now.') }}>
      <div className="mb-6 max-w-xl"><h1 className="text-lg font-semibold">Case design</h1><p className="mt-1 text-dim">Make the cases fit the way your team works. Names and looks change for everybody. The API keeps its words, so nothing that is connected breaks.</p></div>
      <div className="grid grid-cols-[minmax(0,1fr)] gap-x-10 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0">
          <h2 className="h mb-2">Start from</h2><div className="mb-3 grid gap-2 sm:grid-cols-2">{START.map((s) => <button key={s.name} type="button" onClick={() => void run(() => begin(s.look))} className="rounded-lg border border-line p-3 text-left hover:border-edge"><span className="block font-medium">{s.name}</span><span className="text-[13px] text-dim">{s.about}</span></button>)}</div>
          <div className="mb-7 flex flex-wrap gap-1"><button type="button" className="btn quiet small -ml-2" onClick={down}><I n="save" s={14} />Save as a file</button><label className="btn quiet small relative cursor-pointer"><I n="file" s={14} />Open a file<input type="file" accept=".json,application/json" className="absolute inset-0 cursor-pointer opacity-0" onChange={(e) => { void up(e.target.files?.[0]); e.target.value = '' }} /></label></div>

          <Part t="Severity" about="How bad a case could be. The worst always looks the heaviest.">
            <div role="radiogroup" aria-label="How a severity looks" className="mb-5 grid grid-cols-2 gap-2 sm:grid-cols-3">{SEVERITY.map(([k, t]) => <LookIs key={k} value={{ ...v, severity: { ...v.severity, style: k } }}><Choice on={v.severity.style === k} label={t} set={() => set('severity', { style: k })}>{levels(v).map((s) => <Sev key={s} v={s} />)}</Choice></LookIs>)}</div>
            <ul className="space-y-2">{SEV.map((s) => { const x = v.severity.levels[s]; return <li key={s} className={`flex flex-wrap items-center gap-2 ${x.on ? '' : 'opacity-60'}`}><input type="checkbox" aria-label={`Use ${s}`} checked={x.on} onChange={(e) => lev(s, { on: e.target.checked })} className="size-3.5 accent-[var(--accent)]" /><span className="w-16 font-mono text-[12px] text-faint">{s}</span><input aria-label={`Name of ${s}`} maxLength={24} required className="input !w-36" value={x.name} onChange={(e) => lev(s, { name: e.target.value })} /><input aria-label={`Code of ${s}`} maxLength={4} required className="input !w-16 font-mono" value={x.short} onChange={(e) => lev(s, { short: e.target.value })} /><Colors label={`Colour of ${s}`} v={x.tone} set={(tone) => lev(s, { tone })} /></li> })}</ul>
          </Part>

          <Part t="Risk score" about="How sure the evidence is, from tools, agents and people. It is always stored from 0 to 100.">
            <div role="radiogroup" aria-label="How the score looks" className="mb-5 grid grid-cols-2 gap-2 sm:grid-cols-3">{SCORES.map(([k, t]) => <LookIs key={k} value={{ ...v, score: { ...v.score, style: k } }}><Choice on={v.score.style === k} label={t} set={() => set('score', { style: k })}><Score v={18} /><Score v={92} /></Choice></LookIs>)}</div>
            <div className="grid max-w-xl gap-x-4 gap-y-3 sm:grid-cols-3"><Field label="Shown as">{(id) => <select id={id} className="input" value={v.score.max} onChange={(e) => set('score', { max: Number(e.target.value) })}><option value={100}>0 to 100</option><option value={10}>0.0 to 10.0</option><option value={5}>0.0 to 5.0</option></select>}</Field><Field label="Middle band from">{(id) => <input id={id} type="number" min={1} max={99} required className="input" value={v.score.odd} onChange={(e) => set('score', { odd: e.target.value === '' ? '' : Number(e.target.value) })} />}</Field><Field label="Highest band from">{(id) => <input id={id} type="number" min={2} max={100} required className="input" value={v.score.bad} onChange={(e) => set('score', { bad: e.target.value === '' ? '' : Number(e.target.value) })} />}</Field>
              {['Lowest band is called', 'Middle band is called', 'Highest band is called'].map((t, i) => <Field key={t} label={t}>{(id) => <input id={id} maxLength={20} required className="input" value={v.score.words[i]} onChange={(e) => set('score', { words: v.score.words.map((w: string, j: number) => (j === i ? e.target.value : w)) })} />}</Field>)}</div>
          </Part>

          <Part t="Status and steps" about="The four statuses can have other names. Steps are your own stages inside a status, for example “Containment”.">
            <div className="mb-5 grid max-w-xl gap-3 sm:grid-cols-2">{STATUSES.map((s) => <Field key={s} label={cap(s)}>{(id) => <div className="flex items-center gap-2"><Stat v={s} /><input id={id} maxLength={40} required className="input" value={v.statuses[s]} onChange={(e) => set('statuses', { [s]: e.target.value })} /></div>}</Field>)}</div>
            <ul className="space-y-2">{v.steps.map((s: Row, i: number) => <li key={i} className="flex max-w-xl items-center gap-2"><input aria-label="Name of the step" maxLength={40} required autoFocus={!s.name} className="input" placeholder="Containment" value={s.name} onChange={(e) => row('steps', i, { name: e.target.value })} /><select aria-label="Part of" className="input !w-44" value={s.status} onChange={(e) => row('steps', i, { status: e.target.value })}>{['new', 'open', 'waiting'].map((k) => <option key={k} value={k}>{v.statuses[k]}</option>)}</select>{tools('steps', i)}</li>)}</ul>{more('steps', { name: '', status: 'open' }, 'Step')}
            <p className="mt-3 text-[13px] text-faint">People choose from: {places(v).map((p) => p[1]).filter(Boolean).join(', ')}.</p>
          </Part>

          <Part t="Your own fields" about="What you need to know about every case: the customer, a ticket number, the root cause. The API and the agents can fill them in too.">
            <ul className="space-y-3">{v.fields.map((f: Row, i: number) => <li key={i} className="max-w-2xl rounded-lg border border-line p-3"><div className="flex flex-wrap items-center gap-2"><input aria-label="Name of the field" maxLength={60} required autoFocus={!f.name} className="input !w-auto min-w-40 flex-1" placeholder="Customer" value={f.name} onChange={(e) => row('fields', i, { name: e.target.value })} /><select aria-label="Kind" className="input !w-32" value={f.type} onChange={(e) => row('fields', i, { type: e.target.value, options: f.options ?? [] })}>{Object.entries(TYPES).map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select>{tools('fields', i)}</div>
              {f.type === 'choice' && <textarea aria-label="Choices, one on each line" rows={Math.max(2, (f.options ?? []).length)} required className="input mt-2" placeholder="One choice on each line" value={(f.options ?? []).join('\n')} onChange={(e) => row('fields', i, { options: e.target.value.split('\n') })} />}
              <div className="mt-2.5 flex flex-wrap gap-x-6 gap-y-1"><Check on={!!f.need} set={(need) => row('fields', i, { need })} label="Needed to close a case" /><Check on={!!f.list} set={(list) => row('fields', i, { list })} label="In the list of cases" /></div></li>)}</ul>{more('fields', { name: '', type: 'text', options: [], need: false, list: false }, 'Field')}
          </Part>

          <Part t="Time limits"><Switch on={v.times.on} set={(on) => set('times', { on })} label="Show how much time is left" hint="Counted from when the case was opened, day and night. Empty means no limit." />
            {v.times.on && <table className="mt-4"><thead className="text-left text-[13px] text-faint"><tr><th className="pr-6 font-normal" /><th className="pr-6 font-normal">Somebody starts within</th><th className="font-normal">Closed within</th></tr></thead><tbody>{levels(v).map((s) => <tr key={s}><td className="py-1 pr-6"><Sev v={s} text /></td>{(['start', 'close'] as const).map((k) => <td key={k} className="py-1 pr-6"><Time label={`${level(v, s).name}, ${k}`} v={v.times[k][s]} set={(m) => set('times', { [k]: { ...v.times[k], [s]: m } })} /></td>)}</tr>)}</tbody></table>}</Part>

          <Part t="What a case was" about="Asked when a case is closed.">
            <div className="max-w-2xl space-y-2">{Object.entries(v.verdicts as Row).map(([k, x]) => <div key={k} className="grid gap-2 sm:grid-cols-[200px_1fr]"><input aria-label={`Name of ${k}`} maxLength={60} required className="input" value={x.name} onChange={(e) => set('verdicts', { [k]: { ...x, name: e.target.value } })} /><input aria-label={`Explanation of ${k}`} maxLength={200} className="input" value={x.about} onChange={(e) => set('verdicts', { [k]: { ...x, about: e.target.value } })} /></div>)}</div></Part>

          <Part t="Page of a case" about="Drag the parts to where your team needs them.">
            <Places page={v.page} set={(p) => set('page', p)} />
            <div role="radiogroup" aria-label="Conversation" className="mt-4 flex flex-wrap gap-x-6 gap-y-2">{[['bubbles', 'Conversation with bubbles'], ['lines', 'Conversation without bubbles, for long texts']].map(([k, t]) => <label key={k} className="flex items-center gap-2"><input type="radio" name="talk" checked={v.page.talk === k} onChange={() => set('page', { talk: k })} className="accent-[var(--accent)]" />{t}</label>)}</div></Part>

          <Part t="List of cases"><div className="flex flex-wrap gap-x-6 gap-y-2">{Object.entries(COLS).map(([k, t]) => <Check key={k} on={v.list.columns.includes(k)} set={(on) => set('list', { columns: Object.keys(COLS).filter((x) => (x === k ? on : v.list.columns.includes(x))) })} label={t} />)}</div>
            <div className="mt-5 space-y-3"><Switch on={v.list.group} set={(group) => set('list', { group })} label="Group by severity" /><Switch on={v.list.dense} set={(dense) => set('list', { dense })} label="Small rows" hint="More cases on one screen." /></div></Part>
        </div>
        <aside className="max-xl:hidden"><div className="sticky top-20"><Example v={v} /></div></aside>
      </div>
      {dirty && <div className="sticky bottom-4 z-10 mt-2 flex items-center gap-3 rounded-xl border border-edge bg-raise px-4 py-3 shadow-xl"><span className="mr-auto">Not saved yet</span><button type="button" className="btn quiet" onClick={() => setV(start)}>Undo</button><button className="btn main" disabled={busy}>Save for everybody</button></div>}
    </form></LookIs>
  )
}
