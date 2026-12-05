// The conversation of a case: what people, programs and AI agents wrote, with everything that happened in between.
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Busy, Found, I, Md, api, cap, many, size, when, type Row } from './lib.tsx'
import { Sev, say, shown, statusName, useLook, verdictName, level } from './look.tsx'
import { Select } from './select.tsx'

const TALK = ['comment', 'agent'], clock = (iso: string) => new Date(iso).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
const dayOf = (iso: string) => new Date(iso).toDateString()
const dayName = (iso: string) => { const d = new Date(iso), t = new Date(), y = new Date(Date.now() - 86400_000); return d.toDateString() === t.toDateString() ? 'Today' : d.toDateString() === y.toDateString() ? 'Yesterday' : d.toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', ...(d.getFullYear() === t.getFullYear() ? {} : { year: 'numeric' }) }) }
const plain = (t: string) => t.replace(/\*\*|`|^#+ /gm, '')
const letters = (n: string) => n.replace(/ \(suggested by .*/, '').split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase()
export const word = (l: Row, k: string, v: any) => (v === null || v === undefined || v === '' ? 'nothing' : k === 'status' ? statusName(l, v) : k === 'verdict' ? verdictName(l, v) : k === 'severity' ? level(l, v).name : k === 'score' ? shown(l, v) : Array.isArray(v) ? v.join(', ') || 'nothing' : say(v))

export const Face = ({ type, name, s = 30 }: { type: string; name: string; s?: number }) => <span aria-hidden="true" style={{ width: s, height: s }} className={`grid flex-none place-items-center rounded-full text-[11px] font-semibold ${type === 'agent' ? 'bg-sel text-accent' : type === 'key' || type === 'system' ? 'border border-line bg-side text-faint' : 'bg-hover text-dim'}`}>{type === 'agent' ? <I n="bot" s={s * 0.55} /> : type === 'key' || type === 'system' ? <I n="plug" s={s * 0.5} /> : letters(name)}</span>

export const asks = (l: Row, p: Row) => { const { case: _c, reason, ...i } = p.input; return p.op === 'set_score' ? `Set the risk score to ${shown(l, i.score)}` : p.op === 'add_comment' ? (i.note ? 'Write a note' : 'Write a message') : p.op === 'add_tasks' ? `Add ${many(i.tasks.length, 'task')}` : p.op === 'add_observables' ? `Add ${many(i.observables.length, 'observable')}` : p.op === 'update_case' ? Object.entries(i).flatMap(([k, v]) => (k === 'fields' ? Object.entries(v as Row).map(([f, x]) => `${l.fields.find((y: Row) => y.id === f)?.name ?? f}: ${say(x)}`) : [`${k === 'assignee' ? 'Analyst' : cap(k)}: ${word(l, k, v)}`])).join(', ') : p.op === 'create_case' ? `Open another case: ${i.title}` : cap(p.op.replaceAll('_', ' ')) }
const why = (p: Row) => p.input.reason ?? p.input.text ?? p.input.summary ?? (p.input.tasks?.map((t: string) => `- ${t}`).join('\n')) ?? p.input.observables?.map((o: Row) => `- ${o.value}${o.note ? `: ${o.note}` : ''}`).join('\n') ?? ''

const Steps = ({ r }: { r: Row }) => r.steps.length > 0 ? <details className="mt-2 text-[13px]"><summary className="text-faint hover:text-ink">How it got there: {many(r.steps.length, 'step')}{r.tokens_in + r.tokens_out >= 1000 && `, ${Math.round((r.tokens_in + r.tokens_out) / 1000)}k tokens`}</summary><ol className="mt-1.5 space-y-1.5">{r.steps.map((s: Row, i: number) => <li key={i} className="text-dim">{s.text ? <Md text={s.text} /> : <><span className="text-ink">{s.tool}</span>{s.proposed && ', suggested'}{s.error && <span className="text-critical">, {s.error}</span>}<span className="block font-mono text-[12px] break-all text-faint">{JSON.stringify(s.input)}</span></>}</li>)}</ol></details> : null

function Asks({ list, write, busy, decide }: { list: Row[]; write: boolean; busy: boolean; decide: (p: Row, yes: boolean) => void }) {
  const l = useLook()
  return <ul className="mt-3 divide-y divide-line overflow-hidden rounded-lg border border-line bg-bg">{list.map((p) => <li key={p.id} className="flex flex-wrap items-start gap-x-3 gap-y-2 px-3 py-2.5"><div className="min-w-[12rem] flex-1"><p className="font-medium">{asks(l, p)}</p>{why(p) && <div className="text-[13px] text-dim"><Md text={why(p)} /></div>}</div>{p.status !== 'open' ? <span className={`pt-px text-[13px] ${p.status === 'accepted' ? 'text-good' : 'text-faint'}`}>{cap(p.status)}{p.decided_by && ` by ${p.decided_by}`}</span> : write && <span className="flex gap-1.5"><button className="btn small main" disabled={busy} onClick={() => decide(p, true)}>Accept</button><button className="btn small" disabled={busy} onClick={() => decide(p, false)}>Reject</button></span>}</li>)}</ul>
}

/** One quiet line: a change, a result, a task */
/** What somebody did, in words */
export function Did({ e }: { e: Row }): ReactNode {
  const l = useLook(), d = e.data
  return e.kind === 'created' ? 'opened the case' : e.kind === 'change' ? <>{Object.entries(d as Row).map(([k, v], i) => { const own = k.startsWith('field:'), known = own || ['severity', 'status', 'verdict', 'assignee', 'score', 'tags'].includes(k); return <span key={k}>{i > 0 && ', '}{k === 'description' ? 'edited the details' : k === 'title' ? <>renamed it to “{v[1]}”</> : known ? <>{k === 'assignee' ? 'analyst' : own ? k.slice(6) : k === 'score' ? 'risk score' : k}: {v[0] !== null && v[0]?.length !== 0 && <><span className="line-through opacity-70">{word(l, k, v[0])}</span> </>}<span className="text-ink">{word(l, k, v[1])}</span></> : <><span className="font-mono text-[12px] break-all">{k}</span> is <span className="text-ink">{word(l, k, v[1])}</span></>}</span> })}{e.text && <span className="block">{e.text}</span>}</>
    : e.kind === 'observables' ? <>added {(d as string[]).slice(0, 4).map((x, i) => <span key={i}>{i > 0 && ', '}<span className="font-mono text-[12px] break-all">{x}</span></span>)}{d.length > 4 && ` and ${d.length - 4} more`}</> : e.kind === 'tasks' ? <>added {d.length === 1 ? `the task “${d[0]}”` : many(d.length, 'task')}</> : e.kind === 'task.done' ? <>finished “{e.text}”</> : e.kind === 'task.reopened' ? <>opened “{e.text}” again</> : e.kind === 'removed' ? <>removed <span className="break-all">{e.text}</span></>
      : e.kind === 'analysis' ? <>used {d.tool}{d.target && <> on <span className="font-mono text-[12px] break-all">{d.target}</span></>}: <Found v={d.verdict} />{d.score !== null && d.score !== undefined && <span className="tabular-nums">, risk {shown(l, d.score)}</span>}</> : e.kind === 'merged' ? <>merged with {e.text}</> : e.text
}
const Line = ({ e }: { e: Row }) => <li className="flex items-baseline gap-2.5 py-[3px] text-[13px] text-dim"><span aria-hidden="true" className="size-1.5 flex-none -translate-y-px rounded-full bg-edge" /><p className="min-w-0 flex-1 break-words"><span className="font-medium text-ink">{e.by_name}</span> <Did e={e} /></p><time className="text-[12px] text-faint tabular-nums" dateTime={e.at} title={new Date(e.at).toLocaleString()}>{clock(e.at)}</time></li>
function Quiet({ list }: { list: Row[] }) {
  const [all, setAll] = useState(false), cut = !all && list.length > 4, show = cut ? [list[0], ...list.slice(-2)] : list
  return <ul className="my-2 ml-[42px]">{show.map((e, i) => <div key={e.id} className="contents">{cut && i === 1 && <li><button className="my-0.5 ml-4 rounded-full border border-line px-2.5 text-[12px] leading-5 text-faint hover:border-edge hover:text-ink" onClick={() => setAll(true)}>{many(list.length - 3, 'more change')}</button></li>}<Line e={e} /></div>)}</ul>
}
function Alert({ e, known }: { e: Row; known: string }) {
  const d = e.data
  return <li className="my-3 flex gap-3"><Face type="key" name={d.source} /><div className="min-w-0 flex-1 rounded-lg border border-line px-3.5 py-2.5"><p className="flex flex-wrap items-center gap-x-2 text-[13px] text-faint"><span className="font-medium text-ink">{d.source}</span>sent an alert<time className="ml-auto tabular-nums" dateTime={e.at} title={new Date(e.at).toLocaleString()}>{clock(e.at)}</time></p><p className="mt-1 flex items-start gap-2 font-medium break-words"><span className="mt-px"><Sev v={d.severity} /></span><span className="min-w-0">{e.text}</span></p>{d.description && d.description !== known && <div className="mt-1 text-dim"><Md text={d.description} /></div>}{d.raw && <details className="mt-1.5" open={d.raw.length < 300 && d.raw.split('\n').length < 5}><summary className="text-[13px] text-faint hover:text-ink">The alert as it came</summary><pre className="mt-1.5 max-h-80 overflow-auto rounded-md bg-side p-2.5 font-mono text-[12px] whitespace-pre-wrap break-words">{d.raw}</pre></details>}</div></li>
}

interface Can { me: Row; write: boolean; busy: boolean; names: string[]; url: string; act: (f: () => Promise<unknown>, done?: string) => Promise<boolean> }
function Message({ e, first, c, can, onReply }: { e: Row; first: boolean; c: Row; can: Can; onReply: (e: Row) => void }) {
  const l = useLook(), [edit, setEdit] = useState<string | null>(null), d = e.data ?? {}, own = !!e.by_id && e.by_id === can.me.id, right = own && l.page.talk === 'bubbles', bubbles = l.page.talk === 'bubbles'
  const run = e.kind === 'agent' ? c.runs.find((r: Row) => r.id === d.run) : null, props = run ? [...c.proposals, ...c.decided].filter((p: Row) => p.run_id === run.id).sort((a, b) => a.id - b.id) : []
  const to = d.reply ? c.activity.find((x: Row) => x.id === d.reply) : null, file = e.kind === 'file' ? c.files.find((f: Row) => f.name === e.text && f.sha256 === d.sha256) : null, at = `${can.url}/comments/${e.id}`
  const jump = () => { const x = document.getElementById(`m${d.reply}`); x?.scrollIntoView({ block: 'center', behavior: 'smooth' }); x?.classList.remove('found'); void x?.offsetWidth; x?.classList.add('found') }
  const tool = (n: any, t: string, f: () => void) => <button key={t} aria-label={t} title={t} className="grid size-7 place-items-center rounded text-faint hover:bg-hover hover:text-ink" onClick={f}><I n={n} s={14} /></button>
  return (
    <li id={`m${e.id}`} className={`group/m flex scroll-mt-20 gap-3 rounded-lg ${first ? 'mt-3.5' : 'mt-1'} ${right ? 'flex-row-reverse' : ''}`}>
      {right ? null : first ? <Face type={e.by_type} name={e.by_name} /> : <span className="w-[30px] flex-none" />}
      <div className={`flex min-w-0 flex-1 flex-col ${right ? 'items-end pl-8 sm:pl-20' : bubbles ? 'items-start sm:pr-12' : ''}`}>
        {first && <p className="mb-1 flex flex-wrap items-baseline gap-x-2 text-[13px]"><span className="font-semibold">{right ? 'You' : e.by_name}</span>{e.by_type === 'agent' && <span className="rounded bg-sel px-1.5 text-[11px] leading-[17px] font-medium text-accent">AI agent</span>}{e.by_type === 'key' && <span className="rounded bg-hover px-1.5 text-[11px] leading-[17px] text-dim">Program</span>}<time className="text-faint tabular-nums" dateTime={e.at} title={new Date(e.at).toLocaleString()}>{clock(e.at)}</time></p>}
        <div className={`flex max-w-full items-start gap-1 ${right ? 'flex-row-reverse' : ''} ${bubbles ? '' : 'w-full'}`}>
          <div className={`min-w-0 ${edit !== null ? 'w-[min(560px,80vw)]' : ''} ${d.removed ? 'text-faint italic' : d.note ? 'rounded-lg border border-[color-mix(in_srgb,var(--medium)_45%,transparent)] bg-[color-mix(in_srgb,var(--medium)_9%,var(--bg))] px-3.5 py-2.5' : !bubbles ? 'flex-1' : `rounded-2xl px-3.5 py-2 ${right ? 'rounded-tr-md bg-sel' : 'rounded-tl-md bg-hover'}`}`}>
            {d.removed ? <p>Message removed by {d.removed}</p> : <>
              {d.note && <p className="mb-1 flex items-center gap-1.5 text-[12px] font-semibold text-medium"><I n="pin" s={13} />Note</p>}
              {to && <button onClick={jump} className="mb-1.5 block w-full max-w-md rounded-md border-l-2 border-edge bg-bg/50 px-2 py-1 text-left text-[13px] text-dim hover:border-accent"><span className="block font-medium text-ink">{to.by_name}</span><span className="line-clamp-2 break-words">{plain(to.text) || 'Message removed'}</span></button>}
              {d.ask && <p className="mb-0.5 flex items-center gap-1.5 text-[12px] text-accent"><I n="bot" s={13} />To {d.ask}</p>}
              {edit !== null ? <form onSubmit={(x) => { x.preventDefault(); void can.act(() => api('PATCH', at, { text: edit })).then((ok) => ok && setEdit(null)) }}><textarea autoFocus aria-label="Message" rows={Math.min(12, edit.split('\n').length + 1)} className="input" value={edit} onChange={(x) => setEdit(x.target.value)} onKeyDown={(x) => { if (x.key === 'Escape') setEdit(null) }} /><span className="mt-2 flex gap-2"><button className="btn small main" disabled={can.busy || !edit.trim()}>Save</button><button type="button" className="btn small quiet" onClick={() => setEdit(null)}>Cancel</button></span></form>
                : e.kind === 'file' ? <span className="flex items-center gap-2.5"><span className="grid size-8 flex-none place-items-center rounded-md border border-line bg-bg text-dim"><I n="file" /></span><span className="min-w-0"><span className="block font-medium break-all">{e.text}</span><span className="block text-[13px] text-faint">{size(d.size)}{!file && ', not in the case any more'}{file?.verdict && <>, <Found v={file.verdict} /></>}</span></span></span> : <Md text={e.text} names={can.names} />}
              {d.was && <details className="mt-1 text-[12px] text-faint"><summary className="hover:text-ink">Edited</summary>{d.was.map((w: Row, i: number) => <div key={i} className="mt-1.5 border-l-2 border-line pl-2 text-[13px] text-dim">Until {when(w.until)}:<Md text={w.text} /></div>)}</details>}
              {run && <Steps r={run} />}
              {props.length > 0 && <Asks list={props} write={can.write} busy={can.busy} decide={(p, accept) => can.act(() => api('POST', `${can.url}/proposals/${p.id}`, { accept }))} />}
            </>}
          </div>
          {can.write && !d.removed && edit === null && TALK.includes(e.kind) && <span className="flex flex-none opacity-0 transition-opacity group-hover/m:opacity-100 focus-within:opacity-100 pointer-coarse:opacity-100">
            {tool('reply', 'Reply', () => onReply(e))}{tool('pin', d.note ? 'No longer a note' : 'Keep as a note', () => can.act(() => api('PATCH', at, { note: !d.note })))}
            {own && e.kind === 'comment' && tool('pen', 'Edit', () => setEdit(e.text))}{(own || can.me.role === 'admin') && tool('trash', 'Remove', () => { if (confirm('Remove this message? Its text is gone for good.')) void can.act(() => api('DELETE', at)) })}</span>}
        </div>
      </div>
    </li>
  )
}

export function Talk({ c, ctx, can, box, text, setText, upload }: { c: Row; ctx: Row; can: Can; box: React.RefObject<HTMLTextAreaElement | null>; text: string; setText: (t: string) => void; upload: () => void }) {
  const [view, setView] = useState('all'), [note, setNote] = useState(false), [ask, setAsk] = useState(''), [reply, setReply] = useState<Row | null>(null), [menu, setMenu] = useState<{ from: number; q: string; at: number } | null>(null), end = useRef<HTMLDivElement>(null), [away, setAway] = useState(false)
  const people: Row[] = ctx.users.filter((u: Row) => u.id !== ctx.me.id), agent = ctx.agents.find((a: Row) => a.id === ask), notes = c.activity.filter((e: Row) => e.data?.note).length
  const events: Row[] = c.activity.filter((e: Row) => (view === 'notes' ? e.data?.note : view === 'talk' ? [...TALK, 'alert', 'file'].includes(e.kind) : true))
  const blocks = useMemo(() => {
    const out: Row[] = []
    for (const e of events) {
      const last = out[out.length - 1], kind = e.kind === 'alert' ? 'alert' : [...TALK, 'file'].includes(e.kind) ? 'msg' : 'quiet', day = !last || dayOf(last.list[last.list.length - 1].at) !== dayOf(e.at)
      if (kind === 'quiet' && last?.kind === 'quiet' && !day) last.list.push(e)
      else out.push({ kind, day: day ? e.at : null, list: [e], first: !(last?.kind === 'msg' && !day && last.list[0].by_name === e.by_name && last.list[0].by_type === e.by_type && Date.parse(e.at) - Date.parse(last.list[0].at) < 5 * 60_000) })
    }
    return out
  }, [c, view])
  const busyRuns = c.runs.filter((r: Row) => r.status === 'running' || r.status === 'waiting'), told = new Set(c.activity.filter((e: Row) => e.kind === 'agent').map((e: Row) => e.data?.run)), loose = c.proposals.filter((p: Row) => !told.has(p.run_id))
  useEffect(() => { if (!end.current) return; const o = new IntersectionObserver(([e]) => { setAway(!e.isIntersecting && e.boundingClientRect.top > 0); low.current = e.isIntersecting }, { rootMargin: '0px 0px -120px 0px' }); o.observe(end.current); return () => o.disconnect() }, [])
  // Stay at the end when something new arrives, but never pull away somebody who reads further up
  const count = c.activity.length + busyRuns.length, seen = useRef(count), low = useRef(false)
  useEffect(() => { if (count > seen.current && low.current) down(); seen.current = count }, [count])
  const down = () => end.current?.scrollIntoView({ block: 'end', behavior: 'smooth' })
  const found = menu ? [...ctx.agents.map((a: Row) => ({ ...a, bot: true })), ...people].filter((x: Row) => x.name.toLowerCase().includes(menu.q.toLowerCase())).slice(0, 6) : []
  const type = (t: string, pos: number) => { setText(t); const m = /(?:^|\s)@([^\s@]{0,30})$/.exec(t.slice(0, pos)); setMenu(m && can.write ? { from: pos - m[1].length - 1, q: m[1], at: 0 } : null) }
  const take = (x: Row) => { if (!menu) return; const a = text.slice(0, menu.from), z = text.slice(menu.from + 1 + menu.q.length); if (x.bot) { setAsk(x.id); setNote(false); setText(a + z.trimStart()) } else setText(`${a}@${x.name} ${z.trimStart()}`); setMenu(null); box.current?.focus() }
  const send = () => { if (!text.trim() || can.busy) return; void can.act(() => api('POST', `${can.url}/comments`, { text, ...(note ? { note } : {}), ...(reply ? { reply: reply.id } : {}), ...(agent ? { ask } : {}) })).then((ok) => { if (ok) { setText(''); setReply(null); setAsk(''); setNote(false); setTimeout(down, 60) } }) }
  return (
    <section className="mb-9" aria-label="Conversation">
      <div className="mb-1 flex min-h-7 flex-wrap items-center justify-between gap-3"><h2 className="h">Conversation</h2><div role="group" aria-label="Show" className="flex rounded-md border border-line p-0.5 text-[13px]">{[['all', 'Everything'], ['talk', 'Messages'], ['notes', `Notes${notes ? ` ${notes}` : ''}`]].map(([k, t]) => <button key={k} aria-pressed={view === k} onClick={() => setView(k)} className={`rounded px-2 py-0.5 ${view === k ? 'bg-hover font-medium' : 'text-dim hover:text-ink'}`}>{t}</button>)}</div></div>
      <ol>{blocks.map((b) => <div key={b.list[0].id} className="contents">{b.day && <li className="my-3 flex items-center gap-3 text-[12px] text-faint" aria-label={dayName(b.day)}><span className="h-px flex-1 bg-line" />{dayName(b.day)}<span className="h-px flex-1 bg-line" /></li>}{b.kind === 'quiet' ? <li><Quiet list={b.list} /></li> : b.kind === 'alert' ? <Alert e={b.list[0]} known={c.description} /> : <Message e={b.list[0]} first={b.first || !!b.day} c={c} can={can} onReply={(e) => { setReply(e); box.current?.focus() }} />}</div>)}
        {view === 'notes' && !notes && <li className="py-6 text-dim">No notes yet. A note is something to keep: it is marked here, and it is at the top of the report.</li>}
        {loose.length > 0 && <li className="mt-3.5 flex gap-3"><Face type="agent" name="" /><div className="min-w-0 flex-1"><p className="text-[13px] font-semibold">{[...new Set(loose.map((p: Row) => c.runs.find((r: Row) => r.id === p.run_id)?.agent_name ?? 'An agent'))].join(', ')} <span className="font-normal text-faint">suggests</span></p><Asks list={loose} write={can.write} busy={can.busy} decide={(p, accept) => can.act(() => api('POST', `${can.url}/proposals/${p.id}`, { accept }))} /></div></li>}
        {busyRuns.map((r: Row) => { const s = r.steps[r.steps.length - 1]; return <li key={r.id} className="mt-3.5 flex gap-3"><Face type="agent" name={r.agent_name} /><div><p className="mb-1 text-[13px] font-semibold">{r.agent_name} <span className="ml-1 rounded bg-sel px-1.5 text-[11px] leading-[17px] font-medium text-accent">AI agent</span></p><div className="inline-flex items-center gap-3 rounded-2xl rounded-tl-md bg-hover px-3.5 py-2 text-dim"><span className="wait flex gap-1" aria-hidden="true"><span className="size-1.5 rounded-full bg-accent" /><span className="size-1.5 rounded-full bg-accent" /><span className="size-1.5 rounded-full bg-accent" /></span>{r.status === 'waiting' ? 'waits for its turn' : s?.tool ? `works: ${s.tool.replaceAll('_', ' ')}` : 'reads the case'}{can.write && <button className="text-[13px] text-faint hover:text-ink" onClick={() => can.act(() => api('DELETE', `${can.url}/runs/${r.id}`))}>Stop</button>}</div></div></li> })}
      </ol>
      <div ref={end} className="h-3 scroll-mb-40" />
      {can.write && <form className="sticky bottom-0 z-10 -mx-1 bg-bg px-1 pt-1 pb-3" onSubmit={(e) => { e.preventDefault(); send() }}>
        {away && <button type="button" onClick={down} className="absolute -top-9 left-1/2 flex h-7 -translate-x-1/2 items-center gap-1.5 rounded-full border border-edge bg-raise px-3 text-[12px] shadow-lg hover:bg-hover"><I n="down" s={12} />Newest</button>}
        {menu && found.length > 0 && <ul role="listbox" aria-label="Who" className="absolute bottom-full left-1 mb-1 w-72 overflow-hidden rounded-lg border border-edge bg-raise p-1 shadow-xl">{found.map((x: Row, i: number) => <li key={x.id}><button type="button" role="option" aria-selected={i === menu.at} onMouseDown={(e) => { e.preventDefault(); take(x) }} className={`flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left ${i === menu.at ? 'bg-hover' : ''}`}><Face type={x.bot ? 'agent' : 'user'} name={x.name} s={24} /><span className="min-w-0 flex-1 truncate">{x.name}</span><span className="text-[12px] text-faint">{x.bot ? 'starts it' : ''}</span></button></li>)}</ul>}
        <div className={`rounded-xl border bg-raise focus-within:border-accent ${note ? 'border-[color-mix(in_srgb,var(--medium)_55%,transparent)]' : 'border-edge'}`}>
          {reply && <p className="mx-3 mt-2.5 flex items-center gap-2 border-l-2 border-accent pl-2 text-[13px] text-dim"><span className="min-w-0 flex-1 truncate">To {reply.by_name}: {plain(reply.text)}</span><button type="button" aria-label="No reply" onClick={() => setReply(null)}><I n="x" s={13} /></button></p>}
          <textarea ref={box} aria-label="Message" rows={Math.min(10, Math.max(note ? 3 : 1, text.split('\n').length))} className="bare block w-full resize-none bg-transparent px-3.5 pt-2.5 pb-1 outline-none" placeholder={note ? 'Something to keep, for the team and the report' : agent ? `What should ${agent.name} do?` : 'Write to the team. @ for a person or an AI agent'} value={text} onChange={(e) => type(e.target.value, e.target.selectionStart)} onBlur={() => setMenu(null)} onKeyDown={(e) => {
            if (menu && found.length) { if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); setMenu({ ...menu, at: (menu.at + (e.key === 'ArrowDown' ? 1 : found.length - 1)) % found.length }); return } if (e.key === 'Enter' || e.key === 'Tab') { e.preventDefault(); take(found[menu.at]); return } if (e.key === 'Escape') { e.stopPropagation(); setMenu(null); return } }
            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send() } if (e.key === 'Escape') e.currentTarget.blur()
          }} />
          <div className="flex flex-wrap items-center gap-1 px-2 pb-2">
            <div role="group" aria-label="Kind" className="flex rounded-md bg-hover p-0.5 text-[13px]">{[false, true].map((x) => <button key={String(x)} type="button" aria-pressed={note === x} onClick={() => { setNote(x); if (x) setAsk(''); box.current?.focus() }} className={`rounded px-2 py-0.5 ${note === x ? `bg-raise font-medium shadow-sm ${x ? 'text-medium' : ''}` : 'text-dim hover:text-ink'}`}>{x ? 'Note' : 'Message'}</button>)}</div>
            {ctx.agents.length > 0 && <Select label="Ask an AI agent" arrow={false} face={<><I n="bot" s={14} />{agent ? agent.name : <span className="max-sm:sr-only">Ask an agent</span>}</>} className={`btn small quiet ${agent ? '!bg-sel !text-accent' : ''}`} value={ask} onChange={(v) => { setAsk(v); setNote(false); box.current?.focus() }} options={[{ id: '', name: 'Nobody, only the team' }, ...ctx.agents.map((a: Row) => ({ id: a.id, name: a.name, hint: a.about, pic: <Face type="agent" name={a.name} s={20} /> }))]} />}
            <button type="button" className="btn small quiet !px-1.5" aria-label="Add files" title="Add files" onClick={upload}><I n="clip" s={15} /></button>
            <span className="ml-auto hidden text-[12px] text-faint sm:block">Shift and Enter for a new line</span>
            <button className="btn small main !w-8 !px-0" aria-label="Send" title="Send" disabled={can.busy || !text.trim()}>{can.busy ? <Busy s={13} /> : <I n="send" s={15} />}</button>
          </div>
        </div>
      </form>}
    </section>
  )
}
