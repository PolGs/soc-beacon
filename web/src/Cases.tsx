import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import { A, Check, Dialog, Field, Tag, Who, ago, api, go, many, useDo, useLoad, usePath, type Row } from './lib.tsx'
import { Due, Score, Sev, Stat, level, levels, placeOf, say, statusName, useLook, verdictName } from './look.tsx'

const VIEWS = [['todo', 'To do', 'status=active'], ['mine', 'Mine', 'status=active&assignee=me'], ['free', 'Nobody has it', 'status=active&assignee=none'], ['waiting', '', 'status=waiting'], ['closed', '', 'status=closed&sort=updated'], ['all', 'All', 'status=all&sort=newest']] as const

export function NewCase({ ctx, onClose }: { ctx: Row; onClose: () => void }) {
  const [v, set] = useState({ title: '', severity: 'medium', description: '', observables: '', tags: '', playbook: '', mine: false }), { busy, run } = useDo(), l = useLook()
  const save = () => run(async () => {
    const c = await api('POST', '/api/v1/cases', { title: v.title, severity: v.severity, description: v.description, tags: v.tags, observables: v.observables.split(/\s*[\n,]\s*/).filter(Boolean) })
    if (v.playbook) await api('POST', `/api/v1/cases/${c.id}/playbook`, { id: v.playbook })
    if (v.mine) await api('PATCH', `/api/v1/cases/${c.id}`, { assignee: ctx.me.id })
    onClose(); go(`/cases/${c.id}`)
  })
  return (
    <Dialog title="New case" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void save() }}>
        <Field label="What happened, in one line">{(id) => <input id={id} autoFocus required maxLength={300} className="input" value={v.title} onChange={(e) => set({ ...v, title: e.target.value })} />}</Field>
        <div className="grid grid-cols-2 gap-4">
          <Field label="Severity">{(id) => <select id={id} className="input" value={v.severity} onChange={(e) => set({ ...v, severity: e.target.value })}>{levels(l, v.severity).map((s) => <option key={s} value={s}>{level(l, s).name}</option>)}</select>}</Field>
          <Field label="Playbook">{(id) => <select id={id} className="input" value={v.playbook} onChange={(e) => set({ ...v, playbook: e.target.value })}><option value="">None</option>{ctx.playbooks.map((p: Row) => <option key={p.id} value={p.id}>{p.name} ({many(p.count, 'task')})</option>)}</select>}</Field>
        </div>
        <Field label="Details">{(id) => <textarea id={id} rows={4} className="input" value={v.description} onChange={(e) => set({ ...v, description: e.target.value })} />}</Field>
        <Field label="Observables" hint="Addresses, domains, links, hashes, emails. One on each line.">{(id) => <textarea id={id} rows={3} className="input font-mono text-[13px]" value={v.observables} onChange={(e) => set({ ...v, observables: e.target.value })} />}</Field>
        <Field label="Tags" hint="With commas between them">{(id) => <input id={id} className="input" value={v.tags} onChange={(e) => set({ ...v, tags: e.target.value })} />}</Field>
        <div className="flex items-center justify-between"><Check on={v.mine} set={(mine) => set({ ...v, mine })} label="I take it" /><button className="btn main" disabled={busy}>Open the case</button></div>
      </form>
    </Dialog>
  )
}

/** The order of the last list, so that a case knows its neighbours */
export const order = { ids: [] as number[], back: '/' }

export function CaseList({ ctx, q }: { ctx: Row; q: string }) {
  const path = usePath(), params = useMemo(() => new URLSearchParams(path.split('?')[1] ?? ''), [path])
  const view = VIEWS.find((v) => v[0] === params.get('view')) ?? VIEWS[0], sev = params.get('severity') ?? '', tag = params.get('tag') ?? '', page = Number(params.get('page')) || 0
  const set = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); if (k !== 'page') p.delete('page'); go('/' + (p.size ? `?${p}` : ''), true) }
  const query = new URLSearchParams(q ? 'status=all&sort=updated' : view[2])
  if (q) query.set('q', q); if (sev) query.set('severity', sev); if (tag) query.set('tag', tag); query.set('limit', '50'); query.set('offset', String(page * 50))
  const { data, error } = useLoad(`/api/v1/cases?${query}`, () => true)
  const [on, setOn] = useState<Set<number>>(new Set()), [at, setAt] = useState(-1), { busy, run } = useDo(), [closing, setClosing] = useState(''), l = useLook(), cols: string[] = l.list.columns, own: Row[] = l.fields.filter((f: Row) => f.list), grouped = l.list.group && !q && ['todo', 'mine', 'free', 'waiting'].includes(view[0]), pad = l.list.dense ? 'py-1.5' : 'py-2.5', rows = useRef<(HTMLTableRowElement | null)[]>([])
  const cases: Row[] = data?.cases ?? []
  order.ids = cases.map((c) => c.id); order.back = path
  useEffect(() => { setOn(new Set()); setAt(-1) }, [String(query)])
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || (e.target as HTMLElement).closest('input:not([type=checkbox]),textarea,select,dialog')) return
      if (e.key === 'j' || e.key === 'ArrowDown') { e.preventDefault(); setAt((i) => Math.min(cases.length - 1, i + 1)) }
      if (e.key === 'k' || e.key === 'ArrowUp') { e.preventDefault(); setAt((i) => Math.max(0, i - 1)) }
      if (e.key === 'Enter' && cases[at] && !(e.target as HTMLElement).closest('a,button')) go(`/cases/${cases[at].id}`)
      if (e.key === 'x' && cases[at]) toggle(cases[at].id)
    }
    addEventListener('keydown', f); return () => removeEventListener('keydown', f)
  })
  useEffect(() => { rows.current[at]?.scrollIntoView({ block: 'nearest' }) }, [at])
  const toggle = (i: number) => setOn((s) => { const x = new Set(s); if (!x.delete(i)) x.add(i); return x })
  const each = (patch: Row, done: string) => run(async () => { for (const i of on) await api('PATCH', `/api/v1/cases/${i}`, patch); setOn(new Set()) }, done)
  const write = ctx.me.role !== 'reader'
  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-x-1 gap-y-2">
        {q ? <p className="mr-auto py-1.5 text-dim">Cases with “{q}”</p> : <nav aria-label="Which cases" className="mr-auto flex flex-wrap gap-1">{VIEWS.map(([k, t]) => <button key={k} aria-current={view[0] === k ? 'page' : undefined} onClick={() => set('view', k === 'todo' ? '' : k)} className={`rounded-md px-2.5 py-1.5 ${view[0] === k ? 'bg-hover font-medium' : 'text-dim hover:text-ink'}`}>{t || l.statuses[k]}</button>)}</nav>}
        <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => set('severity', e.target.value)}><option value="">Every severity</option>{levels(l, sev).map((s) => <option key={s} value={s}>{level(l, s).name}</option>)}<option value="critical,high">{level(l, 'critical').name} and {level(l, 'high').name}</option></select>
        {(ctx.tags.length > 0 || tag) && <select aria-label="Tag" className="input !w-auto" value={tag} onChange={(e) => set('tag', e.target.value)}><option value="">Every tag</option>{[...new Set([...ctx.tags, ...(tag ? [tag] : [])])].map((t: string) => <option key={t}>{t}</option>)}</select>}
      </div>
      {error && <p role="alert" className="text-critical">{error}</p>}
      {on.size > 0 && <div className="sticky top-14 z-10 mb-2 flex flex-wrap items-center gap-2 rounded-md border border-edge bg-raise px-3 py-2"><span className="mr-2 font-medium">{many(on.size, 'case')}</span>
        <button className="btn small" disabled={busy} onClick={() => each({ assignee: ctx.me.id }, 'You have them now.')}>I take them</button>
        <select aria-label="Give them to" className="input !w-auto !min-h-7 !py-0 text-[13px]" value="" disabled={busy} onChange={(e) => each({ assignee: e.target.value }, 'Done.')}><option value="" disabled>Give them to…</option>{ctx.users.map((u: Row) => <option key={u.id} value={u.id}>{u.name}</option>)}</select>
        <select aria-label="Close them as" className="input !w-auto !min-h-7 !py-0 text-[13px]" value="" disabled={busy} onChange={(e) => setClosing(e.target.value)}><option value="" disabled>Close them as…</option>{Object.entries(l.verdicts as Row).map(([k, t]) => <option key={k} value={k}>{t.name}</option>)}</select>
        <button className="btn quiet small ml-auto" onClick={() => setOn(new Set())}>Cancel</button></div>}
      {closing && <Dialog title={`Close ${many(on.size, 'case')}?`} onClose={() => setClosing('')}><p className="mb-4 text-dim">All of them are closed as “{verdictName(l, closing)}”. You can open a case again at any time.</p><button className="btn main" disabled={busy} onClick={async () => { await each({ status: 'closed', verdict: closing }, 'Closed.'); setClosing('') }}>Close them</button></Dialog>}
      {data && (cases.length ? <div className="overflow-x-auto border-t border-line"><table className="w-full">
        <thead className="sr-only"><tr>{write && <th>Choose</th>}<th>Severity</th><th>Case</th>{own.map((f) => <th key={f.id}>{f.name}</th>)}{cols.map((k) => <th key={k}>{{ score: 'Risk', status: 'Status', time: 'Time', assignee: 'Analyst', age: 'Age' }[k]}</th>)}</tr></thead>
        <tbody>{cases.map((c, i) => (
          <Fragment key={c.id}>
          {grouped && c.severity !== cases[i - 1]?.severity && <tr className="border-b border-line bg-side"><td colSpan={3 + own.length + cols.length} className="px-2.5 py-1.5 text-[13px]"><span className="inline-flex items-center gap-2"><span aria-hidden="true" className="h-3 w-1 rounded-full" style={{ background: level(l, c.severity).color }} /><span className="font-semibold">{level(l, c.severity).name}</span><span className="text-faint tabular-nums">{cases.filter((x) => x.severity === c.severity).length}</span></span></td></tr>}
          <tr ref={(e) => { rows.current[i] = e }} onClick={(e) => { if (!(e.target as HTMLElement).closest('a,input,label')) go(`/cases/${c.id}`) }} className={`cursor-pointer border-b border-line ${on.has(c.id) ? 'bg-sel' : i === at ? 'bg-hover' : 'hover:bg-side'}`}>
            {write && <td className="w-7 pl-2.5"><input type="checkbox" aria-label={`Choose case ${c.id}`} checked={on.has(c.id)} onChange={() => toggle(c.id)} className="block size-3.5 accent-[var(--accent)]" /></td>}
            <td className="w-px pl-3"><Sev v={c.severity} s={l.list.dense ? 17 : 20} /></td>
            <td className={`${pad} pr-4 pl-3`}>
              <A to={`/cases/${c.id}`} className="font-medium break-words">{c.title}</A>
              <span className="mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[13px] text-faint"><span className="tabular-nums">#{c.id}</span><span>{c.source}</span>{c.alerts > 1 && <span>{many(c.alerts, 'alert')}</span>}{c.comments > 0 && <span>{many(c.comments, 'message')}</span>}{c.tasks > 0 && <span>{c.tasks_done} of {many(c.tasks, 'task')}</span>}{c.proposals > 0 && <span className="text-accent">{many(c.proposals, 'suggestion')}</span>}{c.tags.map((t: string) => <Tag key={t}>{t}</Tag>)}</span>
            </td>
            {own.map((f) => <td key={f.id} className="hidden max-w-40 truncate pr-4 text-dim lg:table-cell" title={f.name}>{say(c.fields[f.id])}</td>)}
            {cols.map((k) => k === 'score' ? <td key={k} className="w-px pr-5 whitespace-nowrap"><Score v={c.score} /></td>
              : k === 'status' ? <td key={k} className="hidden w-40 pr-4 text-dim md:table-cell"><span className="inline-flex items-center gap-2"><Stat v={c.status} />{c.status === 'closed' && c.verdict ? verdictName(l, c.verdict) : statusName(l, placeOf(c))}</span></td>
                : k === 'time' ? <td key={k} className="w-px pr-5 whitespace-nowrap"><Due c={c} /></td>
                  : k === 'assignee' ? <td key={k} className="hidden w-36 max-w-36 pr-4 text-dim sm:table-cell"><Who name={c.assignee_name} /></td>
                    : <td key={k} className="w-16 pr-2.5 text-right text-dim tabular-nums whitespace-nowrap" title={new Date(c.created).toLocaleString()}>{ago(c.created)}</td>)}
          </tr></Fragment>))}</tbody></table></div>
        : <div className="border-t border-line py-16 text-center"><p className="font-medium">{q ? 'No case mentions this.' : view[0] === 'todo' && !sev && !tag ? 'Nothing to do.' : 'No cases here.'}</p>{!q && view[0] === 'todo' && <p className="mx-auto mt-1 max-w-md text-dim">New alerts appear by themselves. Open a case by hand, or connect your SIEM with an API key from the settings.</p>}</div>)}
      {data && data.total > 50 && <div className="mt-4 flex items-center justify-between text-dim"><button className="btn small" disabled={!page} onClick={() => set('page', String(page - 1 || ''))}>Back</button>{page * 50 + 1} to {Math.min(data.total, (page + 1) * 50)} of {data.total}<button className="btn small" disabled={(page + 1) * 50 >= data.total} onClick={() => set('page', String(page + 1))}>Next</button></div>}
      {data && cases.length > 0 && <p className="mt-4 hidden text-[13px] text-faint md:block">Keys: j and k move, Enter opens, x chooses, / searches, n opens a new case</p>}
    </div>
  )
}
