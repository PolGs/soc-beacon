import { StrictMode, useEffect, useRef, useState, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'
import { CasePage } from './Case.tsx'
import { CaseList, NewCase } from './Cases.tsx'
import { Dashboard } from './Dashboard.tsx'
import { Settings } from './Settings.tsx'
import { LookIs } from './look.tsx'
import { A, BASE, Dialog, Field, I, Says, api, go, useDo, useLive, useLoad, usePath, type Row } from './lib.tsx'

const Mark = () => <img src={`${BASE}/logo.png`} alt="" width={26} height={26} className="rounded-md" />

function Gate({ s, done }: { s: Row; done: (s: Row) => void }) {
  const [v, set] = useState({ code: '', username: '', name: '', password: '' }), { busy, run } = useDo()
  const input = (k: keyof typeof v, label: string, p: React.InputHTMLAttributes<HTMLInputElement> = {}, hint?: string) => <Field label={label} hint={hint}>{(id) => <input id={id} required className="input" value={v[k]} onChange={(e) => set({ ...v, [k]: e.target.value })} {...p} />}</Field>
  return <main className="grid min-h-screen place-items-center px-5"><form className="w-full max-w-xs space-y-4" onSubmit={(e) => { e.preventDefault(); void run(async () => done(await api('POST', s.setup ? '/api/setup' : '/api/session', v))) }}><div className="mb-6 flex items-center gap-2.5 text-lg font-semibold"><Mark />{s.name || 'SOC Beacon'}</div>
    {s.setup && <p className="text-dim">Welcome. Create the first account, which is the administrator.</p>}{s.setup && input('code', 'Setup code', { autoFocus: true, autoComplete: 'off', className: 'input font-mono' }, 'It is in the log: docker compose logs')}{input('username', 'User name', { autoFocus: !s.setup, autoComplete: 'username', autoCapitalize: 'off' })}{s.setup && input('name', 'Your name', { autoComplete: 'name' })}{input('password', 'Password', { type: 'password', autoComplete: s.setup ? 'new-password' : 'current-password', ...(s.setup ? { minLength: 10 } : {}) }, s.setup ? 'At least 10 characters' : undefined)}
    <button className="btn main w-full" disabled={busy}>{s.setup ? 'Create it' : 'Sign in'}</button></form></main>
}

function Shell({ s, out }: { s: Row; out: () => void }) {
  useLive()
  const path = usePath(), { data: ctx, load } = useLoad('/api/v1/context', (e) => e.type === 'again'), [fresh, setFresh] = useState(false), [pass, setPass] = useState(false), [q, setQ] = useState(new URLSearchParams(location.search).get('q') ?? ''), box = useRef<HTMLInputElement>(null), timer = useRef(0), { busy, run } = useDo()
  const url = new URLSearchParams(path.split('?')[1] ?? '').get('q') ?? '', page = path.split('?')[0], n = /^\/cases\/(\d+)$/.exec(page)?.[1]
  useEffect(() => setQ(url), [url])
  useEffect(() => { const f = (e: KeyboardEvent) => { if (e.ctrlKey || e.metaKey || e.altKey || (e.target as HTMLElement).closest('input:not([type=checkbox]),textarea,dialog,[role=combobox],[popover]')) return; if (e.key === '/') { e.preventDefault(); box.current?.focus() } if (e.key === 'n' && s.user.role !== 'reader') { e.preventDefault(); setFresh(true) } }; addEventListener('keydown', f); return () => removeEventListener('keydown', f) }, [])
  const search = (v: string) => { setQ(v); clearTimeout(timer.current); timer.current = window.setTimeout(() => { const to = v.trim() ? `/?q=${encodeURIComponent(v.trim())}` : '/'; go(to, page === '/') }, 250) }
  const link = (to: string, t: string, on: boolean): ReactNode => <A to={to} aria-current={on ? 'page' : undefined} className={`rounded-md px-2.5 py-1.5 ${on ? 'font-medium' : 'text-dim hover:text-ink'}`}>{t}</A>
  const theme = () => { const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; document.documentElement.dataset.theme = t; try { localStorage.theme = t } catch { /* private window */ } }
  return (
    <LookIs value={ctx?.look ?? {}}>
      {s.demo && <div className="border-b border-line bg-side px-4 py-1.5 text-center text-[13px] text-dim">This is a demo with invented cases. Only you see this copy, so change what you like. <button className="font-medium text-ink underline underline-offset-2" onClick={() => { if (confirm('Start again with new example cases?')) void api('DELETE', '/api/session').finally(() => location.assign(BASE + '/')) }}>Start again</button> <a className="ml-2 font-medium text-ink underline underline-offset-2" href="https://www.socbeacon.com/#install">Install your own</a></div>}
      <header className="sticky top-0 z-20 border-b border-line bg-bg"><div className={`mx-auto flex h-13 items-center gap-1 px-4 sm:px-6 ${page === '/dashboard' ? 'max-w-[1680px]' : 'max-w-[1180px]'}`}>
        <A to="/" className="mr-2 flex items-center gap-2 font-semibold whitespace-nowrap"><Mark /><span className="hidden md:inline">{s.name || 'SOC Beacon'}</span></A>
        <nav aria-label="Pages" className="flex">{link('/', 'Cases', page === '/' || !!n)}{link('/dashboard', 'Dashboard', page === '/dashboard')}{s.user.role === 'admin' && link('/settings', 'Settings', page.startsWith('/settings'))}</nav>
        <label className="relative ml-auto hidden w-64 sm:block"><span className="sr-only">Search</span><I n="search" s={14} className="absolute top-2.5 left-2.5 text-faint" /><input ref={box} type="search" className="input !pl-8" placeholder="Case, address, hash, user" value={q} onChange={(e) => search(e.target.value)} onKeyDown={(e) => { if (e.key === 'Escape') { search(''); e.currentTarget.blur() } }} /></label>
        {s.user.role !== 'reader' && <button className="btn main ml-2 max-sm:ml-auto" onClick={() => setFresh(true)}><I n="plus" s={14} /><span className="hidden lg:inline">New case</span><span className="sr-only lg:hidden">New case</span></button>}
        <button className="btn quiet !px-2 max-sm:!hidden" aria-label="Light or dark" title="Light or dark" onClick={theme}><I n="sun" /></button>
        <details className="relative max-sm:-mr-2" onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) e.currentTarget.open = false }}><summary className="btn quiet list-none !px-2 [&::-webkit-details-marker]:hidden"><span className="hidden max-w-24 truncate sm:inline">{s.user.name}</span><span className="sr-only sm:hidden">{s.user.name}</span><I n="down" s={12} /></summary><div className="absolute right-0 z-30 mt-1 w-44 rounded-md border border-line bg-raise p-1 shadow-lg"><button className="block w-full rounded px-2.5 py-1.5 text-left hover:bg-hover sm:hidden" onClick={theme}>Light or dark</button>{!s.demo && <button className="block w-full rounded px-2.5 py-1.5 text-left hover:bg-hover" onClick={() => setPass(true)}>Change password</button>}{!s.demo && <button className="block w-full rounded px-2.5 py-1.5 text-left hover:bg-hover" onClick={() => api('DELETE', '/api/session').finally(out)}>Sign out</button>}</div></details>
      </div></header>
      <main className={`mx-auto px-4 py-6 sm:px-6 ${page === '/dashboard' ? 'max-w-[1680px]' : 'max-w-[1180px]'}`}>{!ctx ? <p className="text-dim">Loading…</p> : n ? <CasePage key={n} n={Number(n)} ctx={ctx} /> : page === '/dashboard' || page === '/numbers' ? <Dashboard me={s.user} ctx={ctx} /> : page.startsWith('/settings') && s.user.role === 'admin' ? <Settings onChange={load} /> : page === '/' ? <><label className="relative mb-4 block sm:hidden"><span className="sr-only">Search</span><input type="search" className="input" placeholder="Search" value={q} onChange={(e) => search(e.target.value)} /></label><CaseList ctx={ctx} q={url} /></> : <p>This page does not exist. <A to="/" className="text-accent">Go to the cases</A></p>}</main>
      {fresh && ctx && <NewCase ctx={ctx} onClose={() => setFresh(false)} />}
      {pass && <Dialog title="Change password" onClose={() => setPass(false)}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); const f = new FormData(e.currentTarget); void run(() => api('POST', '/api/password', Object.fromEntries(f)), 'Changed. Other devices are signed out.').then((ok) => ok && setPass(false)) }}><Field label="Old password">{(id) => <input id={id} name="old" type="password" autoComplete="current-password" required className="input" />}</Field><Field label="New password" hint="At least 10 characters">{(id) => <input id={id} name="next" type="password" autoComplete="new-password" minLength={10} required className="input" />}</Field><button className="btn main" disabled={busy}>Change it</button></form></Dialog>}
    </LookIs>
  )
}
function App() {
  const [s, set] = useState<Row | null>(null), [bad, setBad] = useState('')
  const load = () => api('GET', '/api/session').then(set, (e) => setBad(e.message))
  useEffect(() => { void load(); addEventListener('signed-out', load); return () => removeEventListener('signed-out', load) }, [])
  useEffect(() => { if (s) document.title = s.name || 'SOC Beacon' }, [s])
  return !s ? <p className="p-6 text-dim">{bad}</p> : s.user ? <Shell s={s} out={load} /> : <Gate s={s} done={set} />
}
createRoot(document.getElementById('root')!).render(<StrictMode><Says><App /></Says></StrictMode>)
