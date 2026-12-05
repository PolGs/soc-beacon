import { Fragment, createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from 'react'

export type Row = Record<string, any>
/** Set when the website is built for a folder instead of a whole host name: vite build web --base=/folder/ */
export const BASE = import.meta.env.BASE_URL.replace(/\/$/, '')
export const FOUND: Record<string, string> = { malicious: 'Malicious', suspicious: 'Suspicious', safe: 'Nothing bad', unknown: 'Not known' }
export const cap = (s: string) => s[0].toUpperCase() + s.slice(1)
export const n = (x: number) => x.toLocaleString('en')
export const many = (x: number, w: string, p = w + 's') => `${n(x)} ${x === 1 ? w : p}`
export const size = (b: number) => (b < 1024 ? `${b} bytes` : b < 1048576 ? `${Math.round(b / 1024)} KB` : `${(b / 1048576).toFixed(1)} MB`)
export function ago(iso: string) { const m = (Date.now() - Date.parse(iso)) / 60_000; return m < 1 ? 'now' : m < 60 ? `${Math.floor(m)} min` : m < 1440 ? `${Math.floor(m / 60)} h` : m < 43200 ? `${Math.floor(m / 1440)} d` : new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) }
export const when = (iso: string) => new Date(iso).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
export const span = (min: number | null) => (min === null ? 'no data' : min < 60 ? `${Math.round(min)} min` : min < 2880 ? `${(min / 60).toFixed(1)} h` : `${(min / 1440).toFixed(1)} days`)

/* ── requests ── */
export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  let r: Response
  const raw = body instanceof Blob
  try { r = await fetch(BASE + path, { method, ...(body === undefined ? {} : { body: raw ? body : JSON.stringify(body), headers: { 'Content-Type': raw ? 'application/octet-stream' : 'application/json' } }) }) } catch { throw new Error('No connection to SOC Beacon.') }
  const j = await r.json().catch(() => null)
  if (r.status === 401 && path !== '/api/session') dispatchEvent(new Event('signed-out'))
  if (!r.ok) throw new Error(j?.error ?? 'SOC Beacon did not answer.')
  return j
}
/** Loads, and loads again when something on the server changed. */
export function useLoad<T = any>(path: string | null, on?: (e: Row) => boolean) {
  const [data, set] = useState<T | null>(null), [error, setError] = useState(''), seq = useRef(0), check = useRef(on)
  check.current = on
  const load = useCallback(async () => { if (!path) return; const i = ++seq.current; try { const d = await api<T>('GET', path); if (i === seq.current) { set(d); setError('') } } catch (e) { if (i === seq.current) setError((e as Error).message) } }, [path])
  useEffect(() => { void load() }, [load])
  useEffect(() => { let t = 0; const f = (e: Event) => { if (check.current?.((e as CustomEvent).detail)) { clearTimeout(t); t = window.setTimeout(load, 150) } }; addEventListener('live', f); return () => { clearTimeout(t); removeEventListener('live', f) } }, [load])
  return { data, error, load, set }
}
export function useLive() {
  useEffect(() => {
    const s = new EventSource(BASE + '/api/live')
    let lost = false
    s.onmessage = (e) => dispatchEvent(new CustomEvent('live', { detail: JSON.parse(e.data) }))
    s.onerror = () => { lost = true }
    s.onopen = () => { if (lost) { lost = false; dispatchEvent(new CustomEvent('live', { detail: { type: 'again', case: 0 } })) } }
    return () => s.close()
  }, [])
}

/* ── addresses ── */
export function go(to: string, replace = false) { if (leave.current && !confirm('There are changes that are not saved. Leave anyway?')) return; leave.current = false; history[replace ? 'replaceState' : 'pushState'](null, '', BASE + to); dispatchEvent(new Event('go')); if (!replace) scrollTo(0, 0) }
export const leave = { current: false }
const here = () => (location.pathname.slice(BASE.length) || '/') + location.search
export function usePath() { const [p, set] = useState(here); useEffect(() => { const f = () => set(here()); addEventListener('go', f); addEventListener('popstate', f); return () => { removeEventListener('go', f); removeEventListener('popstate', f) } }, []); return p }
export const A = ({ to, children, ...p }: { to: string; children: ReactNode } & React.AnchorHTMLAttributes<HTMLAnchorElement>) => <a href={BASE + to} {...p} onClick={(e) => { p.onClick?.(e); if (!e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0) { e.preventDefault(); go(to) } }}>{children}</a>

/* ── messages at the bottom ── */
const Say = createContext<(t: string, bad?: boolean) => void>(() => {})
export const useSay = () => useContext(Say)
export function Says({ children }: { children: ReactNode }) {
  const [m, set] = useState<{ t: string; bad: boolean } | null>(null), timer = useRef(0)
  const say = useCallback((t: string, bad = false) => { set({ t, bad }); clearTimeout(timer.current); timer.current = window.setTimeout(() => set(null), bad ? 8000 : 3000) }, [])
  return <Say value={say}>{children}<div aria-live="polite" className="pointer-events-none fixed inset-x-0 bottom-5 z-50 flex justify-center px-4">{m && <button onClick={() => set(null)} className={`pointer-events-auto max-w-lg rounded-md px-4 py-2 text-left shadow-lg ${m.bad ? 'bg-critical text-white dark:text-black' : 'bg-main text-on-main'}`}>{m.t}</button>}</div></Say>
}
/** Runs something and tells when it fails. */
export function useDo() { const say = useSay(), [busy, set] = useState(false); return { busy, run: useCallback(async (f: () => Promise<unknown>, done?: string) => { set(true); try { await f(); if (done) say(done); return true } catch (e) { say((e as Error).message, true); return false } finally { set(false) } }, [say]) } }

/* ── small pictures ── */
const P = { search: 'M7 12A5 5 0 1 0 7 2a5 5 0 0 0 0 10Zm3.6-1.4L14 14', plus: 'M8 3v10M3 8h10', x: 'm4 4 8 8M12 4l-8 8', back: 'M10 3 5 8l5 5', down: 'm4 6 4 4 4-4', check: 'm3 8.5 3.2 3.2L13 4.8', file: 'M9 2H4.500c-.6 0-1 .4-1 1v10c0 .6.4 1 1 1h7c.6 0 1-.4 1-1V5.500L9 2Zm0 0v3.500h3.500', out: 'M6.500 3.500H3.500v9h9v-3M9.500 3h3.500v3.500M13 3 7.500 8.500', save: 'M8 2.500v7.500m0 0 3-3m-3 3-3-3M3 13h10', play: 'M5 3.500v9l7-4.5-7-4.500Z', turn: 'M13.500 8A5.500 5.500 0 1 1 8 2.500', copy: 'M5.500 5.500V3h7.500v7.500h-2.500M3 5.500h7.500V13H3V5.500Z', bot: 'M3.500 6h9v7h-9V6ZM8 6V3.500M6 9.200v.6M10 9.200v.6M1.500 8.500v2M14.500 8.500v2', sun: 'M8 10.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5ZM8 1.500v1.500M8 13v1.500M1.500 8H3M13 8h1.500M3.400 3.400l1 1M11.600 11.600l1 1M12.600 3.400l-1 1M4.400 11.600l-1 1', clip: 'M13 7.500 7.800 12.700a3 3 0 0 1-4.300-4.300l5.500-5.500a2 2 0 0 1 2.900 2.900L6.500 11.200a1 1 0 0 1-1.400-1.400L9.800 5', pin: 'M5 2.500h6M6 2.500v4L4 9h8l-2-2.500v-4M8 9v4.500', reply: 'M6.500 4 3 7.500 6.500 11M3 7.500h6.500a3.500 3.500 0 0 1 3.500 3.500v1.500', pen: 'M3 13l.6-2.800L10.700 3l2.300 2.300-7.200 7.100L3 13Z', plug: 'M6 2v3M10 2v3M4 5h8v2.500a4 4 0 0 1-8 0V5ZM8 11.500V14', send: 'M8 13V3.500m0 0L4 7.500m4-4 4 4', clock: 'M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12ZM8 4.500V8l2.300 1.500', grip: 'M6 4v.01M10 4v.01M6 8v.01M10 8v.01M6 12v.01M10 12v.01', eye: 'M1.500 8S4 3.500 8 3.500 14.500 8 14.500 8 12 12.500 8 12.500 1.500 8 1.500 8ZM8 10a2 2 0 1 0 0-4 2 2 0 0 0 0 4Z', trash: 'M3 4.500h10M6.500 4.500V3h3v1.500M4.500 4.500l.5 8.500h6l.5-8.5' }
export const I = ({ n: k, s = 16, className = '' }: { n: keyof typeof P; s?: number; className?: string }) => <svg width={s} height={s} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.500" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={`flex-none ${className}`}><path d={P[k]} /></svg>
export const Busy = ({ s = 14 }: { s?: number }) => <I n="turn" s={s} className="turn" />
export const Found = ({ v }: { v: string | null }) => (v ? <span style={{ color: { malicious: 'var(--critical)', suspicious: 'var(--medium)', safe: 'var(--good)' }[v] ?? 'var(--faint)' }}>{FOUND[v] ?? v}</span> : null)
export const Who = ({ name }: { name: string | null }) => (name ? <span className="inline-flex min-w-0 items-center gap-1.5"><span aria-hidden="true" className="grid size-5 flex-none place-items-center rounded-full bg-hover text-[10px] font-semibold text-dim">{name.split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase()}</span><span className="truncate">{name}</span></span> : <span className="text-faint">Nobody</span>)
export const Tag = ({ children }: { children: ReactNode }) => <span className="rounded bg-hover px-1.5 py-px text-[12px] text-dim">{children}</span>

/* ── form parts ── */
export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: (id: string) => ReactNode }) { const id = useId(); return <div className="min-w-0"><label htmlFor={id} className="label">{label}</label>{children(id)}{hint && <p className="mt-1 text-[13px] text-faint">{hint}</p>}</div> }
export function Switch({ on, set, label, hint }: { on: boolean; set: (v: boolean) => void; label: string; hint?: string }) { return <label className="flex cursor-pointer items-start gap-2.5"><button type="button" role="switch" aria-checked={on} aria-label={label} onClick={() => set(!on)} className={`relative mt-0.5 h-[18px] w-[32px] flex-none rounded-full ${on ? 'bg-accent' : 'bg-edge'}`}><span className={`absolute left-[2px] top-[2px] size-[14px] rounded-full bg-white transition-transform ${on ? 'translate-x-[14px]' : ''}`} /></button><span><span className="block">{label}</span>{hint && <span className="block text-[13px] text-faint">{hint}</span>}</span></label> }
export function Check({ on, set, label, hint }: { on: boolean; set: (v: boolean) => void; label: string; hint?: string }) { return <label className="flex cursor-pointer items-start gap-2"><input type="checkbox" checked={on} onChange={(e) => set(e.target.checked)} className="mt-1 size-3.5 accent-[var(--accent)]" /><span>{label}{hint && <span className="block text-[13px] text-faint">{hint}</span>}</span></label> }
export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { ref.current?.showModal(); ref.current?.querySelector<HTMLElement>('form input, form textarea, form select')?.focus() }, [])
  return <dialog ref={ref} onClose={onClose} onMouseDown={(e) => { if (e.target === ref.current) ref.current?.close() }} className="m-auto w-[min(560px,calc(100vw-32px))] rounded-lg border border-line bg-bg p-0 text-ink shadow-2xl backdrop:bg-black/50"><div className="p-5"><div className="mb-4 flex items-center justify-between"><h2 className="text-lg font-semibold">{title}</h2><button className="btn quiet small" aria-label="Close" onClick={() => ref.current?.close()}><I n="x" /></button></div>{children}</div></dialog>
}
export function CopyText({ text }: { text: string }) { const [ok, set] = useState(false); return <button className="btn quiet small" aria-label="Copy" title="Copy" onClick={() => { navigator.clipboard?.writeText(text).then(() => { set(true); setTimeout(() => set(false), 1200) }) }}><I n={ok ? 'check' : 'copy'} s={14} /></button> }

/* ── Markdown, only what comments need, and never HTML ── */
function inline(t: string, names?: string[]): ReactNode[] { if (names?.length) { const l = t.split(new RegExp(`(@(?:${names.map((x) => x.replace(/[^\w ]/g, '\\$&')).join('|')}))(?!\\w)`)); if (l.length > 1) return l.flatMap((x, i) => (i % 2 ? [<span key={'@' + i} className="rounded bg-sel px-1 font-medium text-accent">{x}</span>] : [<Fragment key={i}>{inline(x)}</Fragment>])) } return t.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*|https?:\/\/[^\s<>()]+[^\s<>().,;:!?]|(?<![\w&])#\d{1,9}\b)/g).map((x, i) => (i % 2 === 0 ? x : x[0] === '`' ? <code key={i}>{x.slice(1, -1)}</code> : x.startsWith('**') ? <strong key={i}>{x.slice(2, -2)}</strong> : x[0] === '#' ? <A key={i} to={`/cases/${x.slice(1)}`} className="text-accent">{x}</A> : <a key={i} href={x} target="_blank" rel="noreferrer noopener" className="text-accent underline underline-offset-2">{x}</a>)) }
export function Md({ text, names }: { text: string; names?: string[] }) {
  const out: ReactNode[] = []
  text.split(/```\w*\n?/).forEach((part, k) => {
    if (k % 2) { out.push(<pre key={k}>{part.replace(/\n$/, '')}</pre>); return }
    part.split(/\n{2,}/).forEach((b, i) => {
      const l = b.split('\n').filter((x) => x.trim()), key = `${k}.${i}`
      if (!l.length) return
      let run: string[] = [], kind = ''
      const flush = (j: number) => { if (run.length) { const items = run; out.push(kind === 'ul' ? <ul key={key + j}>{items.map((x, y) => <li key={y}>{inline(x, names)}</li>)}</ul> : kind === 'ol' ? <ol key={key + j}>{items.map((x, y) => <li key={y}>{inline(x, names)}</li>)}</ol> : kind === 'h' ? <h4 key={key + j}>{inline(items[0], names)}</h4> : <p key={key + j}>{items.flatMap((x, y) => (y ? [<br key={'b' + y} />, ...inline(x, names)] : inline(x, names)))}</p>) } run = [] }
      l.forEach((x, j) => { const m = /^\s*(?:([-*])|(\d+[.)])|(#{1,6}))\s+(.*)/.exec(x), want = m ? (m[1] ? 'ul' : m[2] ? 'ol' : 'h') : 'p'; if (want !== kind || want === 'h') { flush(j); kind = want } run.push(m ? m[4] : x) })
      flush(999)
    })
  })
  return <div className="md">{out}</div>
}
