// The choice lists of SOC Beacon. One component for all of them: in forms, as a button, and over a whole cell.
// Keys: arrows, Home, End, Enter, Escape, and letters to find an entry. Long lists get a search field.
import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { I } from './lib.tsx'
import { level, levels, useLook, Sev } from './look.tsx'

export interface Option { id: string; name: string; pic?: ReactNode; hint?: ReactNode; group?: string; off?: boolean }
interface Props {
  options: (Option | [string, string])[]; onChange: (v: string) => void; value?: string
  /** For screen readers, when no <label> points to it */
  label?: string; id?: string; placeholder?: string; disabled?: boolean; required?: boolean
  /** Several can be chosen. The value is a list with commas. */
  multi?: boolean
  /** What is on the button instead of the chosen entry */
  face?: ReactNode; className?: string
  /** Invisible, over a cell that shows the value itself */
  cover?: boolean
  arrow?: boolean; title?: string
}
export function Select({ options, value = '', onChange, label, id, placeholder = 'Choose…', disabled, required, multi, face, className = 'input', cover, arrow = !cover, title }: Props) {
  const list: Option[] = options.map((o) => (Array.isArray(o) ? { id: o[0], name: o[1] } : o)), key = useId(), btn = useRef<HTMLButtonElement>(null), pop = useRef<HTMLDivElement>(null), find = useRef<HTMLInputElement>(null)
  const [open, setOpen] = useState(false), [at, setAt] = useState(0), [q, setQ] = useState(''), typed = useRef({ t: '', at: 0 }), [place, setPlace] = useState<React.CSSProperties>({})
  const chosen = multi ? value.split(',').filter(Boolean) : [value], search = list.length > 9, shown = q.trim() ? list.filter((o) => `${o.name} ${o.group ?? ''}`.toLowerCase().includes(q.trim().toLowerCase())) : list
  const now = list.filter((o) => chosen.includes(o.id)), row = (i: number) => `${key}-${i}`
  const show = () => { if (disabled || open) return; setQ(''); setAt(Math.max(0, list.findIndex((o) => chosen.includes(o.id)))); pop.current?.showPopover() }
  const hide = () => { if (pop.current?.matches(':popover-open')) pop.current.hidePopover(); btn.current?.focus({ preventScroll: true }) }
  const take = (o?: Option) => {
    if (!o || o.off) return
    if (!multi) { hide(); onChange(o.id); return }
    onChange(!o.id ? '' : (chosen.includes(o.id) ? chosen.filter((x) => x !== o.id) : list.map((x) => x.id).filter((x) => x && (x === o.id || chosen.includes(x)))).join(','))
    if (!o.id) hide()
  }
  const fit = () => {
    const b = btn.current?.getBoundingClientRect(), p = pop.current
    if (!b || !p) return
    const w = Math.min(innerWidth - 16, Math.max(b.width, p.scrollWidth > 420 ? 420 : p.scrollWidth, 180)), under = innerHeight - b.bottom - 12, over = b.top - 12, up = under < Math.min(p.scrollHeight, 260) && over > under
    setPlace({ left: Math.max(8, Math.min(b.left, innerWidth - w - 8)), minWidth: Math.min(w, Math.max(b.width, 180)), maxWidth: Math.min(420, innerWidth - 16), maxHeight: Math.min(360, Math.max(140, up ? over : under)), ...(up ? { bottom: innerHeight - b.top + 4, top: 'auto' } : { top: b.bottom + 4, bottom: 'auto' }) })
  }
  useLayoutEffect(() => { if (!open) return; fit(); const f = (e: Event) => { if (!(e.target instanceof Node && pop.current?.contains(e.target))) fit() }; addEventListener('scroll', f, true); addEventListener('resize', f); return () => { removeEventListener('scroll', f, true); removeEventListener('resize', f) } }, [open, shown.length])
  useEffect(() => { if (open) document.getElementById(row(at))?.scrollIntoView({ block: 'nearest' }) }, [open, at])
  useEffect(() => { if (open && search) find.current?.focus({ preventScroll: true }) }, [open])
  const step = (d: number) => setAt((i) => { for (let n = 0, x = i; n < shown.length; n++) { x = (x + d + shown.length) % shown.length; if (!shown[x].off) return x } return i })
  const keys = (e: React.KeyboardEvent) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return
    const inSearch = e.target === find.current, k = e.key
    if (k === 'Tab') { if (open) hide(); return }
    e.stopPropagation() // the pages have keys of their own
    if (!open) { if (['ArrowDown', 'ArrowUp', 'Enter', ' '].includes(k)) { e.preventDefault(); show() } else if (k.length === 1 && !multi && !cover && !face) jump(k, true); return }
    if (k === 'ArrowDown' || k === 'ArrowUp') { e.preventDefault(); step(k === 'ArrowDown' ? 1 : -1) } else if (k === 'Enter' || (k === ' ' && !inSearch)) { e.preventDefault(); take(shown[at]) } else if (k === 'Escape') { e.preventDefault(); hide() }
    else if (k === 'Home' && !inSearch) { e.preventDefault(); setAt(0) } else if (k === 'End' && !inSearch) { e.preventDefault(); setAt(shown.length - 1) } else if (k.length === 1 && !inSearch) jump(k, false)
  }
  const jump = (k: string, choose: boolean) => {
    const t = Date.now(); typed.current = { t: (t - typed.current.at < 700 ? typed.current.t : '') + k.toLowerCase(), at: t }
    const i = list.findIndex((o) => !o.off && o.name.toLowerCase().startsWith(typed.current.t))
    if (i >= 0) { if (choose) { if (list[i].id !== value) onChange(list[i].id) } else setAt(i) }
  }
  const text = now.length ? (multi && now.length > 2 ? `${now.length} chosen` : now.map((o) => o.name).join(', ')) : list.find((o) => !o.id)?.name ?? placeholder
  let group = ''
  return <>
    <button ref={btn} id={id} type="button" role="combobox" aria-haspopup="listbox" aria-expanded={open} aria-controls={`${key}-list`} aria-activedescendant={open && !search ? row(at) : undefined} aria-label={label ? `${label}: ${text}` : undefined} title={title} disabled={disabled} popoverTarget={`${key}-pop`} onKeyDown={keys}
      className={cover ? 'absolute inset-0 w-full cursor-pointer rounded-md' : `${className} ${face ? '' : 'inline-flex items-center gap-2 text-left'} relative`}>
      {!cover && (face ?? <>{!multi && now[0]?.pic}<span className={`min-w-0 flex-1 truncate ${now.length ? '' : 'text-dim'}`}>{text}</span></>)}{cover && arrow === false ? null : arrow || cover ? <I n="down" s={12} className={`flex-none text-faint transition-transform ${cover ? 'absolute top-3 right-3' : ''} ${open ? 'rotate-180' : ''}`} /> : null}
      {required && <input required tabIndex={-1} aria-hidden="true" value={value} onChange={() => {}} className="pointer-events-none absolute inset-x-3 bottom-0 h-px opacity-0" />}
    </button>
    <div ref={pop} id={`${key}-pop`} popover="auto" style={place} onKeyDown={keys} onToggle={(e) => { const on = (e as unknown as { newState: string }).newState === 'open'; setOpen(on); if (on) { setQ(''); setAt(Math.max(0, list.findIndex((o) => chosen.includes(o.id)))) } }}
      className="menu fixed m-0 overflow-hidden rounded-lg border border-edge bg-raise p-0 text-ink shadow-xl">
      {open && <div className="flex max-h-[inherit] flex-col">
        {search && <label className="relative flex-none border-b border-line"><I n="search" s={14} className="absolute top-3 left-3 text-faint" /><input ref={find} aria-label="Find" role="combobox" aria-expanded="true" aria-controls={`${key}-list`} aria-activedescendant={row(at)} value={q} onChange={(e) => { setQ(e.target.value); setAt(0) }} placeholder="Find" className="bare h-10 w-full bg-transparent pr-3 pl-9 outline-none" /></label>}
        <ul id={`${key}-list`} role="listbox" aria-label={label} aria-multiselectable={multi || undefined} className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-1">
          {shown.map((o, i) => { const on = chosen.includes(o.id) || (multi && !o.id && !value), head = o.group && o.group !== group ? (group = o.group) : ''; return <li key={o.id + i} role="presentation">
            {head && <p className="px-2.5 pt-2 pb-1 text-[12px] text-faint">{head}</p>}
            <div id={row(i)} role="option" aria-selected={on} aria-disabled={o.off || undefined} onPointerMove={() => { if (at !== i && !o.off) setAt(i) }} onClick={() => take(o)} className={`flex min-h-[34px] cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-1.5 ${o.off ? '!cursor-default opacity-45' : i === at ? 'bg-hover' : ''}`}>
              {multi && o.id && <span aria-hidden="true" className={`grid size-4 flex-none place-items-center rounded border ${on ? 'border-main bg-main text-on-main' : 'border-edge'}`}>{on && <I n="check" s={12} />}</span>}
              {o.pic && <span className="flex w-5 flex-none justify-center">{o.pic}</span>}<span className="min-w-0 flex-1"><span className={`block ${on && !multi ? 'font-medium' : ''}`}>{o.name}</span>{o.hint && <span className="block text-[12.5px] leading-snug text-faint">{o.hint}</span>}</span>
              {!multi && <I n="check" s={14} className={on && o.id === value && !face ? 'text-accent' : 'invisible'} />}
            </div></li> })}
          {!shown.length && <li className="px-2.5 py-3 text-faint">Nothing found</li>}
        </ul></div>}
    </div>
  </>
}

/** Severities with their signs */
export function useSeverities(also?: string): Option[] { const l = useLook(); return levels(l, also).map((s) => ({ id: s, name: level(l, s).name, pic: ['labels', 'codes'].includes(l.severity.style) ? <span className="h-4 w-1 rounded-full" style={{ background: level(l, s).color }} /> : <Sev v={s} s={17} /> })) }
export const PickSeverity = ({ value, onChange, ...p }: Omit<Props, 'options'>) => <Select {...p} value={value} onChange={onChange} options={useSeverities(value)} />
