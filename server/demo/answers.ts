// The demo never talks to another computer. Tools and AI agents get example answers from here, and each one says that it is an example.
import type { Row } from '../db.ts'

const json = (x: unknown, status = 200) => new Response(JSON.stringify(x), { status, headers: { 'content-type': 'application/json' } })
const wait = (ms: number) => new Promise((ok) => setTimeout(ok, ms + Math.random() * 700))
const KNOWN: Record<string, [string, string][]> = {
  '203.0.113.7': [['Example list A', 'attacks on SSH'], ['Example list B', 'malware downloads']], '203.0.113.9': [['Example list A', 'attacks on SSH']], '198.51.100.23': [['Example list B', 'malware downloads']], '198.51.100.61': [['Example list C', 'sends spam']], 'mailbox-quota.example': [['Example list C', 'phishing']],
}
const NOTE = 'Example answer of the demo.'

export async function answer(input: string | URL | Request, init: RequestInit = {}): Promise<Response> {
  const u = new URL(input instanceof Request ? input.url : String(input)), body = typeof init.body === 'string' ? JSON.parse(init.body || '{}') : {}
  if (u.hostname === 'demo.invalid') return think(body)
  if (u.hostname !== 'www.aprensec.com') return json({ error: 'The demo does not talk to other computers.' }, 403)
  await wait(1200)
  const p = u.pathname.replace('/api/v1', '')
  if (p === '/lookup') {
    const q = (u.searchParams.get('q') ?? '').toLowerCase(), host = q.replace(/^https?:\/\//, '').split(/[/:]/)[0], l = KNOWN[q] ?? KNOWN[host] ?? []
    return json({ note: NOTE, verdict: l.length > 1 ? 'malicious' : l.length ? 'suspicious' : 'not_listed', sources: ['A', 'B', 'C', 'D'].map((x) => { const f = l.find((y) => y[0].endsWith(x)); return { source: `Example list ${x}`, listed: !!f, detail: f?.[1] ?? null, answered: true } }) })
  }
  if (p === '/url') { const bad = /login|\.sh|quota/.test(body.url ?? ''); return json({ note: NOTE, status: 'done', verdict: bad ? 'malicious' : 'safe', safety_score: bad ? 8 : 88, summary: `${NOTE} ${bad ? 'The address looks like a sign-in page or a script from a host that nobody knows.' : 'Nothing about this address stands out.'}` }) }
  if (p === '/email') return json({ note: NOTE, disposable: /mailinator|temp|quota/.test(u.search) })
  if (p === '/file') return json({ note: NOTE, verdict: 'low', threat_score: 12, summary: `${NOTE} A text file without macros or programs in it.` })
  if (p === '/logs/analyze') { const t = String(body.logs?.[0]?.text ?? ''), bad = /Accepted password/.test(t) && /Failed password/.test(t); return json({ note: NOTE, score: bad ? 92 : 10, headline: bad ? 'A password attack that worked.' : 'Nothing in this log points to an attack.', summary: NOTE }) }
  return json({ error: 'Not part of the demo.' }, 404)
}

/** Plays the part of an AI model: reads the case that it was sent, uses one or two tools, and writes a short answer from what is in the case. */
async function think(b: Row) {
  await wait(1500)
  const m = b.messages as Row[], prompt = String(m[1]?.content ?? ''), turn = m.filter((x) => x.role === 'assistant').length, tools = (b.tools ?? []).map((t: Row) => t.function.name) as string[], done = m.flatMap((x) => (x.tool_calls ?? []).map((t: Row) => t.function.name)) as string[]
  let c: Row = {}
  try { c = JSON.parse(/<case>\n([\s\S]*)\n<\/case>/.exec(prompt)?.[1] ?? '{}') } catch { /* answers without it */ }
  const question = /The analyst asks: ([\s\S]*?)\n\nThe case as JSON/.exec(prompt)?.[1]?.trim(), things: Row[] = c.observables ?? [], bad = things.filter((o) => o.verdict === 'malicious' || o.verdict === 'suspicious'), open = (c.tasks ?? []).filter((t: Row) => !t.done), again = things.filter((o) => o.also_in_cases)
  const say = (content: string, call?: [string, Row]) => json({ choices: [{ finish_reason: call ? 'tool_calls' : 'stop', message: { role: 'assistant', content, ...(call ? { tool_calls: [{ id: `c${turn}`, type: 'function', function: { name: call[0], arguments: JSON.stringify(call[1]) } }] } : {}) } }], usage: { prompt_tokens: 0, completion_tokens: 0 } })
  const fresh = things.find((o) => !o.verdict && ['ip', 'domain', 'url', 'hash'].includes(o.type))
  if (fresh && tools.includes('check_aprensec_lookup') && !done.includes('check_aprensec_lookup')) return say(`Nobody checked ${fresh.value} yet.`, ['check_aprensec_lookup', { observable: fresh.id }])
  const worst = Math.max(0, ...things.map((o) => o.score ?? 0), ...(c.files ?? []).map((f: Row) => f.score ?? 0)), listed = m.some((x) => x.role === 'tool' && /"verdict":"(malicious|suspicious)"/.test(String(x.content)))
  const score = Math.max(worst, listed ? 70 : 0) || ({ critical: 75, high: 55, medium: 35, low: 15 } as Row)[c.severity] || 10
  if (c.score === null && tools.includes('set_score') && !done.includes('set_score')) return say('', ['set_score', { score, reason: worst || listed ? 'The worst result in the case.' : 'From the severity only. No tool has found anything yet.' }])
  if (!(c.tasks ?? []).length && tools.includes('add_tasks') && !done.includes('add_tasks')) { const who = things.find((o) => o.type === 'user')?.value, host = things.find((o) => o.type === 'host')?.value; return say('', ['add_tasks', { tasks: [host ? `Look at what ran on ${host} at that time` : 'Find which computers are part of this', who ? `Ask ${who} if this was on purpose` : 'Find out who was working at that time'] }]) }
  return say([question ? `About your question, this is what the case says:` : `**${c.title}.** Severity ${c.severity}, from ${c.source}.`, '',
    bad.length ? `- ${bad.length === 1 ? 'One thing is' : `${bad.length} things are`} known to be bad: ${bad.slice(0, 3).map((o) => `\`${o.value}\``).join(', ')}.` : '- No tool has found anything bad yet.',
    ...(again.length ? [`- \`${again[0].value}\` was also in case #${again[0].also_in_cases[0]}.`] : []), open.length ? `- ${open.length === 1 ? 'One task is' : `${open.length} tasks are`} open. The next one: ${open[0].text}.` : '- There is no open task.', c.analyst ? `- ${c.analyst} works on it.` : '- Nobody has this case yet.', '', 'This is an example answer. The demo does not ask an AI model. In your own SOC Beacon you choose the model.'].join('\n'))
}
