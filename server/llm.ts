// Talks to the AI service. Claude through Anthropic's SDK, everything else (OpenAI, Ollama, vLLM, LM Studio, OpenRouter) through the chat completions API.
import Anthropic from '@anthropic-ai/sdk'
import { secret } from './config.ts'
import type { Row } from './db.ts'

export interface LlmTool { name: string; description: string; input_schema: { type: 'object'; properties: Row; required: string[]; additionalProperties: boolean } }
export interface Talk { service: Row; model: string; effort: string; system: string; prompt: string; tools: LlmTool[]; maxTokens: number; maxSteps: number; signal: AbortSignal; run: (name: string, input: unknown) => Promise<{ text: string; error: boolean }>; onText: (t: string) => void; onTokens: (i: number, o: number) => void }
const LAST = 'You have no more steps. Write your final answer now, without using tools.'

export async function talk(t: Talk): Promise<string> { return t.service.type === 'anthropic' ? claude(t) : compatible(t) }

async function claude(t: Talk) {
  const client = new Anthropic({ apiKey: secret(t.service.key), ...(t.service.url ? { baseURL: t.service.url } : {}), maxRetries: 3, timeout: 10 * 60_000 })
  const messages: Anthropic.Beta.BetaMessageParam[] = [{ role: 'user', content: t.prompt }]
  for (let step = 0; ; step++) {
    const last = step >= t.maxSteps
    const r = await client.beta.messages.create({
      model: t.model, max_tokens: t.maxTokens, system: [{ type: 'text', text: t.system, cache_control: { type: 'ephemeral' } }], messages, tools: t.tools as Anthropic.Beta.BetaTool[], ...(last ? { tool_choice: { type: 'none' as const } } : {}), thinking: { type: 'adaptive' },
      ...(t.effort ? { output_config: { effort: t.effort as 'low' } } : {}),
      // Security cases look dangerous. If the model declines by mistake, the API asks its fallback model in the same call.
      ...(t.service.url ? {} : { betas: ['server-side-fallback-2026-07-01' as const], fallbacks: 'default' as const }),
    }, { signal: t.signal })
    t.onTokens(r.usage.input_tokens + (r.usage.cache_creation_input_tokens ?? 0) + (r.usage.cache_read_input_tokens ?? 0), r.usage.output_tokens)
    const text = r.content.filter((b) => b.type === 'text').map((b) => b.text).join('\n').trim()
    if (r.stop_reason === 'refusal') throw new Error('The model declined to work on this case.')
    const calls = r.content.filter((b) => b.type === 'tool_use')
    if (r.stop_reason === 'max_tokens' && (calls.length || !text)) throw new Error('The answer was longer than the limit of this agent. Raise “Tokens for each answer”.')
    if (!calls.length || last) return text
    if (text) t.onText(text)
    messages.push({ role: 'assistant', content: r.content })
    const results: Anthropic.Beta.BetaContentBlockParam[] = []
    for (const c of calls) { const x = await t.run(c.name, c.input); results.push({ type: 'tool_result', tool_use_id: c.id, content: x.text, is_error: x.error }) }
    if (step + 1 >= t.maxSteps) results.push({ type: 'text', text: LAST })
    messages.push({ role: 'user', content: results })
  }
}

async function compatible(t: Talk) {
  const messages: Row[] = [{ role: 'system', content: t.system }, { role: 'user', content: t.prompt }], key = secret(t.service.key)
  for (let step = 0; ; step++) {
    const last = step >= t.maxSteps
    const body: Row = { model: t.model, messages, ...(t.service.url.includes('api.openai.com') ? { max_completion_tokens: t.maxTokens } : { max_tokens: t.maxTokens }), ...(t.effort ? { reasoning_effort: t.effort } : {}), ...(t.tools.length && !last ? { tools: t.tools.map((x) => ({ type: 'function', function: { name: x.name, description: x.description, parameters: x.input_schema } })) } : {}) }
    let r: Response | undefined
    for (let i = 0; ; i++) {
      r = await fetch(`${t.service.url}/chat/completions`, { method: 'POST', headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) }, body: JSON.stringify(body), signal: AbortSignal.any([t.signal, AbortSignal.timeout(10 * 60_000)]), redirect: 'error' })
      if ((r.status !== 429 && r.status < 500) || i >= 3) break
      await new Promise((ok) => setTimeout(ok, 2000 * 2 ** i))
    }
    const j = (await r.json().catch(() => null)) as any
    if (!r.ok) throw new Error(String(j?.error?.message ?? j?.error ?? `The AI service answered with status ${r.status}.`).slice(0, 400))
    t.onTokens(j.usage?.prompt_tokens ?? 0, j.usage?.completion_tokens ?? 0)
    const m = j.choices?.[0]?.message, calls = m?.tool_calls ?? []
    if (!m) throw new Error('The AI service sent an empty answer.')
    const text = String(m.content ?? '').replace(/<think>[\s\S]*?<\/think>/g, '').trim()
    if (j.choices[0].finish_reason === 'length' && (calls.length || !text)) throw new Error('The answer was longer than the limit of this agent. Raise “Tokens for each answer”.')
    if (!calls.length || last) return text
    if (text) t.onText(text)
    messages.push(m)
    for (const c of calls) {
      let x: { text: string; error: boolean }
      try { x = await t.run(c.function.name, JSON.parse(c.function.arguments || '{}')) } catch { x = { text: 'The input was not valid JSON.', error: true } }
      messages.push({ role: 'tool', tool_call_id: c.id, content: x.text })
    }
    if (step + 1 >= t.maxSteps) messages.push({ role: 'user', content: LAST })
  }
}
