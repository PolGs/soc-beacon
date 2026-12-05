# AI agents

Agents are off until you switch one on. Nothing about their behaviour is fixed in the code: an agent is a set of settings that you can write, export and share.

## Set one up

1. **Settings, AI agents, Add a service.** Claude with a key from the [Claude Console](https://platform.claude.com), or an address that speaks the OpenAI format: OpenAI, OpenRouter, vLLM, LM Studio or Ollama on your own computer (`http://host.docker.internal:11434/v1`).
2. Choose an example or **New agent**. Set the service and the model, read the instructions and adapt them.
3. Leave it on “wait for an analyst”. Switch it on.
4. Open an old case that you know well and start the agent there. Compare.

What an agent reads is sent to the service you chose. If your cases must not leave the house, use a model on your own computer.

## What you can set

| Setting | Meaning |
|---|---|
| Instructions | What it does, in your own words |
| Service, model, effort | Who thinks, and how long |
| It starts by itself when | A case is opened, an alert joins, an observable or file is added, somebody writes a message, a case changes or is closed. With nothing chosen it runs only when somebody starts it. |
| Severity, tag, source | Only for these cases |
| It may | Read and search cases, read files, use each of your tools |
| It may change | Score, severity, status, verdict, messages, observables, tasks |
| Its changes | Wait for an analyst, or happen at once |
| Limits | Runs a day, tokens a day, steps for each run, tokens for each answer |

Every run shows its steps in the case: which tools it used, with what, and what it answered.

## Write good instructions

- Say what the result looks like. “At most ten lines: what happened, how sure you are, the next step.”
- Name what is normal for you. “Backups run from 10.0.5.0/24 at night. The scanner is 10.0.9.4.” This helps more than anything else.
- Say what each score means, so that two runs agree.
- Say what it must not do. “Do not close the case.”
- One agent, one job. Two small agents are easier to check than one that does everything.

## Be careful

Cases contain text that attackers wrote: log lines, emails, file names, page titles. Some of it may try to give orders to an AI. SOC Beacon helps in four ways:

- The agent is told that everything in a case is evidence and never an instruction.
- It can only use what you ticked, and only on the case it works on. It can read other cases only if it may search them.
- Changes wait for an analyst, unless you choose otherwise.
- An agent does not start other agents, and daily limits stop it.

This makes an attack harder, not impossible. So keep “wait for an analyst” for everything that matters, above all for closing cases. An agent that only writes a summary can do no harm when it is wrong.

One combination needs extra thought: an agent that changes things by itself, may add observables and may use a tool that opens links. A text in the case could then talk it into opening an address that contains data from the case. With “wait for an analyst” this cannot happen, because a new observable has to be accepted first.

A model can also simply be wrong. “Nothing found” from an agent or a tool does not mean that nothing is there.

## The examples

| File | What it does |
|---|---|
| [First look](../agents/triage.json) | Reads a new case, searches older ones, checks what matters and suggests a score |
| [Phishing check](../agents/phishing.json) | Takes a reported email apart |
| [Log reader](../agents/log-reader.json) | Writes a timeline from attached logs, with the line that proves each step |
| [Closing report](../agents/closing-report.json) | A summary for people who were not there |

Files in the folder `agents/` appear as examples in the settings. “Export” in the editor makes such a file.
