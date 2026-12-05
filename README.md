# SOC Beacon

Case management for security teams. Alerts come in, people work on them together, and everything that was found stays in one place. Free, open source, on your own server.

**[Try the demo](https://www.socbeacon.com/demo)**: your own copy with invented cases, nothing to install and no account.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/case-dark.png">
  <img alt="A case in SOC Beacon: severity, status, analyst, risk and time at the top, then the conversation of the team with an AI agent, and tasks and observables beside it" src="docs/case-light.png">
</picture>

- **One list of what to do**, the most urgent first. Take a case with one key, close many at once, search every address and hash you have ever seen.
- **A conversation in each case.** People, programs and AI agents write in the same place, and what changed is between the messages. Write `@` to ask a colleague or to start an agent. A note is a message to keep: it is also at the top of the report.
- **Made to fit your team.** Own names, codes and colours for severities, six looks for severity and six for the risk score, own steps and fields, time limits, and what is where on the page. See [docs/design.md](docs/design.md).
- **Dashboards out of widgets.** Drag them to their place, pull them to their size, and choose what each one shows. The team shares some, and everybody can have own ones. See [docs/dashboard.md](docs/dashboard.md).
- **Everything else of a case beside it**: observables, files, tasks, results. An observable that was in another case says so.
- **Your tools do the analysis.** SOC Beacon analyses nothing itself. It sends a link, a file or a log to [URLScanner, FileScanner or the log analyzer of Aprensec](https://www.aprensec.com/docs), or to any service with a web address, and keeps the answer.
- **Scores from 0 to 100** for every observable, file and case. Tools set them, and analysts, programs and assistants can change them. The history keeps who and why.
- **AI agents, if you want them.** They are off until you switch one on. You write what they do, and you choose the model, when they start and what they may change. By default they only suggest, and an analyst accepts or rejects.
- **An API and an MCP server** for your SIEM, your scripts and assistants such as Claude.
- **Small.** One container, one database file, about 40 MB of memory. No Elasticsearch, no queue, no telemetry.

## Start

You need Docker.

```bash
git clone https://github.com/PolGs/soc-beacon.git
cd soc-beacon
docker compose up -d
docker compose logs      # shows the code for the first account
```

Open http://localhost:3000 and create the first account with the code from the log.

Without Docker you need Node.js 24: `npm ci && npm run build && npm start`.

## Send alerts

Create a key in **Settings, API and MCP**, and let your SIEM send its alerts:

```bash
curl http://localhost:3000/api/v1/alerts \
  -H "Authorization: Bearer sb_your_key" \
  -H "Content-Type: application/json" \
  -d '{"title":"Sign-in after 40 failures","severity":"high","source":"Wazuh",
       "key":"ssh-web1","observables":["203.0.113.7"]}'
```

Alerts with the same `key` join the same open case, so a noisy rule opens one case and not a hundred. Everything else is in [docs/api.md](docs/api.md), with an example for Wazuh.

## Connect your tools

**Aprensec:** create a free key at [aprensec.com](https://www.aprensec.com/dashboard?tab=api) and paste it in **Settings, Tools**. Analysts then get a “Check” button next to each address, link, hash, email and file. You can also let new observables be checked by themselves.

**Your own:** a tool is an address with `{{value}}` in it, and the place of the score in the JSON answer. [docs/tools.md](docs/tools.md) shows two examples.

## Make it yours

<img alt="Case design in the settings: looks for severity and risk score, names and colours, with an example that changes while you choose" src="docs/design-light.png" width="720">

Names, colours, looks, steps, fields, time limits and the layout of a case are settings. There are four designs to start from. [docs/design.md](docs/design.md) explains them.

## Dashboards

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png">
  <img alt="A dashboard while it is changed: numbers, cases over time, open cases by severity, the way of a case, and the list of widgets to add" src="docs/dashboard-light.png">
</picture>

Three are there from the start: an overview, the shift and the month. There are 14 kinds of widgets, and they update by themselves, also on a screen on the wall. [docs/dashboard.md](docs/dashboard.md) explains them.

## AI agents

<img alt="Settings of an agent: instructions, model, when it starts, what it may read and change" src="docs/agent-light.png" width="720">

An agent is a name, instructions in your own words, a model and a list of what it may do. It works with Claude, with everything that speaks the OpenAI format, and with models on your own computer. Four examples are included. [docs/agents.md](docs/agents.md) explains how to write one and what to be careful about.

## For other people

SOC Beacon listens only on your own computer until you change that. Before others use it, put a reverse proxy with HTTPS in front, and set two values in a file named `.env` next to `docker-compose.yml`:

```
BASE_URL=https://cases.example.com
TRUST_PROXY=1
```

`TRUST_PROXY` is the number of proxies in front. Caddy needs one line: `cases.example.com { reverse_proxy localhost:3000 }`.

For a folder such as `example.com/cases`, build with `docker compose build --build-arg BASE_PATH=/cases/`, and let the proxy remove the folder before it passes the request on.

## Settings from the environment

| Name | What it does |
|---|---|
| `PORT`, `HOST` | Where it listens. 3000 on all addresses. |
| `DATA_DIR` | Folder of the database and the files. `/data` in the container. |
| `BASE_URL` | Public address, used for links in notifications and for safe cookies. |
| `TRUST_PROXY` | Number of proxies in front. |
| `SETUP_CODE` | Your own code for the first account. Without it, one is made up at each start. |

In every field for a key you can write `env:NAME`. The key is then read from the environment and is not in the database. Pass such variables to the container in `docker-compose.yml`.

## Backup, update, lost password

Everything is in the volume `data`. This makes a copy while SOC Beacon is stopped:

```bash
docker compose stop
docker run --rm -v soc-beacon_data:/data -v "$PWD":/to alpine tar czf /to/socbeacon-backup.tgz -C /data .
docker compose start
```

Update: `git pull && docker compose up -d --build`. The database is updated at the start.

Lost password: `docker compose exec socbeacon node server/main.ts password marta` prints a new one.

## Security

- Passwords are stored with scrypt, keys and sessions only as a hash. Too many wrong passwords block the sign-in for a while.
- Three roles: administrators change settings, analysts work on cases, readers only read. A key can never change settings.
- Files are stored under a random name, are never opened, and are always sent as a download.
- The container runs without root, without extra rights and with a read-only file system.
- Keys of tools and AI services are in the database if you type them in. Protect the volume, or use `env:NAME`.
- SOC Beacon talks only to the services that you enter in the settings.

Found a problem? Please report it privately under **Security** on GitHub.

## Develop

```bash
npm ci
npm run dev      # the server on port 3000
npm run web      # the pages on port 5173, with live reload
npm run demo     # the demo, after npm run build
npm run check    # types
npm test
```

The server is in `server/` (Node.js runs the TypeScript files directly), the pages are in `web/`, and the examples for agents are in `agents/`. The demo is in `server/demo/`: each visitor gets a copy of its own, and tools and agents give example answers instead of asking other computers.

## The old version

Until December 2026 SOC Beacon was a SIEM with its own log analysis. That version is in the branch [`siem`](https://github.com/PolGs/soc-beacon/tree/siem) and gets no more updates. The two have different databases, and there is no import from the old one.

## License

[MIT](LICENSE). SOC Beacon is made by [Aprensec](https://www.aprensec.com).
