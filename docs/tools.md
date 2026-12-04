# Tools

SOC Beacon does not analyse anything. It asks tools and keeps their answers with the case. You set them up in **Settings, Tools**.

## Aprensec

One free key from [aprensec.com](https://www.aprensec.com/dashboard?tab=api) switches on five tools.

| Tool | For | Scans |
|---|---|---|
| Reputation | Addresses, domains, links, hashes | none |
| URLScanner | Links and domains, opened in an isolated browser | 1 |
| MailCheck | Email addresses | 1 |
| FileScanner | Files. They are read, never run. | 1 |
| Log analyzer | Log files of up to 3 MB | 1 |

A scan counts against the daily limit of your plan. “By itself” starts a tool for everything new in a case, so switch it on for Reputation first. Scans from SOC Beacon are private.

## Your own

A tool is a request and the places in the answer that matter. An example for a service that answers like this:

```json
{ "data": { "score": 87, "reports": 41, "country": "NL" } }
```

| Field | Value |
|---|---|
| It checks | IP addresses |
| Address | `https://intel.example/v2/ip/{{value}}` |
| Header | `Key`, with `env:INTEL_KEY` |
| Where the score is | `data.score` |
| Highest score of the tool | `100` |
| Summary | `{{data.reports}} reports, {{data.country}}` |
| Link to the report | `https://intel.example/ip/{{value}}` |

A second one, for your own list of computers. It has no score, and the summary is what helps the analyst:

| Field | Value |
|---|---|
| It checks | Computers |
| Address | `http://cmdb.internal/api/hosts/{{value}}` |
| Summary | `{{owner}}, {{purpose}}, {{network}}` |

- `{{value}}` is encoded for the address, so a link inside an address is fine.
- “Higher is safer” turns a score around.
- The address must be open from the container. `localhost` there is the container itself. Use `host.docker.internal` or the name of the other container.
- For a tool that takes minutes or needs more than one request, write a small script that puts its result into the case. [The API](api.md#results-of-tools) has one address for that.
