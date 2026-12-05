# API and MCP

Create a key in **Settings, API and MCP**. Send it with every request, as `Authorization: Bearer sb_…` or as `x-api-key: sb_…`. A key reads, or reads and writes. It can never change settings or delete cases.

All answers are JSON. An error has a text that says what is wrong: `{"error": "An alert needs a title."}`.

```bash
export SB=http://localhost:3000/api/v1 KEY=sb_your_key
```

## Alerts

`POST /api/v1/alerts` is the one address your SIEM needs.

```bash
curl $SB/alerts -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" -d '{
  "title": "Sign-in after 40 failures",
  "severity": "high",
  "source": "Wazuh",
  "key": "ssh-web1",
  "description": "The account backup signed in to web1.",
  "observables": ["203.0.113.7", {"type": "host", "value": "web1", "note": "shop server"}],
  "tags": ["ssh"],
  "raw": {"rule": 5712, "agent": "web1"}
}'
# {"case":12,"created":true}
```

Only `title` is needed.

| Field | Meaning |
|---|---|
| `severity` | `info`, `low`, `medium`, `high` or `critical`. Without it, `medium`. These words stay the same when your team gives the severities other names. |
| `key` | Alerts with the same key join the same open case. A good key is the rule and the computer. When the case is closed, the next alert opens a new one. |
| `source` | Who found it. Without it, the name of the key. |
| `observables` | Texts, or objects with `value`, `type` and `note`. The type is recognized for addresses, domains, links, hashes and emails. For a computer or a user, write `host` or `user`. Forms such as `hxxp://evil[.]example` are understood. |
| `fields` | Your own fields, by id or name: `{"customer": "Example Ltd"}`. |
| `raw` | The alert as your SIEM wrote it, text or JSON, up to 20,000 characters. |

### Wazuh

Save this as `/var/ossec/integrations/custom-socbeacon` on the Wazuh manager, then run `chmod 750` and `chown root:wazuh` on it:

```python
#!/var/ossec/framework/python/bin/python3
import json, sys, urllib.request

alert = json.load(open(sys.argv[1]))
rule, agent, data = alert["rule"], alert.get("agent", {}), alert.get("data", {})
level = rule["level"]
body = {
    "title": rule["description"],
    "severity": "critical" if level >= 14 else "high" if level >= 11 else "medium" if level >= 7 else "low",
    "source": "Wazuh",
    "key": f"{rule['id']}/{agent.get('name', '')}",
    "observables": [{"type": "host", "value": agent["name"]}] * ("name" in agent)
    + [data[k] for k in ("srcip", "dstip", "url") if data.get(k)],
    "raw": alert,
}
urllib.request.urlopen(urllib.request.Request(
    sys.argv[3], json.dumps(body).encode(),
    {"Content-Type": "application/json", "Authorization": "Bearer " + sys.argv[2], "User-Agent": "wazuh"}), timeout=20)
```

And in `/var/ossec/etc/ossec.conf`:

```xml
<integration>
  <name>custom-socbeacon</name>
  <hook_url>https://cases.example.com/api/v1/alerts</hook_url>
  <api_key>sb_your_key</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

## Cases

| Request | What it does |
|---|---|
| `GET /cases` | Lists cases. Filters: `q`, `status` (`active`, `all`, `new`, `open`, `waiting`, `closed`, or one of your steps), `severity`, `assignee` (`none` or an id), `tag`, `source`, `sort` (`priority`, `newest`, `updated`), `limit`, `offset`. `q` also finds observables, messages, own fields and file names. |
| `POST /cases` | Opens a case with `title`, `severity`, `description`, `observables`, `tags`, `fields`. |
| `GET /cases/12` | Everything about a case. |
| `PATCH /cases/12` | Changes `title`, `description`, `severity`, `status`, `verdict`, `assignee`, `tags`, `score`, `fields`. `status` can also be one of your steps, for example `containment`. |
| `GET /cases/12/report.md` | The case as a Markdown report. |
| `POST /cases/12/comments` | A message: `{"text": "…"}`, Markdown. With `"note": true` it is a note, with `"reply": 41` an answer to the entry 41 of the history, and with `"ask": "…"` it starts the agent with that id. |
| `PATCH /cases/12/comments/41` | `text` for your own message, `note` for any. The old text stays readable. |
| `DELETE /cases/12/comments/41` | Removes the text of your own message. |
| `POST /cases/12/observables` | `{"observables": ["…"]}` |
| `PATCH /cases/12/observables/3` | `note`, `verdict`, `score` |
| `POST /cases/12/tasks` | `{"tasks": ["…"]}` |
| `PATCH /cases/12/tasks/3` | `{"done": true}` |
| `POST /cases/12/files?name=auth.log` | The file itself as the body. |
| `GET /cases/12/files/3` | Downloads a file. |
| `POST /cases/12/merge` | `{"into": 9}` |
| `GET /stats?days=30` | The numbers of the dashboard: open cases, times, verdicts, sources, tags, analysts, each day, and the same number of days before. 1 to 365 days. `tz=120` makes days and hours those of a place two hours ahead of UTC. |
| `GET /activity?limit=20` | The newest messages, changes and alerts of all cases. |
| `GET /numbers` | Open cases, times, verdicts and sources of the last 30 days. Older and shorter than `/stats`. |
| `GET /context` | Users, tools, agents, playbooks and tags, with their ids, and the case design: names, steps and fields. |

To close a case you have to say what it was:

```bash
curl -X PATCH $SB/cases/12 -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"status": "closed", "verdict": "false_positive", "reason": "Planned backup."}'
```

Verdicts are `true_positive` (a real attack), `harmless` (it happened, but it was allowed) and `false_positive` (the alert was wrong). When your team has fields that are needed to close a case, send them too: `"fields": {"root_cause": "Phishing"}`.

## Scores

A score goes from 0 to 100, and higher is worse.

An **observable or file** has the worst of the newest results of each tool. A **case** has the worst score of everything in it, until somebody sets one:

```bash
curl -X PATCH $SB/cases/12 -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"score": 85, "score_reason": "The account was used from two countries."}'
```

`"score": null` goes back to the worst result.

## Results of tools

Start a tool that is set up in SOC Beacon. The ids are in `GET /context` and in the case:

```bash
curl $SB/cases/12/analyses -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"tool_id": "aprensec.lookup", "observable_id": 3}'
```

Or store the result of a tool that ran somewhere else. The observable is added if the case does not have it:

```bash
curl $SB/cases/12/analyses -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"tool": "Sandbox", "value": "203.0.113.7", "verdict": "malicious", "score": 90,
       "summary": "Control server of a botnet.", "link": "https://sandbox.example/r/1"}'
```

Verdicts of tools are `malicious`, `suspicious`, `safe` and `unknown`.

## MCP

Assistants such as Claude can work on cases through the MCP server at `/mcp`:

```bash
claude mcp add --transport http socbeacon https://cases.example.com/mcp \
  --header "Authorization: Bearer sb_your_key"
```

| Tool | What it does |
|---|---|
| `list_cases`, `get_case`, `read_file` | Read and search |
| `create_case`, `update_case`, `set_score`, `add_comment`, `add_observables`, `add_tasks`, `finish_task` | Change |
| `record_analysis` | Stores a result from another tool |
| `check_…` | One for each tool that is switched on |

A key that only reads shows only the first group. Together with the [MCP server of Aprensec](https://www.aprensec.com/docs/mcp), an assistant can check something there and write the result into the case here.

The history of a case shows the name of the key, so give each program and each assistant its own key.

Cases contain text that attackers wrote, for example in log lines and emails. An assistant that reads a case can meet instructions in there. Use a key that only reads when the assistant does not have to write, and let it ask before it changes something.
