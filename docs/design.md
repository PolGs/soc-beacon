# Case design

Every team works in its own way. **Settings, Case design** changes how cases look and what they ask for. An example next to the settings changes while you choose, and nothing happens for the others until you save.

Start from one of four designs, or from how SOC Beacon comes:

| Design | Made for |
|---|---|
| Small team | Four severities, a conversation, no time limits |
| SOC with time limits | P1 to P5, a limit to start and to close, escalation as a step, root cause needed to close |
| Service provider | Customer and ticket number in every case and in the list |
| Incident response | Steps from analysis to recovery, evidence before the conversation |

## What you can change

- **Severity.** Name, code and colour of each of the five levels, and which ones you use. Six looks: signs, labels, codes, arrows, dial and bars. Shape and weight say it as well as the colour.
- **Risk score.** Ring, gauge, scale, blocks, bar or number. Shown from 0 to 100, 0 to 10 or 0 to 5. Where the bands begin, and what they are called.
- **Status and steps.** Other names for the four statuses, and your own steps inside them, such as “Containment”.
- **Your own fields.** Text, number, choice, yes or no, date, link. A field can be needed to close a case, and it can be in the list.
- **Time limits** for each severity: until somebody starts, and until the case is closed. They count day and night. SOC Beacon shows them and does not send anything when one is over.
- **What a case was.** The names and explanations of the three verdicts.
- **The page of a case.** Drag each part to the wide column, the narrow column, or off the page. Conversation with or without bubbles.
- **The list.** Which columns, small rows, grouped by severity or not.

## Share a design

**Save as a file** gives you the design as JSON, and **Open a file** reads it in another SOC Beacon. There are no cases and no keys in it.

## What stays the same

Names are only for people. The API, MCP and the agents keep their words: `critical` is `critical`, also when your team calls it “P1”. So nothing that is connected breaks when you change a name.

Steps and own fields are new words, and programs can use them. `GET /api/v1/context` lists them under `look`. When you remove a step, its cases show their status again. When you remove a field, its values stay in the database and come back if you add a field with the same name.
