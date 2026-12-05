# Dashboards

A dashboard is a page of widgets. Three are there from the start:

| Dashboard | Made for |
|---|---|
| Overview | How much is open, how bad it is, where it comes from |
| Shift | What nobody has yet, who has how much, a note for the next person |
| Month | What the cases were, and whether it goes better than the month before |

The administrator changes the dashboards of the team. Everybody, also somebody who only reads, can have own ones: **+** makes a new one, and **Make it mine** copies the one that is open. Only you see your own dashboards. An administrator can give one to the team with **The team** at the top while changing it.

## Change it

Press **Change**, then:

- **Add** a widget from the list on the right.
- **Move** it by the dots in its corner.
- **Size** it by the lower right corner. The page has 12 columns.
- **Click** on it for its options: what it shows, how it looks, for which time, and its title.

Everything also works with the keyboard: the dots and the corner take the arrow keys. **Undo** takes back one step, and nothing is stored until you press **Save**. On a phone the widgets are below each other.

## Widgets

| Widget | Shows |
|---|---|
| One number | Open, urgent, without an analyst, over the time limit, opened, closed, alerts, time until somebody starts, time until closed, closed in time, false alarms. With the change from the time before, and a line if you like. |
| Cases over time | Opened and closed as columns or lines, or opened by severity |
| Open by severity | As rows, a ring, tiles or one strip |
| Where the cases are | From new to closed, with your own steps |
| List of cases | By analyst, severity, status and order. “Of the person who looks” shows everybody their own cases. |
| What just happened | Messages, changes and alerts of all cases |
| Analysts | Who has how many cases, and how severe they are |
| Sources | Where cases come from, and how many of them were false alarms |
| What the cases were | Real attacks, allowed actions, false alarms |
| Days and hours | When cases are opened during the week |
| Seen again | Addresses, files and users that are in more than one case |
| Tags | The topics of the new cases |
| AI agents | What they did, and how often you agreed |
| Note | Text with Markdown, for phone numbers, links or the shift |

Nearly everything is a link: a severity, a step, a source or an analyst opens the list of those cases.

**Time** at the top shows all widgets for the same time, without changing the dashboard. Times until somebody starts or until a case is closed are medians: half of the cases are faster. The change compares with the same number of days before.

## On a wall

**Full screen** shows only the widgets. They update when something happens, and each minute. Use an account that only reads for a screen that others can touch.

## For programs

The numbers are also in the API: `GET /api/v1/stats?days=30` and `GET /api/v1/activity`. See [api.md](api.md).
