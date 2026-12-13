# How this knowledge base works

`kb/` records what a developer cannot learn from the code: client rulings, business
rules, who decides what, and why things are the way they are. Claude Code keeps it
current during normal work. This page is the contract it follows.

In this repo it lives in `kb/`, not the template's `docs/`: `docs/` is the MkDocs source of the
public docs site, and `docs/index.md` is the same file as `docs/INDEX.md` on macOS. Never move it
under `docs/`.

## Layout

```
CLAUDE.md                     code instructions; imports kb/INDEX.md
CLAUDE.local.md               your own notes and work in progress; never committed
.claude/rules/areas/<area>.md must-not-break rules, loaded when matching files are touched
kb/
  INDEX.md                    the upkeep rules and one line per area; always loaded
  README.md                   this contract
  domain/overview.md          the business, in the client's terms
  domain/people.md            who decides what
  domain/glossary.md          client terms and what they map to in the code
  areas/<area>.md             how one part works now, and its rules
  decisions/YYYY-MM-DD-<slug>.md   one file per decision
  open-questions.md           questions nobody has answered yet
```

## What goes where

| New knowledge | Goes to |
|---|---|
| A ruling: who decided what, and why | A new file in `decisions/`, and an in-place update to the area page |
| How an area behaves now | That page in `areas/` |
| A rule about code no area covers | A new area: page, path rule and `INDEX.md` line |
| A client term | `domain/glossary.md` |
| A person and what they decide | `domain/people.md` |
| A question nobody has answered yet | `open-questions.md` |
| Something only you need tomorrow | `CLAUDE.local.md` |
| Anything the code or git history already shows | Nowhere |

## What warrants an update

Ask: would a new developer who reads only the code plausibly get this wrong, or undo it?

| Situation | Update |
|---|---|
| The client says refunds over a set amount need a manager's approval | Decision + area page |
| The user corrects you: "archived customers still get invoices" | Decision + area page |
| A user cannot open a report emailed to them. The fix reveals a rule: people on a report's email schedule must be able to open it | Decision + area page |
| You learn the client says "job" where the code says `project` | `glossary.md` |
| The client's operations lead now signs off every change to the export format | `people.md` |
| A sandbox API rate-limits, so a test fails only in CI, and it took an hour to find | The area page's "If you are changing this" |
| Nobody knows yet whether deleted customers keep their history | `open-questions.md` |
| You fix a crash on an empty list, and the documented behaviour is unchanged | None |
| You split a module and rename functions, with no behaviour change | None |
| A dependency bump, a colour change, a copy tweak | None |

A small fix can carry a new rule. Record the rule, not the fix.

Most changes touch at most two files here: one decision and one area page.

## Decision files

One file per decision, named `YYYY-MM-DD-<short-slug>.md` with the date it was decided.

```markdown
---
date: 2026-10-27
decided_by: Client finance lead
recorded_by: <the developer in the session>
area: accounting-sync
status: accepted
source: call on 27 Oct; PR #45
---
Push an invoice's due date to the accounting system at creation only. Never resync on edit.

Why: the client's accountants adjust due dates there, and every edit in our app overwrote them.
```

- `decided_by`: the person or role who made the call, client or internal.
- `recorded_by`: the developer who told Claude, from `git config user.name`.
- `source`: where it came from: a call, an email, a chat, a pull request.
- Never edit a decision's content. When a decision changes, write a new file and set
  the old one's status to `superseded-by YYYY-MM-DD-<slug>.md`. That status line is the
  only edit an old decision ever gets.

## Area pages

An area follows how the client thinks about the product (billing, onboarding,
reporting), not the folder layout. Five to fifteen areas suit most projects. Split a
page that grows past about 300 lines.

```markdown
---
owners: [<developer>, <developer>]
last_verified: 2026-10-27
---
# Accounting sync

Two or three sentences: what this part does, in the client's terms.

## <Sections chosen by what a reader needs>

State each rule as it is today, and link it to its decision:
due dates are pushed once, at creation ([why](../decisions/2026-10-27-due-date-pushed-once.md)).

## If you are changing this

- The two to five things most likely to bite.
- What needs the client's say-so before it changes.
```

Set `last_verified` to today whenever you check the page against the code.

## Path rules

Each area has a rule file in `.claude/rules/areas/` with the same name. Claude Code
loads it whenever a file matching its `paths:` is read or edited, so keep it short:
eight bullets at most, only the things that must not break. Globs are relative to the
repo root.

```markdown
---
paths:
  - "src/integrations/accounting/**"
---
# Accounting sync: read before changing
- Invoices are always sent in the customer's currency, never converted.
- Due dates are pushed to the accounting system at creation only.
Full context: kb/areas/accounting-sync.md
```

The globs define the area's scope. Code inside them that contradicts the page means
the page is out of date. A rule about code no area's globs cover needs a new area.

## Adding an area

1. Write `kb/areas/<area>.md` from the template above.
2. Write `.claude/rules/areas/<area>.md` with its globs. Claude Code asks the
   developer to approve any write under `.claude/`. That is expected: approve it.
3. Add one line under "Areas" in `kb/INDEX.md`:
   `` - `kb/areas/<area>.md`: what it covers. Code: `src/<path>/` ``

## Open questions

```markdown
- **Do deleted customers keep their invoice history?** Ask: client finance lead.
  Raised 2026-10-27 by <developer>.
```

When a question is answered, write the decision and delete the question.

## Asking when a change conflicts with the record

Ask before you implement a change that contradicts a recorded rule or decision:

> `decisions/2026-10-27-due-date-pushed-once.md` says due dates are pushed at creation
> only (client finance lead). This change re-pushes them on edit. Is this a new
> ruling, or should the change keep the old behaviour?

- Ask only about conflicts with recorded knowledge or open questions, never about
  general preferences.
- Ask while planning, in one message, at most three questions. Never mid-edit.
- Do not ask when the user already said the rule changed. Record the new decision,
  supersede the old one, and proceed.
- Record every answer as a decision, so the same question is never asked twice.

## Projects with several repos

One repo, normally the backend, is the home repo and holds all of `kb/`. In every
other repo of the project, delete `kb/` and `.claude/rules/areas/`, and replace the
`@kb/INDEX.md` line in `CLAUDE.md` with:

> This project's knowledge base lives in the `<home-repo>` repo, at
> `../<home-repo>/kb/`. Read `INDEX.md` there before you start work, and record
> decisions there.

A session in another repo writes its decision and page edits into the home repo's
working tree. Commit them there with the next home-repo change.

## Writing style

- Short sentences. Use the client's words for client things.
- One fact, one home. State a rule once and link to it everywhere else.
- Say who decided, not only what.
- Names and roles only. Never write credentials, tokens, or contact details.
