# Press outreach drafts (The Register / Dark Reading / SecurityWeek / The Hacker News)

Send these **24 hours before** the Tuesday 13:00 UTC public launch. Ask
for a same-day embargo so they publish at or just after launch.

## One-paragraph pitch (pasted into every email)

Fill {T} and {F} from the site's `data/index.json` on the day you send it.
The 2026-12-15 snapshot had 141 servers, 22 of them at D or F.

> Subject: Embargoed briefing: weekly security grades for {T} public MCP
> servers + OSS scanner launching Tue {date}
>
> Hi {first name},
>
> I'm launching an OSS static scanner and weekly public leaderboard
> for Model Context Protocol (MCP) servers on Tuesday. The leaderboard
> grades {T} public MCP servers this week, and {F} of them get a D or
> an F. Rule-level findings stay with each maintainer until 90 days
> after we notify them.
>
> Headline angle: MCP has gone from experimental protocol (2024) to
> the tool-call substrate for every major vendor (Anthropic, OpenAI,
> Google, AWS Bedrock, Azure AI Foundry) in about two years.
> Commercial scanner market consolidated
> around Snyk (acquired Invariant Labs June 2025). Our angle: OSS,
> air-gap friendly, compliance-evidence output mapped to EU AI Act
> Article 15 (its duties reach Annex III high-risk systems on 2 Dec
> 2027, after the Digital Omnibus), SOC 2, ISO 27001/42001, HIPAA,
> NIST AI RMF.
>
> The per-server grades are public already. I can walk you through
> the scoring or the disclosure policy (90-day window) if they're more
> interesting than the headline numbers.
>
> Founder contact: {your-public-email}
> Repo: https://github.com/sattyamjjain/agent-audit-kit
> Leaderboard: https://sattyamjjain.github.io/agent-audit-kit/
>
> Thanks,
> {Sattyam}

## Target reporters (research before sending)

- **The Register** — Richard Speed, Iain Thomson, Jessica Lyons
- **Dark Reading** — Jai Vijayan, Kelly Jackson Higgins, Becky Bracken
- **SecurityWeek** — Eduard Kovacs, Ionut Arghire
- **The Hacker News** — Ravie Lakshmanan

> Check each reporter's last 5 pieces. If they've covered an LLM
> security story in the last 90 days, pitch to them. If not, skip —
> cold outreach to a generalist is wasted reach.

## What to include in the follow-up email

- Link to the Index data, which is public:
  `https://sattyamjjain.github.io/agent-audit-kit/data/index.json`. There is no
  press page.
- One-pager PDF: compliance mapping for your own review (generate with
  `agent-audit-kit report . --framework eu-ai-act --format pdf`)
- Founder bio, 1 paragraph
- Technical contact for fact-checking (you)
- Offer a 30-min Zoom briefing before launch

## Don't

- Don't send the same email to 50 reporters. One per outlet, tailored
  to their beat.
- Don't quote the 82% path-traversal figure. It comes from a 2,614-server
  survey whose source we can't link, so a reporter can't check it.
- Don't share the full per-server breakdown publicly before the 90-day
  disclosure window closes — press drops can reveal vulnerable servers
  faster than the policy allows.

## Post-launch

If nobody picks up the launch in the first 48 hours, do NOT pivot
strategy. Keep shipping weekly blog posts, weekly index snapshots, and
weekly CVE-response shipments. Inbound press interest correlates with
the boring-reliable pattern more strongly than with launch bursts.
