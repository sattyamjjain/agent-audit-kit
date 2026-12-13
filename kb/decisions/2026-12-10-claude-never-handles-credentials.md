---
date: 2026-12-10
decided_by: Claude (session lead); Sattyam Jain has worked this way since
recorded_by: sattyamjjain
area: domain
status: accepted
source: owner runbook session, 10 Dec 2026
---
Claude never creates, enters, stores or uses a credential, even one Sattyam pastes into the chat.
He sets secrets himself at a hidden `gh secret set` prompt in his own terminal. A key pasted into
the chat or shown in a screenshot counts as exposed, and he is told to rotate it. Claude may run
commands that print nothing secret, and may create empty repos and other non-secret setup.

Why: a token in a transcript or a session file is a leak. Keeping every secret on his side means
no session ever holds one.
