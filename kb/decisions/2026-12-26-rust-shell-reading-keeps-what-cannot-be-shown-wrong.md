---
date: 2026-12-26
decided_by: Claude (session lead), under Sattyam's delegation for the 25 Dec adoption order
recorded_by: sattyamjjain
area: scanners
status: accepted
source: lead's rulings on the Rust `$1` follow-up to the TypeScript shell-script change, 26 Dec 2026
---
A change to how a taint arm reads a shell's arguments may remove a finding only where it can show
the finding is wrong. So AAK-TAINT-001's Rust data-flow arm reads a shell's options as the
TypeScript arm does (clusters such as `-lc`, `-o`/`+o`/`-O`/`+O`/`--rcfile`/`--init-file` taking a
value, `-` and `--` ending them, `-File` ending PowerShell's), and keeps four readings the TypeScript
arm drops:

- it reads through `env`, to the program env runs, and a program there that is not a shell keeps
  every non-literal argument after a `-c` read (`env python3 -c code`);
- a non-literal argument before a POSIX shell's `-c` is taken as an option, not as the end of them;
- after a script held in a constant or another non-literal, every later non-literal is read, since
  the scan cannot see whether that script runs `$1`;
- after a literal script, the operands are read unless the script passes them only as whole
  double-quoted arguments of data commands (`git log "$1"`), with no pipe, redirection,
  substitution, assignment, `getopts` or `for`.

Why: an alignment that dropped `["-c", 'eval "$1"', "sh", command]` or `["-c", SCRIPT, "sh", name]`
would lose a finding no one can show wrong. The removals each have a stated reason: `/c` or
`-Command` given to a POSIX shell, a script file before `-c`, an argument after `-File`, a variable
call before its `-c`, a command variable assigned another program, and `$1` handed only to a data
command, which is the case the rule already leaves out when written directly
(`Command::new("git").arg(rev)`). The TypeScript arm may adopt the same readings in a later change.
