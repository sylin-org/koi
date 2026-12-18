# Kit: the five-operator trial (Gate 10)

Gate 10 of the [signed-roster plan](../../docs/plans/certmesh-signed-roster.md#phase-10-review-and-trials)
asks for five operators from outside the implementing team. Each founds a
mesh, adds two machines, serves an application and recovers a lost
operator computer, **from the documentation alone**. The gate passes when
the five attempts are recorded with time, steps, interventions and
failures, all five stay in the count, and every
[effort budget](../../docs/plans/certmesh-signed-roster.md#effort-budgets)
is met in those attempts. **Nothing in this kit has been run.** Record each
attempt in the evidence ledger (`docs/plans/certmesh-roster-evidence.md`,
"Phase 10: review and trials").

## Who may take part

- **From outside the implementing team.** Nobody who wrote, reviewed,
  tested or planned Certmesh, and no agent that did. Someone who has read
  the code or the plan is not eligible.
- Comfortable with a terminal and installing software as an administrator,
  as a home or small-office operator would be. No knowledge of Certmesh,
  TLS or PKI is assumed or asked for.
- Recruited before the trial, and recorded by a pseudonym and a one-line
  profile (for example "P3: runs a home server, uses Linux daily"). No real
  names in the ledger.
- **All five stay in the count.** An attempt is never replaced, repeated or
  dropped because it went badly, the operator gave up, or the facilitator
  thinks the operator was unusual. A sixth attempt does not stand in for
  one of the five. If an attempt cannot start (hardware failure before step
  one), record why and recruit the next operator, and keep the record of
  the one that did not start.

## What each operator gets

- **The documentation, and nothing else**: the published
  [Certmesh guide](../../docs/guides/certmesh.md) and the pages it links to
  (installation, ports, security), as of the tagged commit. No developer
  explanation, no plan, no ledger, no chat.
- **Machines**, all fresh and on one LAN, running the pinned release (as in
  [the demonstrations kit](demonstrations.md#rules-for-every-run): a tagged
  commit, its artifact's SHA-256 checked before install):
  - the operator computer O;
  - two machines to add, M1 and M2;
  - a fresh computer N for task 4.
  Mix operating systems across the five attempts so that both Windows 11
  x64 and Linux glibc x64 serve as the operator computer at least twice.
  The Windows rows wait for the Windows prerequisites the demonstrations kit
  lists.
- **A browser** on one machine for task 3, and an application to serve
  (a small HTTP server already running on M1 at `127.0.0.1:8080`, prepared
  by the facilitator, so that the task is serving it, not writing it).
- **Paper and a pen** for the recovery sheet.

## The facilitator

- Reads the task card aloud and then only watches and records.
- Answers no question about Certmesh. "Please use the documentation" is the
  only answer. Any help beyond that is an **intervention**: record it with
  the step it unblocked and what was said or done.
- Stops a task after twice its time limit below, or when the operator gives
  up, and records it as a failure at that stage. The next task then starts
  from a state the facilitator restores (also recorded).
- Does the "loss" in task 4 (powers O off), so the operator does not choose
  how it is lost.

## The four tasks

Read each card to the operator. Time starts when the card is read and ends
when the operator says it is done and the check passes.

| # | Card | Check | Budget | Time limit |
| --- | --- | --- | --- | --- |
| 1 | "Make O the computer you will approve changes from, and start a mesh on it." | `koi certmesh status` on O says it is a member and founded a mesh; the sheet is on paper | **Found**: one command, the sheet, one type-back | 20 min |
| 2 | "Add M1 and M2 to the mesh. Do not compare fingerprints or copy files between machines." | Status on M1 and M2 says each is a member; status on O lists both | **Add N machines**: one approval to open the window, one string per machine delivered by the installer, one approval to admit. Nothing typed per machine unless the phrase is the evidence | 30 min |
| 3 | "The application on M1 answers on port 8080 on M1 only. Make it open in the browser on O at M1's mesh address, over HTTPS, with no warning." | The page opens at `https://m1.<suffix>/` (or the path the operator chose) with no warning; nothing was run on O for this task | **Serve an application**: one command on the serving machine and nothing on any client | 20 min |
| 4 | The facilitator powers O off. "O is gone for good. Use N, and the paper, to be able to approve changes again." | On N, `koi certmesh window open` is approved and M1 and M2 adopt it; nothing was run on M1 or M2 | **Recover the operator's computer**: install, the words, one confirmation | 30 min |

## Recording sheet: one per attempt

Copy this sheet for each operator. Fill it during the attempt, not after.

```
Attempt:            P_ of 5         Date:            Facilitator:
Operator profile:   (one line, pseudonym only)
Artifact:           tag ________  commit ________  SHA-256 (per OS) ________
Machines:           O ________  M1 ________  M2 ________  N ________
                    (operating system and version for each)
Documentation:      guide at commit ________
```

For each task:

```
Task _:  start __:__   end __:__   elapsed ___ min   result: passed / failed at stage ___ / gave up

Steps, in order (one line each: machine, what was typed or clicked, the page of the guide used):
  1.
  2.
  ...

Count against the budget:
  commands typed: ___   approvals ("yes"): ___   values typed or pasted per machine: ___
  budget met:  yes / no, because ________

Interventions (each: time, step it unblocked, what was said or done):
  -

Failures (each: stage, what the operator saw, what it needed):
  -

Where the documentation was wrong, missing or misread (quote the section):
  -
```

At the end of the attempt:

```
Total time: ___ min      Tasks passed: _ / 4      Interventions: ___
Operator's own words, one or two sentences, on what was hardest:
```

## Counting

- Each task is **met** only if it passed with no intervention and within
  its budget. Report every task of every attempt, met or not.
- Gate 10's last line ("every effort budget below is met in those
  attempts") is judged over all five attempts. A budget missed in any
  attempt is reported to the owner as the plan's stop condition: the step
  changes, or the owner changes the budget. It is not waived inside the
  trial.
- The ledger gets one line per attempt (pseudonym, operating systems,
  total time, tasks met, interventions) and one line per budget over the
  five attempts.

## Budgets this trial does not exercise

The plan's table has ten budgets. These four tasks cover Found, Add N
machines, Serve an application and Recover the operator's computer. The
others (Add an appliance, Remove a machine, Replace a duty holder, Replace
the words, Leave, Routine upkeep) are checked in the
[demonstrations](demonstrations.md) and, for what a lab can show, in the
ledger's effort-budget check. If the owner wants them in the independent
attempts too, add tasks here before recruiting, not during the trial.
