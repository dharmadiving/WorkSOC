# WorkSOC • Triage practice

**Would you clear a sign-in if the owner confirmed it, then denied it 45 seconds later?**

WorkSOC is an offline exercise in explaining security decisions. Inspect a short timeline, make a call, and see what evidence informed the lab's response. Each of the 16 fictional cases includes a follow-up question.

![WorkSOC showing the timeline and decision for a disputed sign-in](preview.png)

## Try it in a browser

1. [Download the ZIP](https://github.com/dharmadiving/WorkSOC/archive/refs/heads/main.zip) and extract it, or save the raw [index.html](index.html) file locally.
2. Open **index.html** in a browser with JavaScript enabled. No server or account is required.
3. Choose **Ask an analyst**, **Simulate containment**, or **Clear the case**. Your first response stays selected until you restart.
4. Use **Different calls** on a wide screen to revisit disagreements. On a phone, choose a case from the dropdown. **Start over** clears the session.

## Three cases worth comparing

| Case | What to look for |
| --- | --- |
| 01 · Two owner responses | What evidence would resolve the conflicting testimony? |
| 02 · Activity across devices | Which device recorded the transfer, and why does that matter? |
| 03 · Routine sign-in | What evidence supports a decision to clear the session? |

The examples include 9 referrals, 4 simulated containment decisions and 3 clearances. Agreement measures how often your choices match these examples. Other decisions can be reasonable with different organizational policies or additional context.

## Investigation walkthroughs

[Read the case studies and detection examples](#case-studies-and-detection-examples) after making your first three decisions. The examples show how to test a signal against a counterexample, including a case that needs more evidence.

## Design

A fixed set of synthetic timelines drives a client-side interface. Each event contains an elapsed time, a fictional device role and an observation. The interface reveals the example decision and follow-up after a choice. It displays prewritten explanations and runs no inference or device actions.

The page uses native controls, responsive layouts and a restrictive content security policy. Choices live in page memory. There are no external fonts, trackers, network services or upload controls. All answers are visible in the source, so this is a learning aid rather than a secure exam.

## Verification

Run `python -I -B verify.py` with Python 3.12 to check the offline page, embedded script digest, event vocabulary, timestamps and case totals. Python is optional for visitors. For a manual check, open the page offline, try each decision, switch filters and reload to verify the choices reset.

See [SECURITY.md](SECURITY.md) for the project boundary and reporting guidance.


### Browser architecture

```mermaid
flowchart TD
    A[16 embedded cases] --> B[Timeline for one account]
    B --> C[Reader chooses a response]
    C --> D[Compare with the example decision]
    D --> E[Reveal rationale and next check]
    D --> F[Update progress in tab memory]
    F --> G[Filter cases or start over]
```

The browser reads fixed examples from a single HTML file. Reloading clears the choices. The optional Python verifier runs separately and checks the structure of the exercise.

## Case studies and detection examples

These walkthroughs contain spoilers. The times below are elapsed minutes and seconds. The checks are design examples for the fictional timelines. The page does not run detection rules.

### Case 01 · Who confirmed the sign-in?

At 04:08 a change record appears. The owner confirms the sign-in at 06:04 and denies it at 06:49. The change record does not explain why the two answers differ.

**Lab decision — Ask an analyst.** Verify both statements through a trusted channel and confirm they refer to this session.

**Detection example — conflicting responses.** Look for both a confirmation and a denial in one session. Test the reverse order as well. A confirmation in one session and a denial in a separate session should remain separate observations.

### Case 02 · Which device sent the data?

The primary device records an unfamiliar process at 01:31. The peer records a process at 03:16 and a transfer at 08:33. The two events on the peer are 317 seconds apart. The timeline does not establish which process initiated the transfer.

**Lab decision — Simulate containment.** Check whether both devices belong to the same work activity and identify the destination before drawing conclusions. No device is changed.

**Detection example — same-device sequence.** Compare each transfer with earlier process events on that device in the same session. Remove the peer process from this example. The primary process alone should no longer match the peer transfer.

### Case 03 · What supports closure?

At 04:14 the owner confirms the sign-in. The supplied timeline contains no contradictory observation. This conclusion is limited to the evidence shown.

**Lab decision — Clear the case.** Keep the supporting observation and reconsider if new evidence arrives.

**Detection example — test a proposed exception.** Try treating owner confirmation as enough to clear a case, then replay Case 04. The owner confirms at 05:33, then a transfer appears at 06:37. The exception would hide a question the analyst still needs to answer — did the approved work include that destination?
