# Acativa

Updated: 2026-11-05

Acativa governs admitted collaboration and its execution facts. Product goals,
permissions and business acceptance belong to the composing host.

## Language

**Run**:
One admitted collaboration bound to a particular definition and semantic identity.
_Avoid_: Session, conversation

**Effect attempt**:
One distinct execution identity for an emitted external action. Renewing a claim
or redelivering a report does not create another attempt.
_Avoid_: Request delivery, worker lifetime

**Claim**:
A time-bounded assignment of responsibility for an effect attempt. Expiry does not
establish whether the action occurred.
_Avoid_: Task deadline, proof of failure

**Claimant**:
The executor recorded as the holder of a claim, not any caller who knows the
attempt's identity.
_Avoid_: Recovery reporter

**Outcome observation**:
A report of what is known about an attempt, which may include partial results or
uncertainty. It does not by itself establish final settlement.
_Avoid_: Completion, successful execution

**Settlement**:
The accepted final outcome of an attempt: success, known failure or a verified
no-effect outcome. Uncertainty is not settlement.
_Avoid_: Receipt delivery, process exit

**Recovery reporter**:
A principal authorized to report verified outcome evidence for an unresolved
attempt. Lease expiry or knowledge of an attempt identity does not confer this role.
_Avoid_: Replacement executor

**Business acceptance**:
The host's judgement that a product objective has been met, distinct from an
Agent turn ending, an effect settling or a run finishing.
_Avoid_: Engine completion
