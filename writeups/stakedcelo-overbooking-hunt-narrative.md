# StakedCelo — Cross-Group Overbooking via Per-Call `balanceBudget` Reset

**Case:** FLAGSHIP 4 · private portfolio  
**Target:** StakedCelo `Account` — Celo mainnet (chain ID 42220)  
**Proxy:** `0x4aAD04D41FD7fd495503731C5a2579e19054C432`  
**Implementation:** `0x3a81b5bd5c719cd57d9122d34a093119d61c8117`  
**Class:** DeFi accounting logic — CWE-436 (Interpretation Conflict), CWE-20 (Improper Input Validation)  
**Disclosure:** PRIVATE-PORTFOLIO + NEEDS-HUMAN  
**Status:** submitted to Remedy, awaiting triage.  
**Severity:** Medium — liveness/funds-lock, not theft.

> This narrative documents my investigation process, decisions, and findings. Technical claims are backed by code analysis, PoC execution, and deployment verification where applicable.

---

## Beat 1 — Scope Gate

I targeted the StakedCelo `Account` contract on Celo mainnet, specifically the CGP-0244 fix (PR #235) that was supposed to resolve the 152k CELO `toVote` defect. The deployed code is the `releases/5` implementation from PR #235, commit `55e0871ce7c1a88babba1c4c667411b30547238c`.

The scope gate mattered here because the question was not “is there a bug in StakedCelo?” but “did the fix actually close the accounting invariant it was meant to enforce?” I treated the governance fix as the audit surface: a fix that adds a per-call budget is itself accounting code, and accounting code can have a scope error. Treating the fix as the primary audit surface was the main decision I made on this target.

All verification was read-only: Celo mainnet RPC queries, a local build of `releases/5`, and a local anvil fork pinned at block 84,325,664. No transactions, no user keys, no user funds were touched.

## Beat 2 — Tech Map

I mapped the withdrawal path in `Account.sol`:

- `Account.scheduleWithdrawals` (`Account.sol:330-355`) — validates the beneficiary’s request, loops over groups and withdrawals, threads a `balanceBudget`, and increments `totalScheduledWithdrawals`.
- `Account._addBeneficiaryWithdrawal` (`Account.sol:1046-1089`) — computes capacity from revokable votes plus an immediate bucket, checks the target group’s existing pin, records the new `toWithdraw`, and returns the remaining budget.
- `balanceBudget = address(this).balance` — the budget is initialised at the start of every `scheduleWithdrawals` call (`Account.sol:341`).
- `existingToWithdraw = scheduledVotes[toGroup].toWithdraw` — the existing claim being checked is scoped to the target validator group, not to the Account globally.

The comment in `scheduleWithdrawals` states the intent explicitly: “Thread one balance budget across groups: balance is shared, so validating each group independently would double-count the same CELO.”

That intent is correct — and it is exactly what makes the reset between calls the defect. The budget is shared within a transaction but not across transactions.

## Beat 3 — The Drift

The drift is the scope of `existingToWithdraw`. It is tracked per validator group, not globally. Two separate calls for two different groups therefore each pass against the same liquid `address(this).balance`.

The code checks the target group’s existing `toWithdraw` and subtracts it from that group’s capacity. It does not subtract the immediate portion of every other group’s `toWithdraw` from the shared balance. So group A’s pending immediate claim and group B’s pending immediate claim never see each other.

The result is a classic accounting-scope mismatch: the resource (liquid CELO) is global, but the reservation check is local to the group being scheduled.

## Beat 4 — The Pivot

I expected the obvious challenge: “the code already has a balance budget; 200 CELO in one call is rejected.” That is true — the per-call budget is threaded across groups inside a single `scheduleWithdrawals` call.

But the budget is reinitialised to the full `address(this).balance` at the start of the next call. The defect is therefore not the existence of the budget; it is the scope of the budget. Within one call the accounting is internally consistent; between calls the previous pins are invisible.

This is why the control test matters. `test_SingleCallIsRejected()` schedules the same 200 CELO as `[A, B]` with `[100, 100]` in one call and reverts `WithdrawalAmountTooHigh(B, 0, 100e18)` because the budget was consumed by A. The same two requests in two calls both succeed.

## Beat 5 — The Exploit Primitive

The primitive needs no privileged role: two beneficiaries, or one user with two withdrawals on different groups, schedule against the same liquid balance in separate transactions.

1. The modeled state has `Account.balance = 100 CELO`, `scheduledVotes[A].toVote = 100`, and `scheduledVotes[B].toVote = 100`. This is reachable after a deposit and a scheduled transfer or partial activation.
2. Beneficiary 1 calls `Manager.withdraw(100 stCELO)`; `Account.scheduleWithdrawals(b1, [A], [100])` succeeds. `balanceBudget` starts at 100 and is reduced by 100 for that call only; `toWithdraw[A] = 100`.
3. Beneficiary 2 calls `Manager.withdraw(100 stCELO)` in a separate transaction; `Account.scheduleWithdrawals(b2, [B], [100])` starts `balanceBudget` at 100 again and succeeds. `toWithdraw[B] = 100`.
4. Total scheduled immediate withdrawals are now **200 CELO against 100 CELO of balance**.

The PoC confirms the trace: `scheduled_total = 200e18` against `balance_at_schedules = 100e18`.

## Beat 6 — The Lock

The first payout consumes the balance: Beneficiary 1 calls `Account.withdraw(b1, A, ...)` and the immediate path pays 100 CELO, leaving balance 0.

Beneficiary 2 then calls `Account.withdraw(b2, B, ...)`. With balance 0 and no revokable B votes, the call reverts `InsufficientRevokableVotes(B, 100e18)`.

In the nonvoting / cap-exhausted state, the recovery paths also fail:

- `Account.rescueScheduledWithdrawal(b2, B, [B], [100])` reverts `WithdrawalAmountTooHigh(B, 0, 100e18)`.
- `Account.activateAndVote(B, ...)` reverts `VoteFailed(B, 100e18)`.
- The B pin remains `100e18` after the failed rescue.

That is the permanent-lock condition: the beneficiary’s already-scheduled CELO is pinned but unreachable until new CELO is deposited or the Election cap changes. In the normal case the claim may be recovered by rescue, activation, or new deposits, so the defect presents as a delay rather than a permanent lock; the permanent lock is the stress case.

## Beat 7 — Bytecode Verification

A post-fix finding is dismissible if the deployed bytecode is not the audited code, so I verified deployment at the bytecode level.

- The ERC1967 implementation slot `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` on the proxy returns `0x3a81b5bd5c719cd57d9122d34a093119d61c8117`.
- `getVersionNumber()` on the proxy and implementation returns `(1, 2, 1, 0)`, matching `releases/5/contracts/Account.sol:773`. The master branch returns `(1, 3, 0, 0)` and does not contain `getRealisableCeloForGroup`, so the deployed code is not master.
- The implementation bytecode contains the CGP-0244 selectors: `getRealisableCeloForGroup(address)` `0xa7a08eb9`, `rescueScheduledWithdrawal(address,address,address[],uint256[])` `0x1bb11209`, `scheduleWithdrawals(address,address[],uint256[])` `0x2f842a1a`, and `totalScheduledWithdrawals()` `0x2ad9ac41`.
- The on-chain implementation is 54,064 bytes. A local build of `releases/5/contracts/Account.sol` with solc 0.8.11, optimizer off, EVM Istanbul, and `useLiteralContent` is byte-identical after masking the four occurrences of the implementation’s own constructor-set self address (`0x3a81b5bd5c719cd57d9122d34a093119d61c8117`); the only differing bytes are those four 20-byte self-address values.

This rules out both the pre-CGP master and a later fix-of-fix build. The code I audited is the code that is live.

## Beat 8 — Mainnet Reachability

I measured reachability read-only at Celo block 84,325,664. The `Account` holds **24.786963150902693408 CELO**. The two current non-zero `scheduledVotes.toVote` entries total **14.988764635087583250 CELO**, which is **9.798198515815110158 CELO below balance**.

So the permanent-lock precondition is not present today; it requires nonvoting CELO plus Election cap exhaustion. At the snapshot the Account’s nonvoting LockedGold is 0, and the relevant groups have receivable-votes headroom. Cap exhaustion plus nonvoting is a stress scenario, not the current state.

The PoC’s six tests also pass against the deployed implementation on a local anvil fork pinned at block 84,325,664, with the proxy delegating to the deployed code and no local Account deployment.

I kept this reachability honesty deliberate: the bug is latent, not currently exercised. Its severity rests on a deterministic failure of the withdrawal path under reachable accounting state, not on claiming an active mainnet incident. That boundary felt like the right severity call.

## Beat 9 — The Control

Same-group overbooking is rejected. With `toVote[A] = 200` and balance 100, a first 60 CELO pin succeeds; a second 60 CELO pin in a separate call reverts `WithdrawalAmountTooHigh(A, 40e18, 60e18)` because `existingToWithdraw` is 60 and the group’s capacity is checked locally.

The control isolates the defect: the per-call budget works inside a call, and group-local accounting works for repeated claims on one group. What fails is cross-group overbooking across separate calls — two different groups each pass against the same unclaimed global balance.

`test_PermanentLockWhenNonvoting()`, `test_OverbookingAcrossSeparateCalls()`, `test_OverbookingAfterRebalance()`, `test_SameGroupOverbookingIsRejected()`, `test_SingleCallIsRejected()`, and `test_FixedRejectsUnbackedToVote()` all pass in the local suite.

## Beat 10 — The Lesson

This is a liveness/funds-lock defect in the CGP-0244 fix itself, not the original 152k CELO `toVote` defect.

The root cause is different: the original bug was an unbacked `toVote` pin that relied on `getCeloForGroup`; this bug is the per-call `balanceBudget` reset surviving the fix while `existingToWithdraw` remains group-local. The failure mode is the same class — a scheduled withdrawal that cannot be fulfilled — but the mechanism and remediation are distinct.

The broader lesson is that a governance fix must be audited with the same rigor as the original bug. A budget that exists but resets between calls is an accounting invariant that holds only inside one transaction. Bytecode-level verification makes the regression claim concrete: the fix is deployed, and the defect is in the deployed fix. That is the process lesson I took from this one.

---

## Mental Models

1. **Per-Call Budgets Leak Across Calls.** If a budget is not persisted globally, separate calls can collectively exceed it. `balanceBudget` is reinitialised to the full contract balance on every `scheduleWithdrawals` invocation.
2. **ExistingToWithdraw Must Be Aggregate.** Tracking the reservation per validator group lets two groups each claim the same liquid CELO. The resource is global; the check must be global too.
3. **Bytecode Verification Is Non-Negotiable.** Proxy slot, implementation address, version number and a byte-identical build rule out “fixed in production” claims and later fix-of-fix deployments.
4. **Liveness ≠ Theft.** Funds-lock defects are Medium: they incapacitate the withdrawal path without stealing principal or paying an attacker. Frame severity by the actual failure mode.
5. **Stress Scenarios Reveal Latent Bugs.** Current mainnet state is safe (balance 24.79 CELO versus scheduled 14.99 CELO); the bug requires nonvoting CELO plus Election cap exhaustion. Latent is not harmless — it is a precondition away.
6. **Control Cases Isolate the Defect.** Same-group rejection proves the per-call budget works; the gap is the reset between calls and the group-local `existingToWithdraw` check.
7. **Fixes Are New Code.** A governance remediation adds state and invariants; audit the fix rather than assuming the original incident class is closed.

## Refutation Table

| Claim by Reviewer | Technical Refutation | Evidence Pointer |
|---|---|---|
| "Current mainnet state is not overbooked" | Balance 24.79 CELO > scheduled 14.99 CELO. The bug is latent; it requires a specific state transition (nonvoting + cap exhaustion). | Celo block 84,325,664 read-only |
| "Permanent lock requires nonvoting state" | True. In the normal case, rescue/activation recover the pin. The permanent lock is a stress scenario, not the current state. | `test_PermanentLockWhenNonvoting` |
| "CGP-0244 already fixed this" | CGP-0244 fixed the original 152k CELO `toVote` defect. This is a different root cause (per-call budget reset) in the fix itself. | PR #235, commit `55e0871` |
| "This is a design choice" | The per-call budget is threaded across groups inside a single call (proven by `test_SingleCallIsRejected`). The reset between calls is inconsistent with that design. | `Account.sol:341` |
| "A later fix-of-fix is already deployed" | The ERC1967 implementation is byte-identical to the local `releases/5` build (solc 0.8.11, optimizer off, EVM Istanbul) after masking four constructor-set self-address occurrences. The implementation is not master and not a later fix-of-fix. | Deployment verification log; implementation `0x3a81b5bd…8117` |

## Honesty Notes

- **Status:** submitted to Remedy, awaiting triage.
- **Limitation:** the PoC uses local mocks and an anvil fork pinned at block 84,325,664; no real user funds were touched and no transactions were sent.
- **Severity:** Medium — liveness/funds-lock, not theft. No principal is stolen and no attacker profits.
- **Attribution:** the permanent lock requires nonvoting CELO plus Election cap exhaustion; the current state is safe (Account nonvoting LockedGold is 0 and the two non-zero `toVote` entries total 14.99 CELO against 24.79 CELO balance).
- **Bytecode verification:** deployment was confirmed by an exact bytecode match modulo the four constructor-set self-address bytes; `getVersionNumber()` returns `(1,2,1,0)`, matching `releases/5`. No explorer source verification or governance transaction lookup was needed.
- **Reachability limit:** the exact production occurrence and beneficiary count would require an archive/event-indexer query; no such archive was available in the authorised environment.

---
**GOUD3REN**  
Offensive Security Engineer | CI/CD & Web3 Specialist  
github.com/GOUD3REN
