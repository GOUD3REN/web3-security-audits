# StakedCelo: Cross-Group Overbooking via Per-Call `balanceBudget` Reset

**Target:** StakedCelo `Account` contract on Celo mainnet (chain ID 42220)  
**Proxy:** `0x4aAD04D41FD7fd495503731C5a2579e19054C432`  
**Implementation:** `0x3a81b5bd5c719cd57d9122d34a093119d61c8117`  
**Class:** DeFi accounting logic — CWE-436 (Interpretation Conflict), CWE-20 (Improper Input Validation)  
**Severity:** Medium — liveness and funds lock

## Target and deployed implementation

I reviewed the StakedCelo `Account` contract on Celo mainnet, focusing on the CGP-0244 fix in PR #235. The deployed code is the `releases/5` implementation from that PR, commit `55e0871ce7c1a88babba1c4c667411b30547238c`.

The audit surface was the governance fix itself. A fix that adds a per-call budget is accounting code, and accounting code can contain an accounting-scope error. I asked whether the fix actually enforced the invariant it was meant to enforce.

All verification was read-only: Celo mainnet RPC queries, a local build of `releases/5`, and a local Anvil fork pinned at block 84,325,664. No transactions, user keys, or user funds were touched.

## Withdrawal accounting

I mapped the withdrawal path in `Account.sol`:

- `Account.scheduleWithdrawals` (`Account.sol:330-355`) validates the beneficiary's request, loops over groups and withdrawals, threads a `balanceBudget`, and increments `totalScheduledWithdrawals`.
- `Account._addBeneficiaryWithdrawal` (`Account.sol:1046-1089`) computes capacity from revokable votes plus an immediate bucket, checks the target group's existing pin, records the new `toWithdraw`, and returns the remaining budget.
- `balanceBudget = address(this).balance` initializes the budget at the start of every `scheduleWithdrawals` call (`Account.sol:341`).
- `existingToWithdraw = scheduledVotes[toGroup].toWithdraw` scopes the existing claim check to the target validator group rather than the entire Account.

The comment in `scheduleWithdrawals` states the intent:

> "Thread one balance budget across groups: balance is shared, so validating each group independently would double-count the same CELO."

That intent is correct, and it is also why the reset between calls becomes a defect. The budget is shared within a transaction but not across transactions.

## Cross-call budget reset

The scope of `existingToWithdraw` is tracked per validator group, not globally. Two separate calls for two different groups therefore each validate against the same liquid `address(this).balance`.

The code checks the target group's existing `toWithdraw` and subtracts it from that group's capacity. It does not subtract the immediate portion of every other group's `toWithdraw` from the shared balance. A pending immediate claim in group A and a pending immediate claim in group B never see each other.

The budget is reinitialized to the full `address(this).balance` at the start of the next call. Inside a single `scheduleWithdrawals` call, the accounting is internally consistent; between calls, earlier pins are invisible. The problem is the scope of the budget rather than the existence of the budget.

## Reproduction and controls

The flow requires no privileged role. Two beneficiaries, or one user scheduling withdrawals against two different groups, can claim the same liquid balance in separate transactions.

1. The modeled state has `Account.balance = 100 CELO`, `scheduledVotes[A].toVote = 100`, and `scheduledVotes[B].toVote = 100`. This state is reachable after a deposit and a scheduled transfer or partial activation.
2. Beneficiary 1 calls `Manager.withdraw(100 stCELO)`; `Account.scheduleWithdrawals(b1, [A], [100])` succeeds. `balanceBudget` starts at 100 and is reduced by 100 for that call; `toWithdraw[A] = 100`.
3. Beneficiary 2 calls `Manager.withdraw(100 stCELO)` in a separate transaction; `Account.scheduleWithdrawals(b2, [B], [100])` starts `balanceBudget` at 100 again and succeeds. `toWithdraw[B] = 100`.
4. Total scheduled immediate withdrawals are now **200 CELO against 100 CELO of balance**.

The PoC confirms the trace: `scheduled_total = 200e18` against `balance_at_schedules = 100e18`.

The first payout consumes the balance. Beneficiary 1 calls `Account.withdraw(b1, A, ...)` and the immediate path pays 100 CELO, leaving a balance of 0. Beneficiary 2 then calls `Account.withdraw(b2, B, ...)`. With balance 0 and no revokable B votes, the call reverts `InsufficientRevokableVotes(B, 100e18)`.

In the nonvoting and cap-exhausted state, the recovery paths also fail:

- `Account.rescueScheduledWithdrawal(b2, B, [B], [100])` reverts `WithdrawalAmountTooHigh(B, 0, 100e18)`.
- `Account.activateAndVote(B, ...)` reverts `VoteFailed(B, 100e18)`.
- The B pin remains `100e18` after the failed rescue.

That produces the permanent-lock condition: the beneficiary's scheduled CELO is pinned and unreachable until new CELO is deposited or the Election cap changes. In the normal case, rescue, activation, or new deposits can recover the claim, so the defect presents as a delay; the permanent lock is the stress case.

The control case shows the boundary clearly. `test_SingleCallIsRejected()` schedules the same 200 CELO as `[A, B]` with `[100, 100]` in one call and reverts `WithdrawalAmountTooHigh(B, 0, 100e18)` because group A consumed the budget. The same two requests in two separate calls both succeed.

Same-group overbooking is also rejected. With `toVote[A] = 200` and balance 100, a first 60 CELO pin succeeds; a second 60 CELO pin in a separate call reverts `WithdrawalAmountTooHigh(A, 40e18, 60e18)` because `existingToWithdraw` is 60 and the group's capacity is checked locally.

The local suite passes six tests: `test_PermanentLockWhenNonvoting()`, `test_OverbookingAcrossSeparateCalls()`, `test_OverbookingAfterRebalance()`, `test_SameGroupOverbookingIsRejected()`, `test_SingleCallIsRejected()`, and `test_FixedRejectsUnbackedToVote()`.

## Bytecode and deployment verification

A post-fix finding is weak if the deployed bytecode does not match the audited source, so I verified deployment at the bytecode level:

- The ERC1967 implementation slot `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` on the proxy returns `0x3a81b5bd5c719cd57d9122d34a093119d61c8117`.
- `getVersionNumber()` on the proxy and implementation returns `(1, 2, 1, 0)`, matching `releases/5/contracts/Account.sol:773`. The master branch returns `(1, 3, 0, 0)` and does not contain `getRealisableCeloForGroup`, so the deployed code is not master.
- The implementation bytecode contains the CGP-0244 selectors: `getRealisableCeloForGroup(address)` `0xa7a08eb9`, `rescueScheduledWithdrawal(address,address,address[],uint256[])` `0x1bb11209`, `scheduleWithdrawals(address,address[],uint256[])` `0x2f842a1a`, and `totalScheduledWithdrawals()` `0x2ad9ac41`.
- The on-chain implementation is 54,064 bytes. A local build of `releases/5/contracts/Account.sol` with solc 0.8.11, optimizer off, EVM Istanbul, and `useLiteralContent` is byte-identical after masking the four occurrences of the implementation's own constructor-set self address (`0x3a81b5bd5c719cd57d9122d34a093119d61c8117`); the only differing bytes are those four 20-byte self-address values.

This rules out both the pre-CGP master branch and a later follow-up build. The audited code is the live code.

## On-chain state and limits

I measured reachability read-only at Celo block 84,325,664. The `Account` holds **24.786963150902693408 CELO**. The two current non-zero `scheduledVotes.toVote` entries total **14.988764635087583250 CELO**, which is **9.798198515815110158 CELO below the balance**.

The permanent-lock precondition is therefore not present at the snapshot. It requires nonvoting CELO plus Election cap exhaustion. At block 84,325,664, the Account's nonvoting LockedGold is 0, and the relevant groups have receivable-votes headroom. The bug is latent, not currently exercised, and its severity rests on a deterministic failure of the withdrawal path under reachable accounting state rather than on an active mainnet incident.

The PoC's six tests also pass against the deployed implementation on a local Anvil fork pinned at block 84,325,664, with the proxy delegating to the deployed code and no local Account deployment. The permanent lock requires nonvoting CELO and Election cap exhaustion, while the current state remains safe. The exact production occurrence and beneficiary count would require an archive or event-indexer query, which was not available in this environment.

The defect is a liveness and funds-lock issue in the CGP-0244 fix, distinct from the original 152k CELO `toVote` defect. The original bug was an unbacked `toVote` pin that relied on `getCeloForGroup`; this bug is the per-call `balanceBudget` reset surviving the fix while `existingToWithdraw` remains group-local. The failure mode is a scheduled withdrawal that cannot be fulfilled, but the mechanism and remediation are different.
