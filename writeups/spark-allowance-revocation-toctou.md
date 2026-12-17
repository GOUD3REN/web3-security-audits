# Spark: Token Allowance Revocation TOCTOU in Revocation-Secret Exchange

**Target:** Spark token protocol (`buildonspark/spark`) — `spark.so.handler.tokens`  
**Repository:** `github.com/buildonspark/spark` at commit `467d3893d06d6d4c3c2d0c4ea83409ae9c6e9647` (2026-11-03)  
**Class:** Authorization race — CWE-367 (TOCTOU Race Condition), secondary CWE-863 (Incorrect Authorization)  
**Severity:** Medium — delegated spend settles after allowance revocation (timing-dependent)

## Context

Spark token transfers are co-signed by Signing Operators (SOs). Each spent token output has a threshold-shared revocation secret held by the SOs, and a transfer moves through `STARTED -> SIGNED -> REVEALED -> FINALIZED`. At `REVEALED`, an SO exchanges its revocation-secret share with peers; finalization marks spent inputs `SPENT_FINALIZED` and newly created outputs `CREATED_FINALIZED`.

A `TokenAllowance` is an owner-signed grant that lets a delegated spender spend an owner's token output within caps. `RevokeTokenAllowance` writes a `REVOKED` tombstone locally on one SO and propagates it to other SOs through durable best-effort gossip. I reviewed the token transfer revocation-secret exchange and finalization handlers at commit `467d3893d06d6d4c3c2d0c4ea83409ae9c6e9647`, concentrating on the `SIGNED -> REVEALED` transition.

## Where the check and the transition diverge

Several handlers perform the pre-reveal freeze and allowance checks without taking a lock, then update the transaction status to `REVEALED` in a separate statement:

- `spark/so/handler/tokens/internal_sign_token_handler.go:260-268` runs `validateNoActiveFreezesForOutputsToSpend` and `validateAllowanceNotRevokedForTransaction` before persisting shares and transitioning to `REVEALED` at `:305-342`.
- `spark/so/handler/tokens/sign_token_handler.go:388-397` runs the coordinator equivalents, then commits `REVEALED` before peer fan-out at `:405-422`.
- `spark/so/handler/tokens/internal_finalize_token_handler.go:53-70` runs the locked freeze/allowance re-check only while the transaction is still `SIGNED`; once the transaction is `REVEALED`, the check is intentionally skipped.
- `spark/so/handler/tokens/allowance_spend.go:504-507` documents that the unlocked helper is fail-fast only and "must not be the last line of defense before a transaction commits a status transition"; the locked helper `validateAllowanceSpendReservedForSigning` exists at `:516-528`.
- `spark/so/handler/tokens/freeze.go:93-94` and `spark/so/ent/tokencreate_extension.go:44-77` show how the freeze/finalization paths lock `TokenCreate` rows with `LockTokenCreatesForFreezeCoordination`.

The pre-reveal exchange calls do not take those locks before committing `REVEALED`. Under PostgreSQL's default `READ COMMITTED` isolation, request sessions use `dbClient.Tx(ctx)` with no `sql.TxOptions` (`spark/so/ent/context_extension.go:51-56`, `spark/so/ent/client.go:310-317`), so each statement sees the latest committed snapshot. The sequence is therefore:

1. The pre-reveal `SELECT` reads the allowance as `ACTIVE`.
2. A concurrent `ValidateAndApplyRevokeAllowance` updates `token_allowances` to `REVOKED` and commits.
3. The exchange handler persists shares and executes `UPDATE token_transactions SET status='REVEALED'` without a freeze/allowance predicate or a conflicting row update, so it commits without a serialization error.
4. The finalization path sees `REVEALED` and skips the locked allowance re-check, allowing the transfer to finalize even though the allowance is `REVOKED`.

In the coordinator path, the fan-out helper `ExecuteTaskWithAllOperators` (`spark/so/helper/operator_helper.go:156-179`) fails the exchange if any peer returns an error. Multi-operator behavior depends on what each peer sees at its own pre-reveal check and, in `THRESHOLD` mode, at the locked check during peer finalization.

## Proof

I built a local Go test harness against the production handlers, using one isolated PostgreSQL database per simulated SO and in-process `bufconn` gRPC between operators. No requests were sent to Spark hosts or public networks, and the canonical repository was not modified.

The race tests use a `FOR UPDATE` barrier on the transaction row to pause the handler after its pre-reveal check, commit `ValidateAndApplyRevokeAllowance` in a separate transaction, verify the allowance is `REVOKED` while the transfer is still `SIGNED`, and then release the barrier. The barrier is a test technique to produce a legal interleaving; in production, concurrent transaction timing produces the same ordering.

Results:

- **Single-SO race:** revocation commits while the transaction is `SIGNED` after the unlocked check. The transfer reaches `REVEALED` and then `FINALIZED`; the spent input becomes `SPENT_FINALIZED` and the spender output becomes `CREATED_FINALIZED` while `allowance_status=REVOKED`.
- **Sequential control:** revocation committed before the exchange is rejected with `revoked allowance cannot exchange revocation secrets`, and locked `SIGNED` finalization is rejected with `cannot finalize transfer with revoked allowance`.
- **Reveal-before-revocation control:** a transfer that is already `REVEALED` before revocation finalizes by design.
- **Multi-operator matrix:** I tested T=3 SOs in both `ALL` and `THRESHOLD` modes across 14 deterministic scenarios. In `ALL` mode, when all SOs pass their checks and revocation commits in all three databases while the transactions are `SIGNED`, all three finalize. A peer that sees the revocation rejects and blocks global finalization.
- **Gossip timing:** the deterministic `b2` scenario (revocation committed only on the coordinator SO while peers remain `ACTIVE`) finalizes locally in both modes, but the real local gossip path measured about 9.65 ms per-peer commit-to-commit latency (mean 9.8 ms for the slower peer) against a local pre-reveal window of about 47.4 ms over a max-size 500-input transfer. None of 10 samples kept peers `ACTIVE` across the full window, so multi-SO global finalization through this path requires tail timing or delayed/failed gossip delivery.

The local harness therefore proves the single-SO TOCTOU and the deterministic multi-SO interleavings; healthy local gossip makes the global multi-SO path conditional on timing.

## Impact

An authorized delegated spender can settle an in-flight token transfer after the owner has committed a `RevokeTokenAllowance` transaction. The spend settles within the remaining allowance cap, the spent input is marked `SPENT_FINALIZED`, and the spender-owned output becomes `CREATED_FINALIZED` while the allowance is `REVOKED`.

The actor is a delegated spender holding an owner-signed allowance (`PR:L`). No owner or admin key compromise, malicious SO, or MITM is required. The race also affects the freeze path: a freeze committed after the unlocked pre-reveal check but before `REVEALED` was missed in the same local harness.

The issue is an authorization/integrity failure rather than a denial of service. Indicative CVSS 3.1 is 5.3 (`AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N`): network-reachable over the Spark token RPC surface, high attack complexity from the timing requirement, low privileges, and integrity impact on the authorization state. The demonstrated effect is bounded by the remaining allowance cap; token theft outside the cap is not claimed.

## Limits

The proof is local-only. Per-SO revocation visibility is controlled by committing directly in each isolated database, and peer RPCs use local `bufconn`, which omits real network latency. The natural window measurement (mean 47.4 ms, SD 1.5 ms, five samples with 500 inputs) includes the check query and pre-reveal share persistence but excludes network time, owner revocation timing, gossip latency, and production load. Remote exploit success is timing- and propagation-dependent, and the multi-operator global outcome is conditional on delayed or tail-end gossip. The stuck-`REVEALED` intermediate state seen in some rejecting-peer scenarios is a separate liveness nuance and is not claimed as the impact above.

## Remediation

The pre-reveal freeze and allowance check must be serialized with the `SIGNED -> REVEALED` transition rather than relying on unlocked fail-fast reads:

1. Acquire the same locks used by mutation and finalization paths (`LockTokenCreatesForFreezeCoordination` for token-create rows and the allowance/spend row lock used by `validateAllowanceSpendReservedForSigning`) before the pre-reveal check on both peer and coordinator paths, and hold them through the `REVEALED` status update. Follow the existing lock ordering (`TokenTransaction` -> `TokenCreate` -> `TokenAllowance`/spend) to avoid deadlocks.
2. Alternatively, combine the check and status transition into one conditional SQL update/transaction guarded by the freeze and allowance state, or re-check under lock immediately before commit.
3. Avoid committing `REVEALED` on the coordinator before confirming peer checks and fan-out, or provide a safe recovery path so a peer rejection cannot leave the coordinator `REVEALED` without shares.
4. `SERIALIZABLE` isolation for the exchange is a defense-in-depth option, not a substitute for explicit locking.
5. Add regression tests for concurrent revocation and freeze against both peer and coordinator exchange paths, in `ALL` and `THRESHOLD` modes, including the 500-input maximum payload.
