# UFarm — Operator Approval Signature Replay After Direct Revocation

**Case:** BREADTH · private portfolio  
**Target:** UFarm Digital — Remedy (`hunt.r.xyz`)  
**Repository:** `UFarmDigital/UFarm-EVM-Contracts` @ `b19a6511c61157bfd68df1c28f0299e68bde02fb` (Production Release 2.1.1)  
**Affected asset:** `contracts/vault/UFarmVault.sol`  
**Class:** Authorization replay — CWE-613 (Insufficient Session Expiration), secondary CWE-863 (Incorrect Authorization)  
**Disclosure:** PRIVATE-PORTFOLIO + NEEDS-HUMAN  
**Status:** closed as duplicate on Remedy.  
**Severity:** Medium — operational disruption, no theft.

> This narrative documents my investigation process, decisions, and findings. Technical claims are backed by code analysis, PoC execution, and deployment verification where applicable.

---

## Beat 1 — Scope Gate

I targeted UFarm Digital on Remedy, focusing on the vault’s operator approval paths because delegated authority is a high-value target in vault protocols. An operator can act on an owner’s position; an approval mechanism that survives revocation is an authorization boundary defect, not a rounding or economics issue.

The audited repository state was commit `b19a651` (Production Release 2.1.1), with `contracts/vault/UFarmVault.sol` as the affected asset and the program scope covering `contracts/`. I treated the direct and signature approval paths as two entries into the same authorization state and compared what each one invalidates. Choosing operator approval over other vault surfaces was deliberate — delegated authority is the highest-leverage control.

The review was static and local: Foundry 1.0.0, `solc 0.8.35`, local vault fixture, no RPC, mainnet or testnet interaction.

## Beat 2 — Tech Map

I mapped the two operator-approval entry points in `UFarmVault.sol`:

- `setOperator(address,bool)` (`UFarmVault.sol:231-236`) — the direct path. It writes the approval mapping and returns. It never touches `operatorStates[owner].nonce`.
- `setOperatorBySig(...)` (`UFarmVault.sol:246-271`) — the EIP-712 path. It checks `operatorStates[owner].nonce` against the supplied nonce, verifies the signature with `ECDSA.tryRecover` (`:262`), and increments the nonce on success.

The per-owner nonce lives in `OperatorState.nonce` (`contracts/libraries/VaultTypes.sol:35-39`). The approval mapping is keyed by operator, but the nonce is keyed by owner.

The immediate question was not whether the EIP-712 path validates signatures — it does — but whether the direct path participates in the same invalidation model. It does not.

## Beat 3 — The Drift

The drift is a nonce asymmetry between the two authorization paths.

The EIP-712 path checks the nonce, recovers the signer from the typed-data digest, rejects an invalid recovery, and increments `operatorStates[owner].nonce` on success. The direct `setOperator` path writes `approvals[operator] = approved` and leaves the nonce untouched.

That means the two paths have different invalidation semantics for the same authority state. A direct `setOperator(operator, false)` is documented as revocation — the NatSpec says “false to revoke it” (`UFarmVault.sol:227-230`) — and every request, cancel and claim path gates on `approvals[msg.sender]` via `_requireOwnerOrOperator` (`VaultLifecycleModule.sol:431-436`, used at `:91,119,151,167,178,198,747`).

But the direct revoke does not advance the nonce, so a signature that was valid before the revoke is still valid after it. The control that removes the operator’s authority does not invalidate the pending authorisation.

## Beat 4 — The Pivot

The pivot is that the nonce is per-owner, not per-operator, and the signature path is the only path that consumes it.

A previously signed but never-submitted `SetOperator` approval does not become invalid when the owner directly revokes the operator. It remains a valid EIP-712 message until the nonce advances or the deadline expires.

The per-owner scope adds a second consequence: revoking one operator does not invalidate pending signatures for another operator. In a rotation scenario, the owner can revoke or deny one operator while a signed approval for a second operator stays live.

This is not a key-compromise finding. The realistic acquisition path is operational: the owner signs a gasless/relayer approval or an operator rotation, the submission fails or is abandoned, and the owner then directly revokes or denies the operator. No key leak is required.

## Beat 5 — The Exploit Primitive

The primitive follows directly from the nonce asymmetry:

1. The owner signs `SetOperator(owner, operator, approved=true, nonce=0, deadline)`. In the PoC the EIP-712 domain is name `"UFarmVault"`, version `"2"`, chain ID `31337`, with the local vault as `verifyingContract`; the digest is `0x5a27617c5ab7230827a09fe66bfc61fb71f3a09d373e44c6ff5833b02ec6deac`, and the signature recovers to the owner.
2. The owner directly revokes the operator with `setOperator(operator, false)`. The direct call writes the approval mapping false and leaves the nonce at 0.
3. Anyone replays `setOperatorBySig(...)` with the old signature. The nonce matches, the signature verifies, and the operator is re-approved.

The PoC asserts `N1_replayApproved=true` and `N1_nonceAfterReplay=1`: the replay succeeds and only then consumes nonce 0. A signature used before revocation cannot replay afterwards (`N1_usedSignatureReplay=false`), because the nonce has already advanced.

The signature is bound to the vault address and chain ID through `_hashTypedDataV4`; the replay occurs on the same vault and chain. This is not a cross-chain or cross-vault replay.

## Beat 6 — The Impact

After the replay, the operator is re-approved and can act through the owner-gated paths:

- **Forced `requestRedeem`** (`VaultLifecycleModule.sol:145-157`). Shares move to escrow and the owner cannot cancel while the oracle request is active; `cancelRedeem` calls `requireOracleInactive` (`:194-209`). On settle the position exits at the next NAV; on reset the shares return to the owner.
- **Forced `requestDeposit`** using the owner’s standing ERC-20 allowance. Assets enter escrow under the 7-day deposit lock (`VaultLifecycleModule.sol:57`); this is recoverable by cancel while the oracle is inactive, or by direct escrow withdrawal after 7 days.

The attacker cannot start or reset the oracle: `settleRequests` and `resetRequests` require `VAULT_SETTLE_MANAGER`, so disruption occurs at the manager’s next settlement and the attacker does not control settlement timing.

No theft is possible. `redeem` requires `receiver == controller` when `msg.sender != controller` (`:164-169`); `requestDeposit` and `requestRedeem` require `controller == owner` (`:527`); cancels return assets and shares to the owner (`:174-209`). The operator cannot redirect shares, assets or proceeds; the PoC asserts `N1_operatorRedirectedProceeds=false`.

The defeated control is the direct revocation itself. The code treats `approvals[operator] = false` as “no authority”, yet the surviving signature defeats that assumption.

## Beat 7 — Quantification

The impact is bounded and scenario-dependent, so I quantified the window rather than claiming a deterministic loss.

- **Oracle window:** 3600 s in the sample parameters (`ignition/parameters.sample.json:26`); 300 s default (`UFarmCore.sol:54`), per settlement cycle.
- **NAV exposure:** for a $1,000,000 position at 1% hourly volatility, an adverse 1% move is $10,000; the expected absolute 1h move under a normal sigma=1% model is about $7,979.
- **Re-revoke gas:** under $1 on Arbitrum, $2–20 on Ethereum.

The primary impact is operational disruption and loss of position control. The financial exposure is scenario-dependent and is not a deterministic loss; the attacker does not receive the difference.

That framing matters for severity. The signature replay gives an operator a temporary window to force a request and block the owner’s cancel during the oracle period, not a mechanism to extract value. I classified the impact boundary as Medium rather than High for that reason.

## Beat 8 — The Control

Revocation through the signature path is not affected because it consumes the nonce. If the owner revokes using `setOperatorBySig` with `approved=false`, the nonce advances and any other pending signature for that nonce becomes invalid.

The defect is therefore specific to direct approve/revoke calls: the direct path changes the approval mapping without advancing the shared nonce. The control tests isolate the boundary: a used signature cannot replay, operator nonces and request nonces are independent, and a direct re-revoke stops further forced requests.

The hardening suite also covers the operational acquisition path: a failed relayer submission with the wrong nonce consumes nothing, leaving the nonce-0 signature valid; and a direct approve followed by a pending signature and a direct revoke still replays.

## Beat 9 — The Duplicate

The report was closed as duplicate on Remedy.

The nonce asymmetry pattern is known in EIP-712 systems; the specific `UFarmVault` implementation appears to have been the delta. `UFarmVault.sol` first appears in commit `dbc50ba` — the fix commit after the audited scope — and is unchanged through `b19a651`; the Hexens audit (June 2026, commit `f833b54`) covered `VaultLifecycleModule`, `UFarmEscrow`, `CrossChainAdapter`, `UFarmCurator`, and `ArbitraryAdapterGuard`. The operator approval nonce asymmetry in `UFarmVault.sol` was not within the audited paths. I read the triager’s duplicate match as a class-level overlap rather than an implementation-level duplicate.

No post-`b19a651` fix addresses this in the local history check (`git log -S` on `operatorStates`, `nonce`, and `setOperator`).

## Beat 10 — The Lesson

Authorization replay via nonce asymmetry is a class bug. The fix is simple — increment the owner’s nonce in every direct `setOperator` call, approve and revoke, so direct revocation invalidates all pending `SetOperator` signatures. Alternative designs include a per-owner approval epoch or a `revokeAll` checked by both paths.

The deeper lesson is that an approval API has two meanings at once: “set the current operator bit” and “invalidate the signed intentions that referred to this authority.” A direct revoke that updates only the first leaves the second intact.

The severity boundary is equally important: this is operational disruption, not theft. The owner can re-revoke cheaply and no proceeds can be redirected, but the disruption window while the oracle is active is real and blocks cancel. I deliberately kept that boundary explicit rather than inflating the finding into a fund-loss claim.

---

## Mental Models

1. **Nonce Asymmetry Is a Replay Vector.** If two paths modify the same authorization state but only one increments the nonce, the other path can replay old signatures. Here the direct path writes approvals and never touches `operatorStates[owner].nonce`.
2. **Per-Owner Nonce ≠ Per-Operator Nonce.** A nonce per owner does not isolate revocations across operators; revoking one operator leaves pending signatures for another valid.
3. **Operational Disruption ≠ Theft.** Force redeem/deposit disrupts position control but does not redirect proceeds. Redeem requires `receiver == controller`; cancels return assets to the owner.
4. **Audit Scope Gaps Create Blind Spots.** `UFarmVault.sol` was added in `dbc50ba` after the Hexens audit commit `f833b54`; the nonce asymmetry was never reviewed in that scope.
5. **Gas Cost Mitigates But Does Not Eliminate.** Re-revoke is cheap (<$1 on Arbitrum), but the disruption window — the oracle active period of 300–3600 s — is the real impact.
6. **Signature Validity Outlives Intent.** A signed but never-submitted approval remains valid until the nonce advances or the deadline expires; a failed relayer submission consumes nothing.
7. **Revocation Must Invalidate Pending State.** If the system cancels pending requests on reset and revokes signed messages elsewhere, operator revocation belongs on the same side: it must invalidate, not just flip a flag.

## Refutation Table

| Claim by Reviewer | Technical Refutation | Evidence Pointer |
|---|---|---|
| "No theft is possible" | True. Redeem requires `receiver == controller`. The impact is operational disruption (forced redeem/deposit), not fund theft. | `UFarmVault.sol:164-169` |
| "Owner can re-revoke cheaply" | Re-revoke gas is under $1 on Arbitrum. The disruption window is the oracle active period (300–3600 s), during which `cancelRedeem` reverts. | `VaultLifecycleModule.sol:194-209` |
| "This is a known duplicate" | The nonce asymmetry pattern is known; the specific `UFarmVault` implementation was not within the Hexens audit scope. | Hexens audit June 2026, commit `f833b54` |

## Honesty Notes

- **Status:** closed as duplicate on Remedy.
- **Limitation:** the PoC uses local Foundry 1.0.0 only (`solc 0.8.35`, local vault fixture, chain ID 31337); no RPC, mainnet or testnet interaction.
- **Severity:** Medium — operational disruption, no theft. The attacker cannot redirect shares, assets or proceeds, and cannot start or reset the oracle.
- **Attribution:** the nonce asymmetry is a class bug; the specific `UFarmVault` implementation was post-audit (`UFarmVault.sol` first appears in `dbc50ba`, unchanged through `b19a651`).
- **Impact boundary:** permanent freezing is not claimed. The disruption lasts until the owner re-revokes, the manager settles/resets, or the oracle window ends; the owner can also cancel a forced deposit while the oracle is inactive or withdraw directly from escrow after 7 days.

---
**GOUD3REN**  
Offensive Security Engineer | CI/CD & Web3 Specialist  
github.com/GOUD3REN
