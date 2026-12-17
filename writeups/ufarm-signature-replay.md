# UFarm: Operator Approval Signature Replay After Direct Revocation

**Target:** UFarm Digital vault contracts  
**Repository:** `UFarmDigital/UFarm-EVM-Contracts` at `b19a6511c61157bfd68df1c28f0299e68bde02fb` (Production Release 2.1.1)  
**Affected asset:** `contracts/vault/UFarmVault.sol`  
**Class:** Authorization replay — CWE-613 (Insufficient Session Expiration), secondary CWE-863 (Incorrect Authorization)  
**Severity:** Medium — operational disruption, no fund theft

## Target and review scope

I reviewed the UFarm vault approval logic at commit `b19a651` (Production Release 2.1.1). The affected file was `contracts/vault/UFarmVault.sol`, within the program scope covering `contracts/`.

I focused on operator approvals because delegated authority is a high-value part of a vault's security model. An operator can act on an owner's position, so an approval that survives revocation is an authorization boundary problem. The review compared the direct and signature approval paths as two ways to change the same authorization state.

The review was static and local: Foundry 1.0.0, `solc 0.8.35`, a local vault fixture, and no RPC, mainnet, or testnet interaction.

## Approval paths

`UFarmVault.sol` exposes two entry points for the same approval state:

- `setOperator(address,bool)` (`UFarmVault.sol:231-236`) is the direct path. It writes the approval mapping and returns without touching `operatorStates[owner].nonce`.
- `setOperatorBySig(...)` (`UFarmVault.sol:246-271`) is the EIP-712 path. It checks `operatorStates[owner].nonce` against the supplied nonce, verifies the signature with `ECDSA.tryRecover` (`:262`), and increments the nonce on success.

The per-owner nonce lives in `OperatorState.nonce` (`contracts/libraries/VaultTypes.sol:35-39`). The approval mapping is keyed by operator, while the nonce is keyed by owner.

The EIP-712 path validates signatures correctly. The question I investigated was whether the direct path participates in the same invalidation model. It does not.

## Nonce asymmetry and replay

The mismatch is in the nonce behavior between the two authorization paths.

The EIP-712 path checks the nonce, recovers the signer from the typed-data digest, rejects invalid recovery, and increments `operatorStates[owner].nonce` on success. The direct `setOperator` path writes `approvals[operator] = approved` and leaves the nonce unchanged.

The two paths therefore apply different invalidation rules to the same authority state. The NatSpec for direct `setOperator` says "false to revoke it" (`UFarmVault.sol:227-230`), and every request, cancel, and claim path checks `approvals[msg.sender]` through `_requireOwnerOrOperator` (`VaultLifecycleModule.sol:431-436`, used at `:91,119,151,167,178,198,747`).

A direct revoke does not advance the nonce, so a signature that was valid before the revoke remains valid after it. The action that removes the operator's authority does not invalidate the pending authorization.

The nonce is per owner, not per operator, and only the signature path consumes it. A previously signed but never-submitted `SetOperator` approval survives a direct revocation and remains a valid EIP-712 message until the nonce advances or the deadline expires. Because the nonce is per owner, revoking one operator also leaves pending signatures for a different operator valid. The realistic acquisition path is operational: the owner signs a gasless or relayer approval or an operator rotation, the submission fails or is abandoned, and the owner then directly revokes or denies the operator. No key leak is required.

## Proof of replay

The PoC follows the mismatch directly:

1. The owner signs `SetOperator(owner, operator, approved=true, nonce=0, deadline)`. In the PoC, the EIP-712 domain uses name `"UFarmVault"`, version `"2"`, chain ID `31337`, and the local vault as `verifyingContract`. The digest is `0x5a27617c5ab7230827a09fe66bfc61fb71f3a09d373e44c6ff5833b02ec6deac`, and the signature recovers to the owner.
2. The owner directly revokes the operator with `setOperator(operator, false)`. The direct call writes the approval mapping to false and leaves the nonce at 0.
3. Anyone replays `setOperatorBySig(...)` with the old signature. The nonce matches, the signature verifies, and the operator is re-approved.

The PoC asserts `N1_replayApproved=true` and `N1_nonceAfterReplay=1`: the replay succeeds and consumes nonce 0. A signature used before revocation cannot replay afterward (`N1_usedSignatureReplay=false`) because the nonce has already advanced.

The signature is bound to the vault address and chain ID through `_hashTypedDataV4`; the replay happens on the same vault and chain. It is not a cross-chain or cross-vault replay.

## Impact

After replay, the operator is re-approved and can act through the owner-gated paths:

- **Forced `requestRedeem`** (`VaultLifecycleModule.sol:145-157`). Shares move to escrow and the owner cannot cancel while the oracle request is active; `cancelRedeem` requires `requireOracleInactive` (`:194-209`). On settlement, the position exits at the next NAV; on reset, the shares return to the owner.
- **Forced `requestDeposit`** using the owner's standing ERC-20 allowance. Assets enter escrow under the 7-day deposit lock (`VaultLifecycleModule.sol:57`) and can be recovered by canceling while the oracle is inactive or by direct escrow withdrawal after 7 days.

The attacker cannot start or reset the oracle: `settleRequests` and `resetRequests` require `VAULT_SETTLE_MANAGER`, so disruption occurs only at the manager's next settlement and the attacker does not control settlement timing.

No theft is possible. `redeem` requires `receiver == controller` when `msg.sender != controller` (`:164-169`); `requestDeposit` and `requestRedeem` require `controller == owner` (`:527`); and cancels return assets and shares to the owner (`:174-209`). The operator cannot redirect shares, assets, or proceeds, and the PoC asserts `N1_operatorRedirectedProceeds=false`. The direct revocation is defeated: the code treats `approvals[operator] = false` as "no authority," but the surviving signature invalidates that assumption.

## Economic exposure and controls

The impact is bounded and scenario-dependent, so I quantified the disruption window instead of assuming a deterministic loss:

- **Oracle window:** 3600 seconds in the sample parameters (`ignition/parameters.sample.json:26`); 300 seconds by default (`UFarmCore.sol:54`), per settlement cycle.
- **NAV exposure:** for a $1,000,000 position at 1% hourly volatility, an adverse 1% move is $10,000; the expected absolute 1-hour move under a normal sigma=1% model is about $7,979.
- **Re-revocation gas:** under $1 on Arbitrum, $2–20 on Ethereum.

The primary impact is operational disruption and loss of position control. Financial exposure varies with market movement, and the attacker does not receive any resulting difference. The replay gives an operator a temporary window to force a request and block the owner's cancel during the oracle period, without a mechanism to extract value. That is why I rate the issue Medium rather than High.

Revocation through the signature path is not affected because it consumes the nonce. If the owner revokes using `setOperatorBySig` with `approved=false`, the nonce advances and other pending signatures for that nonce become invalid. The defect is specific to direct approve and revoke calls.

The control tests isolate the boundary: a used signature cannot replay, operator nonces and request nonces are independent, and a direct re-revoke stops further forced requests. The hardening suite also covers the operational path: a failed relayer submission with the wrong nonce consumes nothing and leaves the nonce-0 signature valid, while a direct approve followed by a pending signature and a direct revoke still replays.

## Fix direction and related audit coverage

The direct fix is to increment the owner's nonce in every direct `setOperator` call, for both approval and revocation, so direct revocation invalidates all pending `SetOperator` signatures. Alternative designs include a per-owner approval epoch or a `revokeAll` checked by both paths.

The underlying issue is that the approval API has two responsibilities: setting the current operator bit and invalidating signed intentions that refer to that authority. A direct revoke that changes only the first leaves the second intact.

The nonce-asymmetry pattern is known in EIP-712 systems; the specific implementation appears to be the difference. `UFarmVault.sol` first appears in commit `dbc50ba`, after the audited scope, and is unchanged through `b19a651`. The Hexens audit of June 2026 (commit `f833b54`) covered `VaultLifecycleModule`, `UFarmEscrow`, `CrossChainAdapter`, `UFarmCurator`, and `ArbitraryAdapterGuard`. The operator approval nonce asymmetry in `UFarmVault.sol` was not covered by those audited paths. A local history check (`git log -S` on `operatorStates`, `nonce`, and `setOperator`) found no post-`b19a651` fix.

## Limits

The PoC uses local Foundry 1.0.0 only (`solc 0.8.35`, local vault fixture, chain ID 31337); it does not interact with RPC, mainnet, or testnet. Permanent freezing is not claimed. The disruption lasts until the owner re-revokes, the manager settles or resets, or the oracle window ends. The owner can also cancel a forced deposit while the oracle is inactive or withdraw directly from escrow after 7 days.
