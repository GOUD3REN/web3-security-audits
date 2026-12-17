# Ember Protocol: AtomicLiquidity Absorbs Source Vault Withdrawal Fees and Breaks Solvency

**Target:** Ember Protocol EVM vaults — `AtomicLiquidity`, `AtomicLiquidityLib`, `EmberVault`, `EmberVaultValidator`, `EmberProtocolConfig`  
**Repository:** `ember-protocol/Ember-Vaults-EVM` at commit `1fe2b69ad29eb7f3c5718119caa48bdc178a3c31`  
**Class:** DeFi accounting — CWE-682 (Incorrect Calculation)  
**Severity:** Critical — unbacked solvency shortfall  
**Indicative CVSS 3.1:** 9.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H`)

## Context

`AtomicLiquidity` (AL) is a vault that accepts whitelisted source `EmberVault` shares and pays out collateral through `swapEmberShares`. I reviewed the path from swap valuation through source-vault redemption at commit `1fe2b69ad29eb7f3c5718119caa48bdc178a3c31`.

The mismatch is between what AL pays the swapper and what AL later receives when it redeems the source shares. AL values source shares at the source vault's gross `convertToAssets` value and pays that full amount immediately. When AL later submits the collected shares for redemption, the source vault calculates withdrawal fees against the request owner (which is the AL contract) and deducts the source fee from AL's payout. AL has no recorded deposit timestamp on the source vault, so a configured time-based fee always applies to it, and AL is not automatically on the source vault's fee-exemption list. AL's liabilities stay unchanged while its backing falls by the source fee, producing an unbacked shortfall.

## Where valuation and settlement diverge

The relevant code path spans four contracts in `contracts/`:

- `contracts/libraries/AtomicLiquidityLib.sol:546,553-616` — `swapEmberShares` computes `grossAmount = IERC4626(a.share).convertToAssets(a.shareAmount)` and pays it to the swapper. With AL's swap fee and holdback set to zero, `netAmount` equals `grossAmount`. The swap path does not consult source withdrawal fees or the source vault's `feeExemptAccounts[source][AL]` state.
- `contracts/libraries/AtomicLiquidityLib.sol:1038-1062` — `redeemCollectedEmberShares` approves the shares and calls `redeemShares(amount, address(this))`. Because the library runs through `DELEGATECALL` from the AL proxy, `address(this)` is AL.
- `contracts/libraries/AtomicLiquidityLib.sol:1067-1094` — `setEmberShareWhitelist` checks the asset match at line 1086 but does not check source withdrawal fees or require AL to be fee-exempt.
- `contracts/EmberVault.sol:1256-1326` — `redeemShares` sets `request.owner = msg.sender` (AL) and queues the withdrawal request.
- `contracts/EmberVault.sol:2188-2280` — `_processRequest` computes `withdrawAmount = convertToAssets(request.shares)`, calls `vaultValidator.calculateWithdrawalFees(address(this), request.owner, withdrawAmount, currentTime)` at `:2253-2260`, and subtracts `totalFee` before transferring the remainder at `:2261-2265,2275`.
- `contracts/EmberVaultValidator.sol:241-275` — `calculateWithdrawalFees` checks `_feeExemptAccounts[vault][owner]`; otherwise it applies the permanent fee and the time-based fee when `lastDeposit == 0 || currentTime < lastDeposit || fee.timeBasedFeeThreshold > currentTime - lastDeposit`.
- `contracts/EmberVaultValidator.sol:334-349` — the only writes to `_feeExemptAccounts` are in `setFeeExemptionListStatus`, callable only by `protocolConfig` and gated on the vault operator. There is no automatic exemption for AL.
- `contracts/EmberProtocolConfig.sol:55,562-579,581-608` — `MAX_WITHDRAWAL_FEE_PERCENTAGE = 50%`, an operator-gated fee-exemption setter, and the withdrawal-fee setters.

For `owner_ = AtomicLiquidity`, `_lastDepositTimestamp[source][AtomicLiquidity]` is always zero. AL never calls `deposit()` or `mint()` on the source vault; it receives shares through `transferFrom` during the swap and later calls `redeemShares`. Neither `recordDeposit` nor `recordDepositFor` sets a timestamp for AL. Any configured time-based fee therefore fires on AL's redemption, and any configured permanent fee fires independently.

## Proof and impact

I reproduced the flow with local Foundry tests against the real in-scope contracts at commit `1fe2b69`, using a standard 6-decimal `MockUSDC` as the ERC-20 asset. No RPC, mainnet, or testnet interaction was used.

The PoC sets AL's swap fee and holdback to zero, whitelists a source vault, gives the attacker 1,000,000 source shares, and runs the normal sequence: attacker swaps shares into AL for gross collateral, AL queues redemption of the collected shares, and the source operator processes the withdrawal request. The suite runs five tests and passes in three consecutive runs:

- `testExploit_AtomicLiquidityAbsorbsTimeBasedWithdrawalFee` — source charges a 10% time-based fee.
- `testExploit_AtomicLiquidityAbsorbsPermanentWithdrawalFee` — source charges a 10% permanent fee.
- `testExploit_AtomicLiquidityAbsorbsMaxWithdrawalFee50Percent` — source charges the 50% maximum time-based fee.
- `testBaseline_DirectRedemptionPaysTimeBasedFee` — direct redemption pays the fee.
- `testControl_ZeroSourceFeeKeepsAtomicLiquiditySolvent` — zero source fee leaves AL solvent.

With 1,500,000 USDC of AL liquidity and a 1,000,000 USDC swap, the attacker recovers 100% of principal through AL, while AL absorbs the source fee:

| Source fee | AL pays swapper | AL receives on redemption | AL liabilities | AL backing | Shortfall | Share of AL TVL |
|---|---:|---:|---:|---:|---:|---:|
| 0% (control) | 1,000,000 USDC | 1,000,000 USDC | 1,500,000 USDC | 1,500,000 USDC | 0 | 0% |
| 10% time-based | 1,000,000 USDC | 900,000 USDC | 1,500,000 USDC | 1,400,000 USDC | 100,000 USDC | 6.67% |
| 10% permanent | 1,000,000 USDC | 900,000 USDC | 1,500,000 USDC | 1,400,000 USDC | 100,000 USDC | 6.67% |
| 50% maximum | 1,000,000 USDC | 500,000 USDC | 1,500,000 USDC | 1,000,000 USDC | 500,000 USDC | 33.33% |

The affected solvency invariant is `AtomicLiquidity.totalAssets() <= actual collateral backing` (equivalently `solvencyMargin() >= 0`), with `totalAssets()` modeled from share supply/rate (`AtomicLiquidity.sol:1870-1876`) and backing tracked through idle and strategy-redeemable collateral (`AtomicLiquidity.sol:1940-1948`; `AtomicLiquidityLib.sol:1217-1229`). After the flow, liabilities remain 1,500,000 USDC while backing drops by the source fee, so `solvencyMargin()` returns `-100,000e6` or `-500,000e6` in the PoC. AL shareholders absorb the unbacked shortfall while the swapper avoids the fee a direct redemption would have paid.

The actor is an unprivileged user holding source-vault assets. The prerequisites are a source vault whitelisted on AL, a non-zero source withdrawal fee (permanent or time-based), AL not on the source fee-exemption list, and enough AL collateral liquidity and capacity for the swap. These are supported protocol configurations; no privileged attacker role or admin misconfiguration is required. The flow is repeatable across whitelisted sources and epochs while AL capacity and liquidity remain.

## Existing guards and why they do not prevent the mismatch

The protocol's protections operate on different parts of the flow:

- `nonReentrant` guards on AL functions are irrelevant because the flow uses ordinary sequential calls with no callback.
- `onlyOperator` on `redeemCollectedEmberShares` and `processWithdrawalRequests` reflects normal settlement; the loss is fixed at the swap payout before operator processing.
- Capacity and utilization checks permit the demonstrated configuration, and `minNetOut` protects the swapper against AL's own swap fee rather than the source vault's withdrawal fee.
- `feeWaivedAddresses` only waives AL's own swap fee; it is not connected to the source vault's `_feeExemptAccounts`.
- The only effective protection is a manual source-vault fee exemption for AL, configured in a separate operator-gated call that is not coupled to `setEmberShareWhitelist`. A whitelisted fee-bearing source or a later fee change leaves AL exposed without warning or revert.
- The 50% withdrawal fee cap limits the maximum fee but still permits the 500,000 USDC shortfall demonstrated above.

## Remediation

1. **Value source shares net of the source vault's withdrawal fees.** At swap time, compute the expected source payout using the same fee calculation as the source vault: take `gross = IERC4626(share).convertToAssets(shareAmount)`, query the source validator for the permanent and time-based fees applicable to `address(this)`, and use `netRealizable = gross - permanentFee - timeBasedFee` as the AL swap valuation/payout basis, or reserve the fee in holdback accounting. Re-check at redemption if fee parameters or thresholds can change.
2. **Enforce fee exemption at whitelist time if that is the intended model.** Require `feeExemptAccounts[source][AtomicLiquidity] == true` before `setEmberShareWhitelist`, or reject/warn when a whitelisted source has fees applicable to AL. Relying on an operator to remember the coupling is fragile; encode it in configuration validation.
3. **Add regression tests** that whitelist a source with non-zero permanent and time-based withdrawal fees and assert that AL's backing never falls below `totalAssets()` across deposit, swap, redemption, and withdrawal processing, plus the zero-fee control.

## Limits

The PoC ran in local Foundry with `MockUSDC`; amounts are synthetic, but the contract flow, fee calculation, share transfers, and settlement path match the in-scope contracts at commit `1fe2b69`. The required configuration is permitted by the code, but live mainnet AL/source vault configurations were not checked because no RPC was used. If production sources have zero withdrawal fees or AL is already exempt on every whitelisted source, the impact is dormant until configuration changes; the accounting mismatch remains in the contracts. The attack assumes operators execute normal queue-processing functions, which is routine settlement and not an attacker privilege.
