# Valantis STEX: LP Yield Theft via Phantom Lending Reserves in StepwiseFeeModule

**Target:** Valantis STEX — StepwiseFeeModule, STEXAMM and stHYPEWithdrawalModule  
**Repository:** `ValantisLabs/valantis-stex` at commit `27b5c74` (2026-03-26)  
**Class:** DeFi fee logic — CWE-682 (Incorrect Calculation), CWE-840 (Business Logic Errors)  
**Severity:** High — LP fee-yield loss

## Context

I reviewed the Valantis STEX repository at commit `27b5c74`. The main contract in scope was `src/swap-fee-modules/StepwiseFeeModule.sol`, with `src/STEXAMM.sol` and `src/withdrawal-modules/stHYPEWithdrawalModule.sol` used as integration context. The review was static and local: no mainnet fork, no real funds, and no privileged access.

I focused on fee accounting rather than reentrancy or oracle manipulation. In an AMM whose token is a yield-bearing staking token, fee logic determines how much of each swap remains in the pool as LP revenue. A wrong fee base moves value directly from LPs to swappers.

## How the fee is calculated

I mapped the four contracts involved in the fee path and the liquidity it reads:

- `StepwiseFeeModule` prices token0 to token1 swaps using a stepwise fee curve.
- `STEXAMM` handles swap quotes, settlement, and withdrawal access to the lending module.
- `stHYPEWithdrawalModule` exposes `amountToken1LendingPool()` and the conversion helpers.
- `AaveLendingModule` holds the supplied token1 position; `assetBalance` is the aToken claim.

The key relation is in `StepwiseFeeModule.sol:118-128`:

```solidity
uint256 reserve1Total = reserve1 + withdrawalModuleInterface.amountToken1LendingPool();
```

`reserve1Total` combines the pool's actual token1 reserve (`R1`) with the lending allocation (`L`) reported by `amountToken1LendingPool()` (`stHYPEWithdrawalModule.sol:308-315`, backed by `AaveLendingModule.assetBalance` at `AaveLendingModule.sol:105-107`). The fee tier is then selected from `amount1AfterSwap`, which is derived from `reserve1Total` and converted to the pool's fee format at `StepwiseFeeModule.sol:132-152`.

## Liquidity the swap cannot access

A token0 to token1 swap pays out of the pool's actual `reserve1`. `STEXAMM.getLiquidityQuote` returns `convertToToken1(amountInMinusFee)`, and the pool's `_checkLiquidityQuote` only checks the pool balance. The lending position is not swappable liquidity: `STEXAMM.sol:659-671` touches it only during withdrawals, and `amountToken1LendingPool()` represents an aToken claim rather than cash available to a swap.

The fee module therefore prices `R1 + L` while a swap can only consume `R1`. When `L` is large relative to `R1`, the curve treats the post-swap reserve as healthy while the swap drains the pool's entire swappable token1 balance.

I checked the comment in `StepwiseFeeModule.sol:125-127`:

```solidity
// Do not revert in the swap fee module for low liquidity.
// amount1AfterSwap is an overestimate, large values should charge the maxFee.
amount1AfterSwap = 0;
```

The comment assumes that an inaccurate post-swap reserve will err toward the maximum fee. Including `L` makes `amount1AfterSwap` overestimate swappable liquidity, which moves the fee in the opposite direction. When `R1 + L - amountIn` stays above `maxThreshold` while `R1 - amountIn` is zero or negative, the module charges the minimum fee instead of the maximum.

## Impact

Because the fee module reads `R1 + L`, a swap that reduces the pool's actual reserve `R1` to near zero is still priced against the larger combined balance. When lending liquidity is large relative to swappable reserves, the module charges the minimum 1-bip fee instead of the maximum 30 bips. The LP loses the difference between those two rates, and the condition is repeatable while trading replenishes `R1`.

In the local model, a $10M pool with 80% of liquidity in lending produced a fee undercharge of roughly 96.65% of the intended fee on a full-reserve swap. At modeled daily frequency the annual LP loss reached seven figures; even a low-frequency pattern of about one event per month exceeded the program's $50,000 High threshold. These figures illustrate the scale of the accounting error and depend on the live pool's lending allocation, reserve split, and volume.

The actor does not mint free money. The avoided fee is value retained by the swapper at the expense of LPs, and acquiring stHYPE inventory is an attacker-side cost. A strategy that simply buys stHYPE back at a 1:1 rate is not profitable once the minimum fee is paid.

## Invariant and prior audit context

The intended fee formula is:

```text
fee = F(max(R1 - amountIn, 0))
```

The contract implements:

```text
fee = F(max(R1 + L - amountIn, 0))
```

For any `L > 0`, a swap that drains `R1` makes the correct post-swap reserve `max(R1 - amountIn, 0) = 0` while the contract computes `R1 + L - amountIn > 0`. The contract therefore selects a lower fee tier than the correct maximum, and the error grows with `L`.

The closest prior audit item is Zenith March 2025 **M-2**, "Inaccurate `amount1SwapEquivalent` when an instant withdrawal is performed," which references the same `reserve1Total = reserve1 + amountToken1LendingPool()` expression in the older `STEXRatioSwapFeeModule`. M-2 addressed an instant-withdrawal `amount0Total` double-count and was fixed by passing `0` for instant withdrawals. It did not change the normal-swap fee base. The current `StepwiseFeeModule` was added after the March audits (`cbcd594`, August 2025); only formatting changed in `c441852`.

The two issues are therefore distinct: M-2 was an instant-withdrawal accounting bug in a predecessor module, while this issue affects the normal-swap fee base by including lending liquidity that the swap cannot reach.

## Limits

The PoC used local mocks and test-ETH, not a mainnet fork. The finding depends on the fee curve using `reserve1 + amountToken1LendingPool()` and on swap pricing not having access to the lending position; neither condition changed at commit `27b5c74`. The CWE mapping is CWE-682 (Incorrect Calculation), with CWE-840 (Business Logic Errors) as the broader class; the indicative CVSS 3.1 score is 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`), which captures the fee-accounting integrity impact but not the dollar loss described above.
