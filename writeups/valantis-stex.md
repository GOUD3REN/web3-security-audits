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

## Exploit cycle

The cycle is permissionless and can be repeated:

1. The pool has a large lending allocation `L` and a small swappable reserve `R1`.
2. A stHYPE holder sells `R1` stHYPE through `SovereignPool.swap` with `isZeroToOne = true`.
3. `StepwiseFeeModule` reads `R1 + L` and returns the minimum 1-bip fee instead of the maximum 30 bips. The swap drains `R1`.
4. Normal token1 to token0 arbitrage buys the stHYPE back with token1, restoring `R1`.
5. The attacker repeats the cycle.

On every drain, the LP loses the 29-bip difference: 1 bip is paid instead of 30, so 96.65% of the intended fee is waived. The PoC models 10 drains per day with `R1 = 2`, `L = 8`, a 1-to-30-bip curve over thresholds of 1 to 5 test-ETH, and a replenisher that buys 2 stHYPE for 2 WETH at a 1:1 rate. After each cycle, `R1` is restored plus the minimum fee, so the loop can run again.

The required configuration is a pool using `StepwiseFeeModule` where `R1 + L - amountIn > maxThreshold` while `R1 - amountIn <= 0`. The split is set by the owner or keeper (80/20 in the model), and the attacker needs stHYPE inventory.

## Loss model

I quantified the loss from the PoC rather than relying on an estimate. The PoC scales 10 test-ETH of TVL to $10M of pool value (1 test-ETH = $1M), with 80% in lending (`L = 8`) and 20% in the pool (`R1 = 2`).

At 10 full-`R1` drains per day, the measured undercharge is **5,782,073,836,484,746 wei per drain**, or **$5,782 per drain**:

| Period | LP fee-yield loss |
|---|---:|
| Per drain | $5,782 |
| Per day (10 drains) | $57,820 |
| Per month (30 days) | $1,734,600 |
| Per year (365 days) | **$21,104,300** |

At the 1-bip rate, fee revenue is $726,350 per year (7.26% APY on $10M), compared with $21,834,300 per year (218.34% APY) at the correct 30-bip rate. The difference is 211.08% APY in avoided fees.

Ten drains per day is an aggressive assumption (2x TVL per day). The lower-frequency case is more conservative: at $5,782 per drain, 9 drains per year (about one per month) produce $52,038 per year, which already exceeds the program's $50,000 High threshold. One drain per week is about $302,000 per year, and one drain per day is about $2.11M per year.

Gas is not a practical constraint. At roughly 100k gas per drain, 0.0001 ETH per drain, and $3,000 per ETH, the cost is about $0.30 per drain against a $5,782 fee saving.

## Invariant and prior audit context

The intended fee formula is:

```text
fee = F(max(R1 - amountIn, 0))
```

The contract implements:

```text
fee = F(max(R1 + L - amountIn, 0))
```

For `R1 = 2`, `L = 8`, and `amountIn = 2`, the correct post-swap swappable reserve is `max(2 - 2, 0) = 0`, which should charge the maximum 30 bips. The contract computes `2 + 8 - 2 = 8`, still above `maxThreshold = 5`, and charges the minimum 1 bip. The invariant fails for any `L > 0` when a swap drains `R1`, and the error grows with `L`.

The closest prior audit item is Zenith March 2025 **M-2**, "Inaccurate `amount1SwapEquivalent` when an instant withdrawal is performed," which references the same `reserve1Total = reserve1 + amountToken1LendingPool()` expression in the older `STEXRatioSwapFeeModule`. M-2 addressed an instant-withdrawal `amount0Total` double-count and was fixed by passing `0` for instant withdrawals. It did not change the normal-swap fee base. The current `StepwiseFeeModule` was added after the March audits (`cbcd594`, August 2025); only formatting changed in `c441852`.

The two issues are therefore distinct: M-2 was an instant-withdrawal accounting bug in a predecessor module, while this issue affects the normal-swap fee base by including lending liquidity that the swap cannot reach.

## Reproduction and limits

The attacker does not mint free money. They pay the 1-bip minimum fee and take a small absolute loss on each sale; the PoC records an attacker loss of **199,980,001,999,801 wei per drain**. The gain is the 29-bip fee avoided relative to the correct maximum-fee charge, which is the amount LPs lose.

The attacker needs stHYPE inventory, for example from an exiting LP or an existing holder. A loop that buys stHYPE back at 1:1 loses the 1-bip minimum fee and is not profitable.

The per-drain loss formula is `min(R1, amountIn) * (fee_max - fee_min)`, repeatable while `R1` is replenished. The lending allocation and `R1` split are owner/keeper-set, so the real pool's ratio and swap volume determine the absolute loss.

The PoC uses local mocks (`MockStHype`, `MockOverseer`, `MockLendingPool`, `AaveLendingModule`) and test-ETH. It does not use a mainnet fork. The finding would not apply if the fee curve did not use `reserve1 + amountToken1LendingPool()`, or if the swap path could access the lending position before pricing. Neither condition is present at commit `27b5c74`. The CWE mapping is CWE-682 (Incorrect Calculation), with CWE-840 (Business Logic Errors) as the broader class; the indicative CVSS 3.1 score is 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`), which captures the fee-accounting integrity impact but not the dollar loss quantified above.
