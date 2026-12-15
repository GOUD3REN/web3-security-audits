# Valantis STEX — Systematic LP Yield Theft via Phantom Lending Reserves in StepwiseFeeModule

**Case:** FLAGSHIP 3 · private portfolio  
**Target:** Valantis STEX — Remedy (hunt.r.xyz)  
**Repository:** `https://github.com/ValantisLabs/valantis-stex` @ `27b5c74` (2026-03-26)  
**Class:** DeFi fee logic — CWE-682 (Incorrect Calculation) / CWE-840 (Business Logic Errors)  
**Disclosure:** PRIVATE-PORTFOLIO + NEEDS-HUMAN  
**Status:** submitted to Remedy as High — Unclaimed yield theft; awaiting triage.  
**Indicative CVSS 3.1:** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` = 7.5.

> This narrative documents my investigation process, decisions, and findings. Technical claims are backed by code analysis, PoC execution, and deployment verification where applicable.

---

## Beat 1 — Scope Gate

I started with Valantis STEX on Remedy (`hunt.r.xyz`), auditing the public repository at commit `27b5c74`. The affected asset is `src/swap-fee-modules/StepwiseFeeModule.sol`, in scope, with `src/STEXAMM.sol` and `src/withdrawal-modules/stHYPEWithdrawalModule.sol` as integration context.

I deliberately shifted focus away from reentrancy and oracle manipulation. In an AMM whose token is a yield-bearing staking token, fee logic is where LP yield lives or dies: the fee module decides how much of every swap remains in the pool as LP revenue. A fee-base error is not a rounding curiosity — it is a direct transfer of yield from LPs to swappers. That decision to prioritise fee mechanics over reentrancy/oracle paths felt right to me.

The audit was static and local: no mainnet fork, no real funds, no privileged access. The scope reference is the authorised StepwiseFeeModule / STEXAMM / stHYPEWithdrawalModule surface; the lending module is referenced only as the source of `amountToken1LendingPool()`.

## Beat 2 — Tech Map

I mapped the four contracts that determine the fee and the liquidity it is computed against:

- `StepwiseFeeModule` — prices token0 → token1 swaps from a stepwise fee curve.
- `STEXAMM` — the AMM and LP wrapper; swap quote/settlement and withdrawal access to lending.
- `stHYPEWithdrawalModule` — exposes `amountToken1LendingPool()` and the conversion functions.
- `AaveLendingModule` — holds the supplied token1 position; `assetBalance` is the aToken claim.

The critical state relation is one line in `StepwiseFeeModule.sol:118-128`:

```solidity
uint256 reserve1Total = reserve1 + withdrawalModuleInterface.amountToken1LendingPool();
```

`reserve1Total` is therefore the sum of the pool's actual token1 reserve `R1` and the lending allocation `L` reported by `amountToken1LendingPool()` (`stHYPEWithdrawalModule.sol:308-315`, backed by `AaveLendingModule.assetBalance` at `AaveLendingModule.sol:105-107`).

The fee tier is then chosen from `amount1AfterSwap`, computed from `reserve1Total`, and converted to the pool's fee format at `StepwiseFeeModule.sol:132-152`.

## Beat 3 — The Drift

Here's where it gets interesting: the fee module was pricing against liquidity the swap couldn't actually touch.

A token0 → token1 swap pays out from the pool's actual `reserve1`; `STEXAMM.getLiquidityQuote` returns `convertToToken1(amountInMinusFee)`, and the pool's `_checkLiquidityQuote` checks the pool balance only.

The lending position is not swappable liquidity. `STEXAMM.sol:659-671` accesses it only during withdrawals, and `amountToken1LendingPool()` is the lending module's aToken claim, not cash available to a swap.

So the fee module prices `R1 + L`, but a swap can consume only `R1`. When `L` is large relative to `R1`, the curve believes the post-swap reserve is healthy while the swap is draining the pool's entire swappable token1 balance.

## Beat 4 — The Pivot

I read the code's own comment at `StepwiseFeeModule.sol:125-127`:

```solidity
// Do not revert in the swap fee module for low liquidity.
// amount1AfterSwap is an overestimate, large values should charge the maxFee.
amount1AfterSwap = 0;
```

The comment's intent is that an inaccurate post-swap reserve should err toward the max fee. But the `L` term makes `amount1AfterSwap` an overestimate of swappable liquidity — exactly the opposite of the comment's safety direction. When `R1 + L - amountIn` stays above `maxThreshold` while `R1 - amountIn` is zero or negative, the overestimate causes the module to charge the minimum fee rather than the maximum.

That's the pivot moment. The comment claims the module protects LPs, but the math shows it does the opposite whenever lending is active. I read the author's safety intent there, and the arithmetic contradicts it.

## Beat 5 — The Exploit Primitive

The primitive is a repeatable cycle that requires no privileged role:

1. The pool has a high lending allocation `L` and a low swappable reserve `R1`.
2. An unprivileged stHYPE holder sells `R1` stHYPE via `SovereignPool.swap` with `isZeroToOne = true`.
3. `StepwiseFeeModule` sees `R1 + L` and returns the minimum 1-bip fee instead of the correct maximum 30 bips, and the swap drains `R1`.
4. The normal, fee-free token1 → token0 arbitrage flow buys the stHYPE back with token1, replenishing `R1`.
5. The attacker repeats the cycle.

The LP loses the 29-bip difference on every drain: 1 bip is paid instead of 30, so **96.65% of the intended fee is waived**. The PoC models a 10-drain-per-day loop with `R1 = 2`, `L = 8`, a 1-to-30-bip curve over thresholds 1–5 test-ETH, and a replenisher that buys 2 stHYPE for 2 WETH 1:1. After each cycle `R1` is restored (plus the tiny minimum fee), so the loop can run again.

The prerequisite configuration is precise: the pool uses the current `StepwiseFeeModule` with a curve where `R1 + L - amountIn > maxThreshold` while `R1 - amountIn <= 0`; the split is owner/keeper-set (80/20 in the model), and the attacker must hold stHYPE inventory.

## Beat 6 — Quantification

I quantified the loss rather than asserting it. The PoC scales 10 test-ETH of TVL to $10M of pool value (1 test-ETH = $1M), with 80% in lending (`L = 8`) and 20% in the pool (`R1 = 2`).

At 10 full-`R1` drains per day, the measured undercharge is **5,782,073,836,484,746 wei per drain**, equal to **$5,782 per drain**. That produces:

| Period | LP fee-yield loss |
|---|---:|
| Per drain | $5,782 |
| Per day (10 drains) | $57,820 |
| Per month (30 days) | $1,734,600 |
| Per year (365 days) | **$21,104,300** |

Actual fee revenue at the phantom 1-bip rate is $726,350/year (7.26% APY on $10M) versus $21,834,300/year (218.34% APY) at the correct 30-bip rate — a stolen APY of 211.08%.

The 10-drains-per-day model is aggressive (2× TVL per day). The robust case is the low-frequency threshold: at $5,782 per drain, **9 drains per year (~1/month) exceed the program's $50k High threshold** ($52,038/year). One drain per week is ~$302k/year; one per day is ~$2.11M/year.

Gas is not a constraint: ~100k gas per drain at 0.0001 ETH/drain and $3,000/ETH is ~$0.30 per drain against a $5,782 fee saving.

## Beat 7 — Invariant Violation

The intended invariant is:

```text
fee = F(max(R1 - amountIn, 0))
```

where `F` maps post-swap swappable reserve to fee tier. The code implements:

```text
fee = F(max(R1 + L - amountIn, 0))
```

For `R1 = 2`, `L = 8`, `amountIn = 2`: the correct post-swap swappable reserve is `max(2 - 2, 0) = 0`, which must charge the maximum 30 bips. The code sees `2 + 8 - 2 = 8`, still above `maxThreshold = 5`, and charges the minimum 1 bip.

The invariant is therefore violated for any `L > 0` and a swap that drains `R1`; the size of the error scales with `L`.

## Beat 8 — Refuting Zenith M-2

The closest prior audit item is Zenith March 2025 **M-2**, “Inaccurate `amount1SwapEquivalent` when an instant withdrawal is performed,” which quotes the same `reserve1Total = reserve1 + amountToken1LendingPool()` expression in the old `STEXRatioSwapFeeModule`.

M-2 addressed a different mechanism: an instant-withdrawal `amount0Total` double-count, remediated by passing `0` for instant withdrawals. It did not address the normal-swap fee base.

The current `StepwiseFeeModule` was added after the March audits (`cbcd594`, Aug 2025); only formatting changed in `c441852`. The normal-swap `reserve1Total` calculation was never fixed.

So the delta is explicit: M-2 was an instant-withdrawal accounting bug in a predecessor module; this finding is the normal-swap fee base including lending liquidity the swap cannot access. I read the overlap as partial rather than identical.

## Beat 9 — The Caveat

The attack does not mint free money. The attacker pays the 1-bip minimum fee and takes a small absolute loss on each sale (the PoC records an attacker absolute loss of **199,980,001,999,801 wei per drain**). The “profit” is the 29-bip fee avoided relative to the correct max-fee charge, and the LPs lose exactly that yield.

The bot needs stHYPE inventory — for example an exiting LP or an inventory holder. A pure loop that buys stHYPE back at 1:1 loses the 1-bip minimum fee and is not profitable.

The lending allocation and `R1` split are owner/keeper-set; the real pool's ratio and swap volume determine the absolute loss. The per-drain formula is `min(R1, ...) × (fee_max − fee_min)`, repeatable as `R1` is replenished.

Stating these constraints strengthens the finding: the impact is bounded by inventory and configuration, not by the correctness of the fee calculation.

## Beat 10 — The Submission

The report was submitted to Remedy (`hunt.r.xyz`) as **High — Unclaimed yield theft**.

The finding maps to CWE-682 (Incorrect Calculation), with CWE-840 (Business Logic Errors) as the broader class. The program's severity rubric is authoritative for a financial/yield finding; the indicative CVSS 3.1 score of 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`) encodes the fee-accounting integrity impact, while the financial magnitude is quantified separately: $21,104,300/year at model parameters and 9 drains/year to exceed the $50k High threshold.

Status is submitted, awaiting triage.

---

## Mental Models

1. **Fee Base Must Match Accessible Liquidity.** If a swap cannot use lending reserves, the fee curve must not price them. `reserve1Total = reserve1 + amountToken1LendingPool()` prices phantom liquidity and inverts the LP-protection direction.
2. **LP Yield Is Real Yield.** Fee undercharge is unclaimed-yield theft, not optimisation. The pool retains the LP portion as token0 and STEXAMM prices LP shares from `pool.getReserves()`; undercharging reduces every LP's claim.
3. **Systematic Beats One-Off.** Repeatable, permissionless, collective impact elevates severity. The cycle is gas-cheap, restores `R1` through normal arbitrage, and can run continuously; even 9 drains/year exceeds the $50k High threshold.
4. **Quantify Before Claiming.** A fee bug without a loss model is an opinion. I modelled $10M TVL, 80% lending and 10 drains/day to get $21.1M/year, then stated the robust case: 9 drains/year at $5,782 per drain.
5. **Anticipate Objections.** The “attacker pays the min fee” argument is irrelevant to LP loss. The metric is the LPs' avoided fee yield, not the attacker's absolute P&L.
6. **Dedup Requires Delta Analysis.** Zenith M-2 addressed instant-withdrawal `amount0Total` double-counting in the old module; it did not touch the normal-swap fee base in `StepwiseFeeModule`.
7. **Comments Are Claims; Arithmetic Is Evidence.** A comment saying an overestimate “should charge the maxFee” is not a guarantee. Trace which quantity is overestimated and which direction the fee curve moves.

## Refutation Table

| Claim by Reviewer | Technical Refutation | Evidence Pointer |
|---|---|---|
| "Fee yield is not real yield; it is a fee optimization issue" | Fee is real token0 value retained in pool; LP share price is priced from `pool.getReserves()`. Undercharge reduces the LP claim. | `SovereignPool.sol:1091-1121`, `STEXAMM.sol:505-514` |
| "The attacker doesn't profit in absolute terms (pays 1-bip minimum)" | The metric is LP loss, not attacker P&L. The 29-bip deviation is stolen yield. | PoC: undercharge/drain = `5782073836484746` wei |
| "This is a design choice/economic parameter, not a bug" | The code's own comment says "`amount1AfterSwap` is an overestimate, large values should charge the maxFee". The `L` term makes it an overestimate of swappable liquidity. | `StepwiseFeeModule.sol:125-127` |
| "Zenith M-2 already covered the `R1+L` fee base" | M-2 addressed instant-withdrawal `amount0Total` double-count; the fix passed `0` for instant withdrawals. Normal-swap `reserve1Total` was untouched. | Zenith March 2025 M-2 remediation |
| "The attacker needs stHYPE inventory, so it is not easily exploitable" | Inventory is attacker-side cost, not impact mitigation. LPs lose fee yield regardless of who sells. The attack is permissionless. | `SovereignPool.swap` has no role check |

## Honesty Notes

- **Status:** submitted to Remedy (`hunt.r.xyz`), awaiting triage.
- **Limitation:** the PoC uses local mocks (`MockStHype`, `MockOverseer`, `MockLendingPool`, `AaveLendingModule`) with test-ETH; no mainnet interaction and no fork. The attacker needs stHYPE inventory (e.g., an exiting LP or an inventory holder).
- **Severity framing:** the program's severity rubric is authoritative for a financial/yield finding. Indicative CVSS 3.1 is 7.5 and does not encode the quantified dollar loss.
- **Attribution:** 10 drains/day is an aggressive model (2× TVL/day); the robust case is the low-frequency threshold of 9 drains/year (~1/month) exceeding $50k.
- **What would falsify this case:** a fee curve that does not use `reserve1 + amountToken1LendingPool()`, or a swap path that can actually access the lending position before pricing. Neither is present at commit `27b5c74`.

---
**GOUD3REN**  
Offensive Security Engineer | CI/CD & Web3 Specialist  
github.com/GOUD3REN
