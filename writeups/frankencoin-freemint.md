# Frankencoin: Free Mint and Equity Reserve Drain via Short-Lived Position Clones

**Target:** Frankencoin production contracts (ZCHF and FPS)  
**Class:** DeFi business logic — CWE-20 (Improper Input Validation), CWE-682 (Incorrect Calculation)  
**Severity:** Critical — protocol Equity reserve drain

## Overview

I reviewed the production ZCHF contracts on mainnet, focusing on the position lifecycle rather than a single function. Positions are cloned, cloned positions can be minted against, they expire, and expired collateral is auctioned while the Equity reserve absorbs losses. The interesting question was who pays when that state transition goes wrong.

I verified the deployed source against Sourcify with `exact_match` at block **26365460**, so the code analyzed matches what was live at that block.

The relevant contracts and token layer were:

- `MintingHubV2` (`0xDe12…`) — cloning, minting, and expired-collateral purchase.
- `PositionFactoryV2` — clone factory.
- `PositionV2` — per-position implementation, including `initialize` and `forceSale`.
- `Frankencoin` (ZCHF) and `Equity` (FPS) — the debt token and the reserve that backs it.

## Position lifecycle and cloning

The issue starts in `MintingHubV2.clone`. The caller chooses the clone's `expiration`. There is no minimum lifetime and no relationship to the parent's `challengePeriod`.

The clone also inherits the parent's `start` and `cooldown`, which are already in the past. As a result, the clone skips the initialization window entirely: `deny` is impossible because the window is closed (`TooLate`), and `mint` is allowed immediately.

A normal position is protected by time, because it can be challenged before it becomes active. A clone with a past `start` and a caller-chosen `expiration` has no such window. The protection is structurally absent.

## How short-lived clones bypass the challenge window

I read `PositionV2.initialize` (lines 198–204) expecting a lifetime bound. It only performs a relative check:

```solidity
_expiration > Position(original).expiration()
```

That check asks whether the clone expires after its parent. It never asks whether the clone lives long enough to be challenged, and it does not enforce a minimum lifetime relative to the `challengePeriod`. The missing invariant is relative time: a clone should remain challengeable for at least the protocol's challenge window.

The resulting sequence is:

1. Pick a live, approved parent position.
2. Call `clone` with `expiration = now + 100s`.
3. Mint ZCHF immediately because the inherited `start` and `cooldown` are in the past.
4. Wait `2 * challengePeriod`.
5. Call `buyExpiredCollateral`.

After the wait, `expiredPurchasePrice` has decayed to **0**. The attacker is no longer buying collateral at a discount; the price is zero.

## Reserve drain

`buyExpiredCollateral` reaches `PositionV2.forceSale` (lines 437–460):

- The collateral goes to the buyer for free at price 0.
- `zchf.coverLoss` forces the **Equity reserve** to pay the outstanding debt.
- `burnWithoutReserve` marks the debt as repaid.

The attacker keeps the ZCHF minted at the start and recovers the collateral. The loss is socialized to the Equity reserve and therefore to ZCHF holders. This is why the impact is Critical: the protocol pays the loss, while the attacker keeps the minted ZCHF and the collateral.

## Proof on a mainnet fork

I first built local unit tests (`ExpiredCloneFreeMintTest`) to develop the flow, then moved the proof to a Foundry mainnet fork at block **26365460**.

Two fork tests carry the case:

- `ForkLiveFreeMintTest`: a live WETH parent (`0x7303…e182`), draining **97,500 ZCHF per cycle**.
- `ForkIlliquidFreeMintTest`: a live REALU parent (`0x76c6…E5c4`), draining **841,500 ZCHF per cycle**.

The REALU result is the stronger one because the parent is a governance-approved, illiquid collateral in production, not a synthetic token or hypothetical position.

## Difference from CS-ZCHF2-003

The project previously tracked a challenge-period issue as **CS-ZCHF2-003** ("small challenge time"). That issue assumes governance sets an unreasonably short challenge period for the parent position. My PoC does not rely on that condition. The parent is a normal, live, governance-approved position with a 1-day or 30-day challenge period, and `test_conservative30dChallenge_stillWorks` reproduces the attack with the conservative 30-day setting.

The flaw here is the clone's arbitrary `expiration`, which is chosen by the caller and is not a governance parameter. Comparing the two is comparing a bad parameter with a missing invariant.

## Constraints and limitations

The attack is not equally clean on every collateral. For liquid collaterals such as WETH, the expired-collateral auction introduces competition: another bidder can enter and the attacker may only break even. For illiquid approved collaterals such as REALU, there is no competitive bidder to rescue the position, so the zero-price drain is available and the Equity reserve absorbs the loss.

All PoCs run on a local mainnet fork at block 26365460. No on-chain state was modified.
