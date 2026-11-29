# Frankencoin — Free Mint and Equity Reserve Drain via Short-Lived Position Clones

**Case:** FLAGSHIP 2 · public portfolio  
**Target:** Frankencoin production contracts (ZCHF / FPS)  
**Class:** DeFi business logic — CWE-20 (Improper Input Validation) + CWE-682 (Incorrect Calculation)  
**Disclosure:** PUBLIC PORTFOLIO  
**Status:** rejected as `[Ineligible] Known Issue` (CS-ZCHF2-003); independently derived and proven.

> **Evidence tags.** **[OBSERVED]** marks a claim backed by the facts and artifacts of this
> hunt. **[RECONSTRUCTED]** marks an inference about sequence, motive
> or reasoning. I keep the distinction visible because the value of a smart-contract case study
> is precisely the line between what the chain proves and what the auditor concludes.

---

## Beat 1 — Scope Gate

I scoped the production ZCHF contracts, not a test deployment. [OBSERVED]

The obvious first pass in DeFi is reentrancy: external calls, state updates after transfers,
ERC-777 hooks. I deliberately moved away from that. The protocol's risk surface was not a
single function; it was a **state machine** — positions are cloned, cloned positions are
minted against, they expire, and expired collateral is auctioned while the Equity reserve
absorbs losses. [OBSERVED]

That shift was the decision that mattered: in a system with a reserve, the interesting question
is not "can I call this twice?" but "who pays when the state transition is wrong?"
[RECONSTRUCTED]

## Beat 2 — Tech Map

I mapped four contracts and the token layer that connects them:

- `MintingHubV2` (`0xDe12…`) — cloning, minting and expired-collateral purchase.
- `PositionFactoryV2` — clone factory.
- `PositionV2` — the per-position implementation, including `initialize` and `forceSale`.
- `Frankencoin` (ZCHF) and `Equity` (FPS) — the debt token and the reserve that backs it.

[OBSERVED]

I verified the deployed source against Sourcify with `exact_match` at block **26365460**, so the
code I audited is the code that was live at that block. [OBSERVED]

## Beat 3 — The Drift

The drift sits in `MintingHubV2.clone`. The caller chooses the clone's `expiration`. There is no
minimum, and no relationship to the parent's `challengePeriod`. [OBSERVED]

The second half of the bug is inheritance. The clone inherits the parent's `start` and `cooldown`,
which are already in the past. That means the clone skips the initialization window entirely:
`deny` is impossible because the window is closed (`TooLate`), and `mint` is allowed immediately.
[OBSERVED]

A normal position is protected by time: you can challenge it before it becomes active. A clone
with a past `start` and a caller-chosen `expiration` has no such window. The protection is not
weakened; it is structurally absent. [OBSERVED]

## Beat 4 — The Pivot

I read `PositionV2.initialize` (lines 198–204) expecting a lifetime bound. What I found was a
relative check:

```solidity
_expiration > Position(original).expiration()
```

That is insufficient. It only asks whether the clone expires after its parent. It never asks
whether the clone lives long enough to be challenged. There is no **minimum** lifetime relative
to the `challengePeriod`. [OBSERVED]

The correct invariant is relative time, not absolute time: a clone must remain challengeable for
at least the protocol's challenge window. The code checked the wrong property. [OBSERVED]

## Beat 5 — The Exploit Primitive

The primitive follows directly from that gap:

1. Pick a live, approved parent position.
2. Call `clone` with `expiration = now + 100s`.
3. Mint ZCHF immediately — the inherited `start`/`cooldown` are in the past.
4. Wait `2 * challengePeriod`.
5. Call `buyExpiredCollateral`.

[OBSERVED]

After the wait, `expiredPurchasePrice` has decayed to **0**. The attacker is no longer buying
collateral at a discount; the price is zero. [OBSERVED]

## Beat 6 — The Drain

`buyExpiredCollateral` reaches `PositionV2.forceSale` (lines 437–460). The sequence is the whole
finding:

- the collateral goes to the buyer for free (price 0);
- `zchf.coverLoss` forces the **Equity reserve** to pay the outstanding debt;
- `burnWithoutReserve` marks the debt as repaid.

[OBSERVED]

The attacker keeps the ZCHF minted at the start **and** recovers the collateral. The loss does not
disappear; it is socialized to the Equity reserve and therefore to ZCHF holders. [OBSERVED]

That is why this is Critical rather than "interest avoidance": the protocol pays, not the
attacker. [OBSERVED]

## Beat 7 — The Proof — Mainnet Fork

Local unit tests (`ExpiredCloneFreeMintTest`) were useful for developing the primitive, but they
are dismissible as mocks. I moved the proof to a Foundry mainnet fork at block **26365460**.
[OBSERVED]

Two fork tests carry the case:

- `ForkLiveFreeMintTest` — a live WETH parent (`0x7303…e182`), draining **97,500 ZCHF per cycle**.
- `ForkIlliquidFreeMintTest` — a live REALU parent (`0x76c6…E5c4`), draining **841,500 ZCHF per cycle**.

[OBSERVED]

The REALU result is the one that matters. It is not a synthetic token and not a hypothetical
parent; it is a governance-approved, illiquid collateral in production. [OBSERVED]

## Beat 8 — Refuting CS-ZCHF2-003

The program closed the report as the known issue **CS-ZCHF2-003** ("small challenge time"). I had
to separate the two mechanisms explicitly. [OBSERVED]

CS-ZCHF2-003 assumes unreasonable governance parameters: a parent whose challenge period is
already too short. My PoC does not rely on that. The parent is a normal, live,
governance-approved position with a 1-day or 30-day challenge period, and
`test_conservative30dChallenge_stillWorks` proves the attack still works under the conservative
30-day setting. [OBSERVED]

The flaw is the **clone's arbitrary expiration**, which is not a governance parameter and cannot
be vetoed by governance. Comparing the two is comparing a bad parameter to a missing invariant.
[OBSERVED]

## Beat 9 — The Caveat

I do not claim the attack is equally clean on every collateral.

For liquid collaterals such as WETH, the expired-collateral auction introduces competition: a
bidder can enter and the attacker may only break even. That caveat is real and belongs in the
report. [OBSERVED]

For illiquid approved collaterals such as REALU, there is no competitive bidder to rescue the
position. The zero-price drain is guaranteed, and the Equity reserve absorbs it. [OBSERVED]

Stating the caveat strengthens the finding: it shows the impact was bounded by asset liquidity,
not by the correctness of the mechanism. [OBSERVED]

## Beat 10 — The Wall & The Lesson

The report was rejected as `[Ineligible] Known Issue`. [OBSERVED]

The lesson is not that the finding was wrong. Independently deriving a critical, unmitigated
architectural flaw — and proving it on a mainnet fork against a live parent — demonstrates that
the auditing methodology is aligned with top-tier security practice. [OBSERVED]

In paid pentesting, finding what the team "plans to fix" is exactly the value provided: it
confirms the risk is real, bounds its impact, and gives the engineering team a reproducible
artifact. A bounty platform's dedup decision does not change that. [RECONSTRUCTED]

---

## Mental Models

1. **State-machine inheritance is a trap.** Clones that inherit past `start`/`cooldown` while
   accepting a new, short `expiration` create an immediate, unchallengeable window.
2. **Relative time beats absolute time.** Checking `_expiration > original.expiration()` is
   useless without a minimum bound relative to `challengePeriod`.
3. **The illiquid reality.** Test DeFi logic against illiquid assets. Liquid-asset PoCs get
   dismissed as "arbitrage will fix it"; illiquid-asset PoCs prove systemic reserve drain.
4. **Fork fidelity.** Local unit tests are good; mainnet-fork tests at a specific block, with
   live governance-approved parents, are irrefutable.
5. **"Known issue" is validation, not failure.** Independently deriving a critical flaw that the
   core team also identified proves the methodology is sound.
6. **Reserve math is the final frontier.** Always trace where `coverLoss` goes. If the protocol
   socializes the loss to the Equity reserve, the impact is Critical.

## Refutation Table

| Claim by reviewer | Technical refutation | Evidence pointer |
|---|---|---|
| "This is the known CS-ZCHF2-003 issue." | CS-ZCHF2-003 assumed unreasonable governance parameters. This PoC uses a normal, live, governance-approved parent (1-day or 30-day challenge). The flaw is the clone's arbitrary expiration, which governance cannot veto. | `test_conservative30dChallenge_stillWorks` in `07-PoC-ExpiredCloneFreeMint.sol` |
| "Auction competition prevents this." | True for liquid assets (WETH), but the protocol has multi-million ZCHF capacity in illiquid approved collaterals (REALU). The REALU fork PoC proves the guaranteed zero-price drain. | `test_liveRealuParent_freeMint` in `09-PoC-ForkIlliquidFreeMint.sol` |
| "It's just interest avoidance." | It is a forced, zero-price liquidation that triggers `coverLoss`, directly draining the protocol's Equity reserve and socializing the debt to ZCHF holders. | `PositionV2.forceSale` lines 437–460 |

## Honesty Notes

- **Status:** rejected as "Known Issue" (Ineligible). Treated as a high-value portfolio piece
  demonstrating independent discovery of a critical flaw. [OBSERVED]
- **Limitation:** all PoCs run on a local mainnet fork (block 26365460). No on-chain state was
  modified. [OBSERVED]
- **Attribution:** the differentiation from CS-ZCHF2-003 is based on the explicit parameters used
  in the PoC — a live, approved parent versus a malicious governance parameter. [OBSERVED]
