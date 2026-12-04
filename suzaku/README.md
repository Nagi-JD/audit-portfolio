# Suzaku: operator stake inflation within one epoch

**Target:** [suzaku-core](https://github.com/suzaku-network/suzaku-core), the Avalanche L1 restaking middleware
**Severity:** Critical (confirmed by the maintainers)
**Status:** fixed in [PR #251](https://github.com/suzaku-network/suzaku-core/pull/251) (v1.1.0, merged 2026-06-15)
**Public record:** [issue #250](https://github.com/suzaku-network/suzaku-core/issues/250)

## TL;DR

The weight-update path writes a validator's new stake into the next epoch's cache, but the check that limits an operator reads only the current epoch's cache. Within one epoch, an operator can keep raising validator weights past the collateral it actually holds.

## Context

The middleware tracks each operator's collateral and how much of it is already backing validators. `_getOperatorAvailableStake` is the only thing stopping an operator from giving its validators more weight on the P-chain than its collateral covers:

```
available = totalStake - lockedStake - usedStake
```


## Discovery

[TO FILL: how you found it, in your own words. What drew you to this path, what you checked first, which leads went nowhere.]

## Root cause

| Function | Writes | Reads |
|---|---|---|
| `completeValidatorWeightUpdate` | `nodeStakeCache[currentEpoch + 1][vid]`, and releases `operatorLockedStake` | — |
| `getOperatorUsedStakeCached` | — | `nodeStakeCache[currentEpoch][vid]` only |
| `_updateGlobalNodeStakeOncePerEpoch` | moves the next-epoch caches forward at an epoch change only | — |

Once an update completes mid-epoch, the lock is released, but the current-epoch cache still shows the old, lower stake. `usedStake` is therefore too low, and the operator appears to have stake it has already committed.

[TO FILL: commit hash and file:line on the vulnerable version, e.g. `src/.../Middleware.sol:680` and `:1227`.]

## Exploit

Take an operator with `totalStake = 300` and two validators at 50 each. Within one epoch:

1. Raise validator A to 250. The check allows it (available = 300 - 0 - 100 = 200 ≥ 200), and it completes.
2. The current-epoch cache still shows A at 50. Raise validator B to 250. The check sees the same 200 available and allows it.
3. On the P-chain, A + B = 500 of weight backed by 300 of collateral. Repeating the cycle pushes the total higher still.

[TO FILL: the PoC command and its real output, e.g. `forge test --match-test test_intraEpochInflation -vv`, the lines showing the weight after each step.]

## Severity and impact

The property "used stake ≤ collateral" no longer holds. An operator can obtain validator weight that no collateral backs, so slashing no longer covers that weight. This undermines the security guarantee that restaking sells.

## Fix

PR #251 reads the committed value: for each validator, `getOperatorUsedStakeCached` now calls `_effectiveNodeStakeOrPending`, which returns the next-epoch cache when it is set and the current-epoch cache otherwise. Committed but not yet active increases are counted against available stake, which closes the window inside an epoch.

```diff
-        registeredStake += getEffectiveNodeStake(getCurrentEpoch(), validationID);
+        registeredStake += _effectiveNodeStakeOrPending(currentEpoch, validationID);
```

## Timeline

| Date | Event |
|---|---|
| [TO FILL] | Bug found, local reproduction |
| [TO FILL] | Reported on the Suzaku Discord |
| 2026-04-30 | Maintainers confirm it and open issue #250 |
| 2026-06-15 | Fix merged in PR #251 (v1.1.0) |

## Lessons

Whenever a value is written in a future slot (next epoch, next block, a queue) and read in the present slot, look for the same gap between them. It shows up in epoch caches, but also in queued withdrawals and stake changes that take effect at the next epoch.
