# Superfluid: GDAv1 pays out the liquidation of a flow that never existed

**Severity:** Critical under Superfluid's matrix (I filed it as High; see below)
**Outcome:** fixed, **400,000 SUP bounty** awarded by the Superfluid Security Council
**Fix:** `GDA_FLOW_DOES_NOT_EXIST` guard in [`GeneralDistributionAgreementV1.sol`](https://github.com/superfluid-org/protocol-monorepo/blob/dev/packages/ethereum-contracts/contracts/agreements/gdav1/GeneralDistributionAgreementV1.sol) (`distributeFlow`, liquidation branch)

## TL;DR

Calling `distributeFlow(token, from, pool, 0)` on an account that is in deficit makes the GDA liquidate a distribution flow that was never created. The protocol's reward account pays the bailout. The account's real draining flow is never closed, so the account goes critical again and the call can be repeated. Once the reward account is negative, every new bailout is an unbacked Super Token mint, and the attacker's recipient downgrades it into real underlying taken from the other holders. The bug was live on Base. I drained a real 28,287 DEGENx reward bond on a fork of the deployed bytecode.

## Context

Superfluid has two flow agreements: the CFA (one-to-one streams) and the GDA (one-to-many distribution through pools). Both settle liquidations through the same machinery, `_makeLiquidationPayouts` → `SuperfluidToken.makeLiquidationPayoutsV2`. The invariant written in the docs: a liquidation closes an **existing** flow, and that flow's buffer pays the liquidator. The reward account only covers a real, insolvent flow.

## Discovery

Two agreements share the same payout path, so their entry conditions must match. I compared the CFA liquidation path (`_deleteFlow`) with the GDA one (`distributeFlow` with `requestedFlowRate == 0` and `from != msgSender`) line by line.

The CFA checks two things before paying: that the flow exists (`if (!exist) revert CFA_FLOW_DOES_NOT_EXIST();`, line 511) and that the account is critical (line 522). The GDA keeps the second check but not the first. Nothing in the GDA checks existence: no `FLOW_DOES_NOT_EXIST`, no test on `oldFlowRate`, no test on the buffer.

Before reporting, I checked the public audits. PeckShield (2021) and Halborn (2022) predate GDAv1. Trail of Bits (December 2023) did cover the GDA and its liquidation flow, but this case is not among its findings.

## Root cause

```solidity
// GeneralDistributionAgreementV1.sol — distributeFlow, liquidation case (vulnerable version, L572-590)
(int256 availableBalance,,) = token.realtimeBalanceOf(from, flowVars.currentContext.timestamp);
...
if (availableBalance < 0) {
    _makeLiquidationPayouts(liquidationData);   // no check that a flow exists
} else {
    revert GDA_NON_CRITICAL_SENDER();
}
```

On a phantom flow, `signedSingleDeposit` and `signedTotalGDADeposit` are both 0. Nothing reverts on a zero deposit: `isPatricianPeriod` short-circuits. Execution goes into the bailout with `rewardAmount = 0` and `targetAccountBalanceDelta = |availableBalance|`:

```solidity
// SuperfluidToken.makeLiquidationPayoutsV2
_sharedSettledBalances[rewardAccount] -= (rewardAmount + targetAccountBalanceDelta); // no floor
_sharedSettledBalances[targetAccount] += targetAccountBalanceDelta;
```

## Attack path

1. The attacker controls an account A that streams toward an account B it also controls. A becomes critical.
2. Call `distributeFlow(token, A, pool, 0)` on a GDA flow that was never created. The reward account is debited by `|availableBalance|` and A is topped back up to zero.
3. A's real flow keeps running, so A becomes critical again. Back to step 2.
4. Once the reward account is negative, each bailout creates Super Tokens that nothing backs. B calls `downgrade()`, which only checks B's own balance, and withdraws real underlying.

No privilege is needed. The attack works with a pool the attacker created with `distributionFromAnyAddress = false`, and with no particular role.

## Proof of concept

Foundry, at commit `414109689d9041a8b6900b67b947f3f203c1da5d`, on a Base fork against the deployed GDAv1 (`0xfE6c87BE05feDB2059d2EC41bA0A09826C9FD7aa`, Host `0x4C073B3baB6d8826b8C5b229f3cfdC1eC6E47E74`).

```bash
forge test --match-path test/foundry/GdaPhantomLiquidation.t.sol --via-ir -vv --fork-url <BASE_RPC>
```

Real token (DEGENx), real reward bond:

```
reward bond:        28,287 DEGENx  ->  -2,512 DEGENx   (bond drained, then unbacked mint)
attacker committed: 16,000 DEGEN
attacker extracted: 46,800 DEGEN
attacker NET:       +30,800 DEGEN
```

Two more tests in the same file:
- On the live TOGA reward account, a phantom bailout takes it from `0` to `-7.42e18`.
- In the opposite case, a liquidator acts first, the bailout never fires, and the attacker loses `10.9e18`.

## Severity

Under Superfluid's matrix, this is **Critical**: permissionless, reproducible on deployed bytecode, and it causes a loss of user funds (an unbacked mint). Their High tier covers funds that are *temporarily stuck*, which is not the case here.

I filed it as **High** on purpose, and gave my numbers:
- **Gain in the run above:** about 300 USD, of which about 90% is the bonded liquidator's own stake. Only about 25 USD was socialized onto other holders.
- **The mechanism has no cap:** `makeLiquidationPayoutsV2` has no floor, so the ceiling is the token's TVL. What limits the attack is time. Every cycle needs a window in which nobody liquidates account A.
- **Tokens actually exposed:** I surveyed the 111 Super Tokens on Base. The tokens with a funded reward bond are exactly the ones that have an active liquidator.
- **No atomic shortcut:** every way to make an account critical in a single transaction reverts on the deposit solvency check. To accrue a prize P within one liquidation period, you have to lock a buffer of at least P yourself.

The Security Council's decision: **400,000 SUP**.

## Fix

The fix restores the guard that the CFA already had:

```solidity
if (availableBalance < 0) {
    // only liquidate if a GDA flow actually exists
    if (FlowRate.unwrap(flowVars.oldFlowRate) <= 0) {
        revert GDA_FLOW_DOES_NOT_EXIST();
    }
    _makeLiquidationPayouts(liquidationData);
}
```

## Timeline

| Date | Event |
|---|---|
| [TO FILL] 2026-08 | Bug found, PoC on a Base fork |
| [TO FILL] | Report sent to the Superfluid team (Discord ticket-0837) |
| 2026-09-07 | Review completed by the Security Council, 400,000 SUP bounty |
| [TO FILL] | Fix deployed (GDA guard) |

## Lessons

- When two modules share the same payout or settlement path, compare their entry conditions line by line. A guard present in one and missing from the other is a finding before you even read the rest.
- An account with no floor (`rewardAccount -= …` with no lower bound) turns a small bug into an unbounded one. Look for every write to it.
- Write down the limits of your own finding, in numbers. That is what makes a severity claim credible.
