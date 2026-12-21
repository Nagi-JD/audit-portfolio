# ZKM Ziren: keccak calls of different shards could swap digests

**Severity:** Critical (proof soundness)
**Target:** [ProjectZKM/Ziren](https://github.com/ProjectZKM/Ziren), keccak sponge precompile
**Status:** fixed and merged on 17 December 2026 in [PR #634](https://github.com/ProjectZKM/Ziren/pull/634), credited

## The rule

A keccak call is matched only with its own blocks, in its own shard.

## What broke it

The buses that tie the sponge's block rows and round rows to their call were keyed by the call's clock only. Clocks restart in every shard, so a block of one shard could be matched with a call of another shard at the same clock. Two such calls could swap digests, and the proof still verified.

```rust
// keccak_sponge/air.rs, before the fix: the bus key has the clock, not the shard
vec![
    pid.clone(),
    AB::Expr::from_u32(KECCAK_BUS_ROUND),
    local.clk.into(),
    local.block.into(),
    index,
],
```

## The fix

Both buses now carry `shard`, and the worker rows get a `shard` column. New tests check that a block in a later shard than its call, and two calls of different shards at one clock swapping digests, are both rejected. The verifying keys were regenerated (`vk_root` changed).
