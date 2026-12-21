# Audit portfolio: Saturn

Write-ups of my findings: smart contracts (EVM, Solana) and the off-chain code around them. Each entry links to something you can check yourself: the fix commit, the public issue, the team's report. Private engagements are only listed with the client's agreement.

GitHub [`Nagi-JD`](https://github.com/Nagi-JD) · Cantina [`@Nagi97K`](https://cantina.xyz/u/Nagi97K) · HackenProof [`saturndotbash`](https://hackenproof.com/hackers/saturndotbash)

## Case studies

| Protocol | Finding | Severity | Outcome |
|---|---|---|---|
| [Superfluid](./superfluid) | GDAv1 liquidates a distribution flow that was never created, which drains the reward account and mints unbacked Super Tokens | Critical | fixed, 400,000 SUP bounty |
| [ZKM Ziren](./ziren) | Keccak calls of different shards could swap digests in a valid proof | Critical | fixed in [PR #634](https://github.com/ProjectZKM/Ziren/pull/634), credited |
| [Suzaku](./suzaku) | Operator inflates validator weight past its collateral within one epoch | Critical | fixed in [PR #251](https://github.com/suzaku-network/suzaku-core/pull/251) |

## Other disclosed findings

| Protocol | Finding | Severity | Outcome | Write-up |
|---|---|---|---|---|
| Hyperbridge | Handler storage poisoned by an unprivileged account | High | fixed | [read](./hyperbridge) |
| ThunderPick | Application-layer flaw (web) | High | fixed, bounty paid | [read](./thunderpick) |
| Snapshot | Webhook secret derived from a truncated salt | Medium | fixed in [PR #302](https://github.com/snapshot-labs/snapshot-webhook/pull/302) | [read](./snapshot) |

## Private audits

| Client | Scope | Document |
|---|---|---|
| Tacit STARFISH 2.0 | Pre-deploy review and monitoring: contracts, generated verifier, proof guest, deployment (December 2026), published by the client | [summary](./tacit-starfish) |
| Tower Exchange | Black box: web, API, RPC, AI transaction services, contract integration (August 2026) | [report and team remediation](./tower-exchange) |
| AladdinDAO f(x) v2 | Contracts (April 2026) | [report](./aladdindao-fx-v2) |

## Method, in one sentence

I write down what must stay true in the protocol, I look for the call that breaks it, and I prove it with a test that fails on the vulnerable commit and passes on the fix.

## Contact

Discord `saturncitizen` · `saturnbashct@proton.me`
