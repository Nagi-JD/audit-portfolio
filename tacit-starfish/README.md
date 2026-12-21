# Tacit STARFISH 2.0: pre-deploy security review

**Client:** [Tacit](https://github.com/z0r0z/starfish-beta), confidential pool and its proof system
**When:** five reviews, 8 to 17 December 2026, then a check of what was deployed on 19 December
**Result:** nothing that should stop deployment. 2 Low, 18 notes.

The review is published by the Tacit team in its own repository, and the team named JadeWard as the pre-deploy reviewer ([announcement](https://x.com/z0r0zzz/status/2134379113913930128)).

- [Review summary (PDF)](https://github.com/z0r0z/starfish-beta/blob/main/review/jadeward/JadeWard-Tacit-Starfish-Review-Summary.pdf)
- [Full review folder](https://github.com/z0r0z/starfish-beta/tree/main/review/jadeward): report, proofs of concept, missing tests, mutation campaign, every command run

## What was checked

- The contracts, the generated verifier, the proof guest and the deploy script.
- The generated verifier rebuilt and compared file for file: all 44 files identical.
- Each of the 576 public-value bytes flipped once: all 576 proofs rejected.
- A mutation campaign on the core contract (55 mutants).
- After deployment: source, pins and mainnet compared.

Every finding and note ships with its test or script.
