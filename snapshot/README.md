# Snapshot: webhook secret derived from a truncated salt

**Severity:** Medium
**Target:** [snapshot-labs/snapshot-webhook](https://github.com/snapshot-labs/snapshot-webhook)
**Status:** fixed and merged on 31 August 2026 in [PR #302](https://github.com/snapshot-labs/snapshot-webhook/pull/302), reported with convolutionary

`sendEvent` derived the secret in the request body from `parseInt(SERVICE_EVENTS_SALT)`, while the `Authentication` header hashed the raw string. `parseInt` stops at the first non-digit, so any salt with a letter in it collapsed to a shorter, more guessable value, and body and header matched only by coincidence.

```ts
const serviceEventsSalt = parseInt(process.env.SERVICE_EVENTS_SALT || '12345');
event.token = sha256(`${to}${serviceEventsSalt}`);
const headerSecret = sha256(`${to}${process.env.SERVICE_EVENTS_SALT}`);
```

The fix computes the secret once, as a string, and uses it for the body and the header.
