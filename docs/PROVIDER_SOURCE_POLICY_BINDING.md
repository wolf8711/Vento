# Provider source and document policy binding

Android sing-box follow-up to 2117. A deduplicated endpoint is not a provider
publication identity. Previously the runtime resolver preferred the latest
updated subscription among any subscriptions containing the endpoint, even if a
different subscription or AUTO row was selected. A subscription without a policy
did not participate in this choice.

- Manual starts capture the selected subscription key; AUTO passes the candidate
  key and expected endpoint identity explicitly. Service status publishes the
  active key, rollback and reconnect preserve their respective source keys, and
  same-endpoint/different-source selection counts as a guarded route transition.
- No source override is inferred from most-recent refresh. An explicit source
  with no policy is authoritative. Missing membership and conflicting unscoped
  policy fail closed. No URL/credential is added to diagnostics.
- New mixed JSON imports bind each profile to its document's policy. The legacy
  merged representation remains for storage/diagnostic compatibility, but is
  never used by runtime when the per-document map exists. Duplicate identity
  with conflicting document rules fails closed rather than silently merging or
  selecting one. Existing cached mixed JSON needs a subscription refresh.
- The headless AUTO shortlist skips policy-bearing candidates, because only
  the native full TUN test proves actual imported routing. The source/DNS/
  native socket witness gates from 2117 are unchanged. This does not claim
  native support for every selector/balancer or complex DIRECT-policy proof.
- Unverified manual TUN state remains distinct from verified internet.

Tests: source selection including null/ambiguity, policy table deduplication,
actual independent JSON import/endpoint binding. Real paid-provider and LTE
tests are separate from synthetic fixtures. No release or merge until CI.
