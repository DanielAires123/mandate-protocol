# Formal Verification — Mandate Protocol Delegation & Revocation (TLA+)

This directory contains a finite-state [TLA+](https://lamport.azurewebsites.net/tla/tla.html) specification of the **Mandate Protocol** authorization state machine and its TLC model-checking configurations.

## Files

| File | Purpose |
|---|---|
| `MandateDelegation.tla` | TLA+ specification of root mandate issuance, attenuated sub-delegation, cumulative chain spending, cascading kill-switch revocation, discrete time expiry, and single-use step-up challenges. |
| `MandateDelegation.cfg` | Production protocol configuration (`EnforceAttenuation = TRUE`) verifying all 5 safety invariants exhaustively. |
| `MandateDelegationBroken.cfg` | Deliberately weakened configuration (`EnforceAttenuation = FALSE`) demonstrating that TLC catches privilege escalation violations. |

## Statechart

```mermaid
stateDiagram-v2
    direction LR

    state "Mandate Lifecycle" as Mandate {
        [*] --> RootIssued: Issue root mandate (budget, scopes, exp)
        RootIssued --> Active: Active within [0..exp]
        Active --> Active: ExecuteAction (amt <= remaining across all ancestors)
        Active --> SubDelegated: Delegate(p -> c) [budget_c <= budget_p, scopes_c <= scopes_p, exp_c <= exp_p]
        SubDelegated --> SubDelegated: ExecuteAction (debit node + every ancestor)
        SubDelegated --> SubDelegated: Delegate deeper
        Active --> Expired: Tick (time > exp)
        SubDelegated --> Expired: Tick (time > exp)
        Active --> Revoked: Revoke(node)
        SubDelegated --> Revoked: Revoke(node or any ancestor)
        Revoked --> [*]: Permanently dead (cascading kill-switch)
        Expired --> [*]
    }

    state "Step-Up Challenge Lifecycle" as StepUp {
        [*] --> Unused
        Unused --> Issued: IssueStepUp(ch)
        Issued --> Consumed: ConsumeStepUp(ch) [single-use]
        Consumed --> [*]: Replay permanently rejected
    }
```

## Checked Safety Invariants

1. **`TypeOK`** — Every state variable remains within its well-typed domain.
2. **`AttenuationInvariant`** — For every delegated sub-mandate `c` with parent `p`, `budget[c] <= budget[p]`, `scopes[c] \subseteq scopes[p]`, and `exp[c] <= exp[p]`. A child mandate can never exceed its parent's authority.
3. **`BudgetConservation`** — Cumulative spend on the root mandate never exceeds `budget[Root]`, every issued node satisfies `spent[n] <= budget[n]`, and every child's spend is accounted for in its parent (`spent[c] <= spent[parent[c]]`).
4. **`NoActionAfterRevocation`** — Once any node is revoked, no action by that node or any of its descendants is ever accepted (`~acceptedWhileRevoked`).
5. **`StepUpSingleUse`** — Every single-use step-up challenge `ch` is consumed at most once (`challengeUses[ch] <= 1`), and once consumed stays in `"consumed"`.

## How to Run TLC

Requires Java (OpenJDK 17+ / 21+) and `tla2tools.jar` from the official [TLA+ releases](https://github.com/tlaplus/tlaplus/releases):

```bash
# 1. Verify the sound protocol specification (expected: 0 errors)
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC \
  -workers auto -config MandateDelegation.cfg MandateDelegation.tla

# 2. Verify the broken-attenuation variant catches escalation (expected: AttenuationInvariant violated)
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC \
  -workers 1 -config MandateDelegationBroken.cfg MandateDelegation.tla
```

## Recorded TLC Verification Results

Verified with **TLC2 Version 2026.12.27.014309 (rev: 52a6ba2)** on **OpenJDK 21.0.13.1 (Linux x86_64)** using:
`Root = "root"`, `SubNodes = {"s1", "s2"}`, `AllScopes = {"pay", "read"}`, `MaxBudget = 3`, `MaxTime = 2`, `Challenges = {"ch1"}`.

### 1. Sound Protocol Specification (`MandateDelegation.cfg`, `EnforceAttenuation = TRUE`)

```text
Model checking completed. No error has been found.
  Estimates of the probability that TLC did not check all reachable states
  because two distinct states had the same fingerprint:
  calculated (optimistic):  val = 8.4E-8
  based on the actual fingerprints:  val = 1.2E-8
3163993 states generated, 605304 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 13.
The average outdegree of the complete state graph is 1 (minimum is 0, the maximum 31 and the 95th percentile is 3).
Finished in 08s
```

All 5 invariants (`TypeOK`, `AttenuationInvariant`, `BudgetConservation`, `NoActionAfterRevocation`, `StepUpSingleUse`) hold across all **605,304 distinct reachable states**.

### 2. Deliberately Broken Variant (`MandateDelegationBroken.cfg`, `EnforceAttenuation = FALSE`)

Disabling attenuation checks causes TLC to immediately produce a 3-state counterexample where `s1` (budget `1`) delegates to `s2` with escalated budget `2`:

```text
Error: Invariant AttenuationInvariant is violated.
Error: The behavior up to this point is:
State 1: <Initial predicate>
  issued = {"root"}, budget = [root |-> 3, s1 |-> 0, s2 |-> 0]
State 2: <Delegate("root","s1",1,{"pay"},1)>
  issued = {"root", "s1"}, parent[s1] = "root", budget[s1] = 1
State 3: <Delegate("s1","s2",2,{"pay"},1)>
  issued = {"root", "s1", "s2"}, parent[s2] = "s1", budget[s2] = 2  (exceeds parent budget 1!)

51 states generated, 47 distinct states found, 44 states left on queue.
The depth of the complete state graph search is 3.
Finished in 00s
```

## Abstraction Boundaries

This model verifies the protocol's state-transition logic over finite abstract domains (integer budget units, bounded delegation graph, discrete time). Cryptographic primitives (ES256, Ed25519, WebAuthn P-256, SHA-256 hash chaining, HMAC-SHA256 webhooks), canonical JSON encoding, and fixed-point decimal parsing are verified separately by the [spec test vectors](../test-vectors/) and the deterministic property-based fuzz suite in `packages/sdk-ts/test/fuzz-*.test.ts`.
