-------------------------- MODULE MandateDelegation --------------------------
(*
 * Formal TLA+ specification of the Mandate Protocol delegation, budget,
 * cascading revocation, and single-use step-up challenge state machine.
 *
 * Verified invariants:
 *   1. AttenuationInvariant     : No child mandate's authority (budget, scopes,
 *                                 or expiry) ever exceeds its parent's.
 *   2. BudgetConservation       : Cumulative spend across any delegation chain
 *                                 never exceeds the root budget (or any
 *                                 intermediate node's budget).
 *   3. NoActionAfterRevocation  : Once a node is revoked, no action by that
 *                                 node or any of its descendants is ever accepted.
 *   4. StepUpSingleUse          : Single-use step-up challenges can never be
 *                                 consumed more than once.
 *   5. TypeOK                   : All state variables remain within their domains.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Root,               \* Root mandate identifier (e.g. "root")
    SubNodes,           \* Set of sub-mandate identifiers (e.g. {"s1", "s2"})
    AllScopes,          \* Universe of action scopes (e.g. {"pay", "read"})
    MaxBudget,          \* Maximum budget integer units (e.g. 3)
    MaxTime,            \* Maximum discrete clock tick (e.g. 2)
    Challenges,         \* Set of step-up challenge IDs (e.g. {"ch1"})
    EnforceAttenuation  \* TRUE in protocol; FALSE in broken-variant sanity check

Nodes == {Root} \cup SubNodes
NoParent == "NONE"

VARIABLES
    issued,                \* Set of issued mandate node IDs
    parent,                \* [Nodes -> Nodes \cup {NoParent}]
    budget,                \* [Nodes -> 0..MaxBudget]
    spent,                 \* [Nodes -> 0..MaxBudget]
    scopes,                \* [Nodes -> SUBSET AllScopes]
    exp,                   \* [Nodes -> 0..MaxTime]
    revoked,               \* Subset of Nodes explicitly revoked
    time,                  \* Current discrete timestamp in 0..MaxTime
    acceptedWhileRevoked,  \* TRUE iff any action was ever accepted for a revoked node/descendant
    challengeState,        \* [Challenges -> {"unused", "issued", "consumed"}]
    challengeUses          \* [Challenges -> Nat]

vars == <<issued, parent, budget, spent, scopes, exp, revoked, time,
          acceptedWhileRevoked, challengeState, challengeUses>>

\* Reflexive transitive ancestor closure up to bounded depth (|Nodes| <= 4)
ParentOf(n) == IF n \in Nodes THEN parent[n] ELSE NoParent

Ancestors(n) ==
    LET p1 == ParentOf(n)
        p2 == IF p1 \in Nodes THEN ParentOf(p1) ELSE NoParent
        p3 == IF p2 \in Nodes THEN ParentOf(p2) ELSE NoParent
    IN {x \in {n, p1, p2, p3} : x \in Nodes}

IsEffectivelyRevoked(n) ==
    (Ancestors(n) \cap revoked) /= {}

\* Initial state: root mandate issued by human with full budget and scopes
Init ==
    /\ issued = {Root}
    /\ parent = [n \in Nodes |-> NoParent]
    /\ budget = [n \in Nodes |-> IF n = Root THEN MaxBudget ELSE 0]
    /\ spent = [n \in Nodes |-> 0]
    /\ scopes = [n \in Nodes |-> IF n = Root THEN AllScopes ELSE {}]
    /\ exp = [n \in Nodes |-> IF n = Root THEN MaxTime ELSE 0]
    /\ revoked = {}
    /\ time = 0
    /\ acceptedWhileRevoked = FALSE
    /\ challengeState = [c \in Challenges |-> "unused"]
    /\ challengeUses = [c \in Challenges |-> 0]

\* Sub-delegation from an issued, non-revoked, non-expired parent p to an unused sub-node c
Delegate(p, c, childBudget, childScopes, childExp) ==
    /\ p \in issued
    /\ c \in SubNodes \ issued
    /\ ~IsEffectivelyRevoked(p)
    /\ time <= exp[p]
    /\ childBudget \in 1..MaxBudget
    /\ childScopes \in (SUBSET AllScopes) \ {{}}
    /\ childExp \in 1..MaxTime
    /\ (EnforceAttenuation =>
            /\ childBudget <= budget[p]
            /\ childScopes \subseteq scopes[p]
            /\ childExp <= exp[p])
    /\ issued' = issued \cup {c}
    /\ parent' = [parent EXCEPT ![c] = p]
    /\ budget' = [budget EXCEPT ![c] = childBudget]
    /\ scopes' = [scopes EXCEPT ![c] = childScopes]
    /\ exp' = [exp EXCEPT ![c] = childExp]
    /\ UNCHANGED <<spent, revoked, time, acceptedWhileRevoked, challengeState, challengeUses>>

\* Execute a spending action under mandate node m with scope s and amount amt
ExecuteAction(m, amt, s) ==
    /\ m \in issued
    /\ ~IsEffectivelyRevoked(m)
    /\ time <= exp[m]
    /\ s \in scopes[m]
    /\ amt \in 1..MaxBudget
    /\ \A a \in Ancestors(m) : spent[a] + amt <= budget[a]
    /\ spent' = [n \in Nodes |-> IF n \in Ancestors(m) THEN spent[n] + amt ELSE spent[n]]
    /\ acceptedWhileRevoked' = (acceptedWhileRevoked \/ IsEffectivelyRevoked(m))
    /\ UNCHANGED <<issued, parent, budget, scopes, exp, revoked, time, challengeState, challengeUses>>

\* Monotonic kill-switch revocation of any issued mandate node m
Revoke(m) ==
    /\ m \in issued
    /\ m \notin revoked
    /\ revoked' = revoked \cup {m}
    /\ UNCHANGED <<issued, parent, budget, spent, scopes, exp, time,
                   acceptedWhileRevoked, challengeState, challengeUses>>

\* Issue a single-use step-up challenge
IssueStepUp(ch) ==
    /\ ch \in Challenges
    /\ challengeState[ch] = "unused"
    /\ challengeState' = [challengeState EXCEPT ![ch] = "issued"]
    /\ UNCHANGED <<issued, parent, budget, spent, scopes, exp, revoked, time,
                   acceptedWhileRevoked, challengeUses>>

\* Consume a single-use step-up challenge (cannot be reused once consumed)
ConsumeStepUp(ch) ==
    /\ ch \in Challenges
    /\ challengeState[ch] = "issued"
    /\ challengeState' = [challengeState EXCEPT ![ch] = "consumed"]
    /\ challengeUses' = [challengeUses EXCEPT ![ch] = @ + 1]
    /\ UNCHANGED <<issued, parent, budget, spent, scopes, exp, revoked, time,
                   acceptedWhileRevoked>>

\* Advance discrete clock up to MaxTime
Tick ==
    /\ time < MaxTime
    /\ time' = time + 1
    /\ UNCHANGED <<issued, parent, budget, spent, scopes, exp, revoked,
                   acceptedWhileRevoked, challengeState, challengeUses>>

\* Explicit terminal stuttering step so valid end states do not trigger false deadlock
Done ==
    UNCHANGED vars

Next ==
    \/ \E p \in Nodes, c \in SubNodes, b \in 1..MaxBudget, sc \in SUBSET AllScopes, e \in 1..MaxTime :
            Delegate(p, c, b, sc, e)
    \/ \E m \in Nodes, amt \in 1..MaxBudget, s \in AllScopes :
            ExecuteAction(m, amt, s)
    \/ \E m \in Nodes : Revoke(m)
    \/ \E ch \in Challenges : IssueStepUp(ch)
    \/ \E ch \in Challenges : ConsumeStepUp(ch)
    \/ Tick
    \/ Done

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

TypeOK ==
    /\ issued \subseteq Nodes
    /\ Root \in issued
    /\ revoked \subseteq issued
    /\ time \in 0..MaxTime
    /\ acceptedWhileRevoked \in BOOLEAN
    /\ \A n \in Nodes : budget[n] \in 0..MaxBudget /\ spent[n] \in 0..MaxBudget /\ exp[n] \in 0..MaxTime
    /\ \A ch \in Challenges : challengeState[ch] \in {"unused", "issued", "consumed"}

\* (a) No child mandate's authority ever exceeds its parent's
AttenuationInvariant ==
    \A c \in issued \ {Root} :
        LET p == parent[c]
        IN /\ p \in issued
           /\ budget[c] <= budget[p]
           /\ scopes[c] \subseteq scopes[p]
           /\ exp[c] <= exp[p]

\* (b) Total spend across a chain never exceeds the root budget (or any ancestor's budget)
BudgetConservation ==
    /\ spent[Root] <= budget[Root]
    /\ \A n \in issued : spent[n] <= budget[n]
    /\ \A c \in issued \ {Root} : spent[c] <= spent[parent[c]]

\* (c) After revoking a node, no action by it or any descendant is ever accepted
NoActionAfterRevocation ==
    ~acceptedWhileRevoked

\* (d) Single-use step-up challenges can never be reused
StepUpSingleUse ==
    \A ch \in Challenges :
        /\ challengeUses[ch] <= 1
        /\ (challengeUses[ch] = 1 => challengeState[ch] = "consumed")
        /\ (challengeState[ch] = "unused" => challengeUses[ch] = 0)

=============================================================================
