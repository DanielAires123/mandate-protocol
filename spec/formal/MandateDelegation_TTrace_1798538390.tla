---- MODULE MandateDelegation_TTrace_1798538390 ----
EXTENDS Sequences, TLCExt, Toolbox, Naturals, TLC, MandateDelegation

_expression ==
    LET MandateDelegation_TEExpression == INSTANCE MandateDelegation_TEExpression
    IN MandateDelegation_TEExpression!expression
----

_trace ==
    LET MandateDelegation_TETrace == INSTANCE MandateDelegation_TETrace
    IN MandateDelegation_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        parent = ([root |-> "NONE", s1 |-> "root", s2 |-> "s1"])
        /\
        challengeState = ([ch1 |-> "unused"])
        /\
        spent = ([root |-> 0, s1 |-> 0, s2 |-> 0])
        /\
        challengeUses = ([ch1 |-> 0])
        /\
        scopes = ([root |-> {"pay", "read"}, s1 |-> {"pay"}, s2 |-> {"pay"}])
        /\
        time = (0)
        /\
        revoked = ({})
        /\
        exp = ([root |-> 2, s1 |-> 1, s2 |-> 1])
        /\
        issued = ({"root", "s1", "s2"})
        /\
        acceptedWhileRevoked = (FALSE)
        /\
        budget = ([root |-> 3, s1 |-> 1, s2 |-> 2])
    )
----

_init ==
    /\ revoked = _TETrace[1].revoked
    /\ exp = _TETrace[1].exp
    /\ scopes = _TETrace[1].scopes
    /\ acceptedWhileRevoked = _TETrace[1].acceptedWhileRevoked
    /\ spent = _TETrace[1].spent
    /\ budget = _TETrace[1].budget
    /\ parent = _TETrace[1].parent
    /\ time = _TETrace[1].time
    /\ challengeState = _TETrace[1].challengeState
    /\ issued = _TETrace[1].issued
    /\ challengeUses = _TETrace[1].challengeUses
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ revoked  = _TETrace[i].revoked
        /\ revoked' = _TETrace[j].revoked
        /\ exp  = _TETrace[i].exp
        /\ exp' = _TETrace[j].exp
        /\ scopes  = _TETrace[i].scopes
        /\ scopes' = _TETrace[j].scopes
        /\ acceptedWhileRevoked  = _TETrace[i].acceptedWhileRevoked
        /\ acceptedWhileRevoked' = _TETrace[j].acceptedWhileRevoked
        /\ spent  = _TETrace[i].spent
        /\ spent' = _TETrace[j].spent
        /\ budget  = _TETrace[i].budget
        /\ budget' = _TETrace[j].budget
        /\ parent  = _TETrace[i].parent
        /\ parent' = _TETrace[j].parent
        /\ time  = _TETrace[i].time
        /\ time' = _TETrace[j].time
        /\ challengeState  = _TETrace[i].challengeState
        /\ challengeState' = _TETrace[j].challengeState
        /\ issued  = _TETrace[i].issued
        /\ issued' = _TETrace[j].issued
        /\ challengeUses  = _TETrace[i].challengeUses
        /\ challengeUses' = _TETrace[j].challengeUses

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("MandateDelegation_TTrace_1798538390.json", _TETrace)

=============================================================================

 Note that you can extract this module `MandateDelegation_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `MandateDelegation_TEExpression.tla` file takes precedence 
  over the module `MandateDelegation_TEExpression` below).

---- MODULE MandateDelegation_TEExpression ----
EXTENDS Sequences, TLCExt, Toolbox, Naturals, TLC, MandateDelegation

expression == 
    [
        \* To hide variables of the `MandateDelegation` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        revoked |-> revoked
        ,exp |-> exp
        ,scopes |-> scopes
        ,acceptedWhileRevoked |-> acceptedWhileRevoked
        ,spent |-> spent
        ,budget |-> budget
        ,parent |-> parent
        ,time |-> time
        ,challengeState |-> challengeState
        ,issued |-> issued
        ,challengeUses |-> challengeUses
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_revokedUnchanged |-> revoked = revoked'
        
        \* Format the `revoked` variable as Json value.
        \* ,_revokedJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(revoked)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_revokedModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].revoked # _TETrace[s-1].revoked
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE MandateDelegation_TETrace ----
\*EXTENDS IOUtils, TLC, MandateDelegation
\*
\*trace == IODeserialize("MandateDelegation_TTrace_1798538390.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE MandateDelegation_TETrace ----
EXTENDS TLC, MandateDelegation

trace == 
    <<
    ([parent |-> [root |-> "NONE", s1 |-> "NONE", s2 |-> "NONE"],challengeState |-> [ch1 |-> "unused"],spent |-> [root |-> 0, s1 |-> 0, s2 |-> 0],challengeUses |-> [ch1 |-> 0],scopes |-> [root |-> {"pay", "read"}, s1 |-> {}, s2 |-> {}],time |-> 0,revoked |-> {},exp |-> [root |-> 2, s1 |-> 0, s2 |-> 0],issued |-> {"root"},acceptedWhileRevoked |-> FALSE,budget |-> [root |-> 3, s1 |-> 0, s2 |-> 0]]),
    ([parent |-> [root |-> "NONE", s1 |-> "root", s2 |-> "NONE"],challengeState |-> [ch1 |-> "unused"],spent |-> [root |-> 0, s1 |-> 0, s2 |-> 0],challengeUses |-> [ch1 |-> 0],scopes |-> [root |-> {"pay", "read"}, s1 |-> {"pay"}, s2 |-> {}],time |-> 0,revoked |-> {},exp |-> [root |-> 2, s1 |-> 1, s2 |-> 0],issued |-> {"root", "s1"},acceptedWhileRevoked |-> FALSE,budget |-> [root |-> 3, s1 |-> 1, s2 |-> 0]]),
    ([parent |-> [root |-> "NONE", s1 |-> "root", s2 |-> "s1"],challengeState |-> [ch1 |-> "unused"],spent |-> [root |-> 0, s1 |-> 0, s2 |-> 0],challengeUses |-> [ch1 |-> 0],scopes |-> [root |-> {"pay", "read"}, s1 |-> {"pay"}, s2 |-> {"pay"}],time |-> 0,revoked |-> {},exp |-> [root |-> 2, s1 |-> 1, s2 |-> 1],issued |-> {"root", "s1", "s2"},acceptedWhileRevoked |-> FALSE,budget |-> [root |-> 3, s1 |-> 1, s2 |-> 2]])
    >>
----


=============================================================================

---- CONFIG MandateDelegation_TTrace_1798538390 ----
CONSTANTS
    Root = "root"
    SubNodes = { "s1" , "s2" }
    AllScopes = { "pay" , "read" }
    MaxBudget = 3
    MaxTime = 2
    Challenges = { "ch1" }
    EnforceAttenuation = FALSE

INVARIANT
    _inv

CHECK_DEADLOCK
    \* CHECK_DEADLOCK off because of PROPERTY or INVARIANT above.
    FALSE

INIT
    _init

NEXT
    _next

CONSTANT
    _TETrace <- _trace

ALIAS
    _expression
=============================================================================
\* Generated on Tue Dec 29 09:59:51 WET 2026