---------------------------- MODULE GatewayWorkers ----------------------------
EXTENDS Naturals
CONSTANT Workers
VARIABLES file, accepted, prior, cached, busy, choice, stopping
vars == <<file, accepted, prior, cached, busy, choice, stopping>>

Valid == {1, 2}
Bad == 3
Init == /\ file = 1 /\ accepted = 1 /\ prior = 1
        /\ cached = [i \in Workers |-> 0]
        /\ busy = {} /\ choice = 1 /\ stopping = FALSE

Publish == /\ ~stopping /\ file' \in Valid \cup {Bad}
           /\ UNCHANGED <<accepted, prior, cached, busy, choice, stopping>>

\* Read, validate, and copy the accepted bytes under the mutex.
\* A missing or rejected file cannot displace the previous snapshot.
Begin(i) ==
    LET next == IF file \in Valid THEN file ELSE accepted
        selected == next
    IN /\ ~stopping /\ i \notin busy
       /\ prior' = IF file \in Valid THEN file ELSE prior
       /\ accepted' = next /\ choice' = selected
       /\ cached' = [cached EXCEPT ![i] = selected]
       /\ busy' = busy \cup {i}
       /\ UNCHANGED <<file, stopping>>

\* A worker may finish forwarding while another observes a replacement.
Finish(i) == /\ i \in busy /\ busy' = busy \ {i}
             /\ UNCHANGED <<file, accepted, prior, cached, choice, stopping>>
Stop == /\ ~stopping /\ stopping' = TRUE
        /\ UNCHANGED <<file, accepted, prior, cached, busy, choice>>
Next == Publish \/ Stop \/ (\E i \in Workers : Begin(i) \/ Finish(i))
                \/ (stopping /\ busy = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ (\A i \in Workers : WF_vars(Finish(i)))
LastValid == accepted = prior
Consistent == choice = accepted
Drain == stopping ~> (busy = {})
=============================================================================
