# Concurrent logins: two recorded runs interleaved by timestamp

| Pair | Start of the second run | Sessions | Expected | Reported | As expected | Events in the expected session | Unbound (no correlator) | In a wrong session |
|---|---|---|---|---|---|---|---|---|
| conforming-1 + conforming-2 | 25% | 2 | none | none | yes | 19/20 | 1 | 0 |
| conforming-1 + csrf-1 | 25% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 19/20 | 1 | 0 |
| conforming-1 + conforming-2 | 50% | 2 | none | none | yes | 18/20 | 2 | 0 |
| conforming-1 + csrf-1 | 50% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 18/20 | 2 | 0 |
| conforming-2 + conforming-3 | 25% | 2 | none | none | yes | 18/20 | 2 | 0 |
| conforming-2 + csrf-2 | 25% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 18/20 | 2 | 0 |
| conforming-2 + conforming-3 | 50% | 2 | none | none | yes | 20/20 | 0 | 0 |
| conforming-2 + csrf-2 | 50% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 20/20 | 0 | 0 |
| conforming-3 + conforming-4 | 25% | 2 | none | none | yes | 18/20 | 2 | 0 |
| conforming-3 + csrf-3 | 25% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 18/20 | 2 | 0 |
| conforming-3 + conforming-4 | 50% | 2 | none | none | yes | 19/20 | 1 | 0 |
| conforming-3 + csrf-3 | 50% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 19/20 | 1 | 0 |
| conforming-4 + conforming-5 | 25% | 2 | none | none | yes | 19/20 | 1 | 0 |
| conforming-4 + csrf-4 | 25% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 19/20 | 1 | 0 |
| conforming-4 + conforming-5 | 50% | 2 | none | none | yes | 19/20 | 1 | 0 |
| conforming-4 + csrf-4 | 50% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 19/20 | 1 | 0 |
| conforming-5 + conforming-1 | 25% | 2 | none | none | yes | 20/20 | 0 | 0 |
| conforming-5 + csrf-5 | 25% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 18/20 | 2 | 0 |
| conforming-5 + conforming-1 | 50% | 2 | none | none | yes | 20/20 | 0 | 0 |
| conforming-5 + csrf-5 | 50% | 2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | 19/20 | 1 | 0 |

20 of 20 interleaved captures split into two sessions with exactly the expected deviations; events in the expected session: 377 of 400, unbound (no correlator): 23, in a wrong session: 0.
