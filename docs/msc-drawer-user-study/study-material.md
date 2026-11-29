# Study material: comprehension questions and training


## Questions (identical wording for all groups, except where noted)

1. Authorization server (URL)
2. Client (URL)
3. Resource server (URL)
4. What is the authorization endpoint?
5. Is the protocol vulnerable due to a missing check of the `redirect_uri` (S1) / `state` (S2) parameter?
6. What is the value of the `redirect_uri` parameter (S1) / of the `state` parameter provided by the client (S2)?
7. Which is the ID of the HTTP message where the tester changed the value of the parameter?
8. Is it a request or a response?
9. S1: what should be the value of `redirect_uri` without the intervention of the tester? S2: which is the new value of `state` set by the tester?

Questions 1–4 are identical for the two systems; questions 5–9 are parallel but specific to each vulnerability.

The accepted answers are in [rubric.md](rubric.md).

## Training (about one hour, before the labs)

An online form, given by members of the research group, that alternated explanations and exercises in this order:

1. OAuth roles and the Authorization Code Grant (RFC 6749).
2. The two vulnerabilities of the study (missing check of `redirect_uri`, missing check of `state`), each with the steps a tester follows to check it (not how to exploit it).
3. ZAP: intercepting traffic with the proxied browser, the Sites and History views, an exercise on a screenshot, and a working example (an OAuth flow with PKCE run through ZAP, two questions on the authorization request).
4. MSC Drawer: reading an MSC and the names of its entities, and a working example on a hosted MSC Drawer instance (two questions on the authorization request).

Tools: ZAP 2.8.0 (the stable release available in October 2019) and the original 2019 MSC Drawer logger.

Participants were told that they would not be graded, that they could not cooperate, and that each lab lasted at most 30 minutes.
