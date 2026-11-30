"""Per-event oracle for the separation of sessions, shared by concurrency.py and adversarial_sessions.py.

Every event of a constructed capture carries, in the field "_login", the login it was taken from, and, in the field
"_expect", the group it must be assigned to: the login itself, or a common group when a correct separation must merge
logins (e.g., two logins that share their state). The
checker ignores these fields. Given the assignment of the checker (session number per event, 0 if unbound), an event
is correctly separated if it is in the session of its group (the session of most events of the group, if no other
group shares it), or if it is unbound and carries neither a state nor a code; otherwise it is wrongly separated.
"""


def score(events, assignment):
    groups = {}
    for e, a in zip(events, assignment):
        if a != 0:
            groups.setdefault(e['_expect'], []).append(a)
    # session of each group: the session of most of its events; a group mapped to a session used by another group,
    # or to no session, gets none
    best = {g: max(set(v), key=v.count) for g, v in groups.items()}
    taken = {}
    for g, s in best.items():
        taken.setdefault(s, []).append(g)
    session_of = {g: s for g, s in best.items() if s != 0 and len(taken[s]) == 1}
    # an event is correctly separated if it is in the session of its group, or unbound while carrying no correlator
    # of its own (no state, no code): its session then cannot be determined, and leaving it unbound is not an error
    correct = unbound_ok = wrong = 0
    for e, a in zip(events, assignment):
        md = e.get('metadata', {})
        if a == 0 and 'state' not in md and 'code' not in md: unbound_ok += 1
        elif a != 0 and session_of.get(e['_expect']) == a: correct += 1
        else: wrong += 1
    return dict(events=len(events), correct=correct, unbound=unbound_ok, wrong=wrong)


def tag(run, login, expect=None):
    for e in run:
        e['_login'] = login
        e['_expect'] = login if expect is None else expect
    return run
