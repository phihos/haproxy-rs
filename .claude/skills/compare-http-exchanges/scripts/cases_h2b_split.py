"""The cases of cases_h2b.py with what the server sends after its SETTINGS split at every byte:
`h2backend.py cases_h2b_split.py`. Bodies above a few hundred bytes are left out: they take seconds."""
import cases_h2b
from h2backend import *


def split(step):
    if callable(step):
        return ("split", step) if len(step([1, 3, 5, 7])) < 400 else step
    if isinstance(step, bytes) and len(step) < 400:
        return ("split", lambda sids, step=step: step)
    return step


CASES = [dict(case, serve=[[split(step) for step in script] for script in case.get("serve", [OK])], unordered=True)
         for case in cases_h2b.CASES]
