"""Gatekeeper 5.2.0-rc2 with the harness of ../msc-drawer-prospective, unchanged. See ../README.md.

This file does not copy the harness: it reads ../../msc-drawer-prospective/evaluation/prospective_eval.py (checked by
SHA-256, the version of commit 2a03c36 that produced the 5.1.0 runs), applies the replacements listed in EDITS (each
must occur exactly once in the source) and runs the result as if it were a file in this folder, so that ROOT, runs/ and
the output files are those of this folder. Nothing else differs.

Usage: python3 evaluation/gatekeeper_rc2_eval.py [--smoke] [--reuse]   (needs Docker, JAVA_HOME, Keycloak 26.4.0 at :8080)
Refuses to run with a jar or reference model other than the frozen ones (frozen/, the jar is not in git).
"""
import hashlib, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, '..', 'msc-drawer-prospective', 'evaluation', 'prospective_eval.py')
SRC_SHA = 'c407bf6d6ce10b8c2d19e8087b8e7cc0be305497b2fd5a26b2c518a81902d85d'
JAR = os.path.join(ROOT, 'frozen', 'msc-logger-2-fcaa97d.jar')
JAR_SHA = 'b188ecdf7171c123fd9c1c10d4a1dbe756be93af0e0e9f70b1aaede490ee07b2'
MODEL = os.path.join(ROOT, 'frozen', 'reference-oidc-code-confidential.json')
MODEL_SHA = 'e0e6b86bb4e4c8dc384cc5ef32c3bf815f9d65e67064c0dfb00b90066543a6e9'
IMAGE = 'quay.io/gogatekeeper/gatekeeper:5.2.0-rc2@sha256:83794d21b7c8a53ac15b4475cb9f3f007980442873ca31201e423fdc7c02c67b'

sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
for path, want in ((SRC, SRC_SHA), (JAR, JAR_SHA), (MODEL, MODEL_SHA)):
    if sha(path) != want:
        raise SystemExit(f'refusing to run: {path} has SHA-256 {sha(path)}, expected {want}')

EDITS = [
    # 1. the frozen MSC Logger / MSC Checker jar of commit fcaa97d (the 5.1.0 runs used the jar built at that commit)
    ("JAR = os.path.join(TOOL, 'msc-logger-2.jar')", f'JAR = {JAR!r}'),
    # 2. the frozen reference model (same SHA-256 as the one the 5.1.0 runs used)
    ("MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')", f'MODEL = {MODEL!r}'),
    # 3. the image of Gatekeeper: 5.2.0-rc2, pinned by digest; all settings of Gatekeeper unchanged
    ("'quay.io/gogatekeeper/gatekeeper:5.1.0'", repr(IMAGE)),
    # 4. Gatekeeper only (the other three applications of the 5.1.0 experiment are not run again)
    ("SCENARIOS = {", "CLIENTS = {'gatekeeper': CLIENTS['gatekeeper']}\nSCENARIOS = {"),
]
src = open(SRC).read()
for old, new in EDITS:
    if src.count(old) != 1:
        raise SystemExit(f'edit does not apply exactly once: {old!r}')
    src = src.replace(old, new)
fake = os.path.join(HERE, 'prospective_eval.py')   # outputs and runs/ resolve to this folder
exec(compile(src, fake, 'exec'), {'__file__': fake, '__name__': '__main__'})
