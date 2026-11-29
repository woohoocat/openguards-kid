
# OPEN QUESTIONS — clock_guard fix + matching 7e fix

1. **Contract version.** The task says v1.3; the attached CONTRACT_1.md is v1.5, and §7e is
   the rule behind Fix 2. Fix 1 has no contract text, so it follows the task description. Please
   confirm v1.5 is the intended version.
2. **No existing test was adjusted.** All 37 earlier clock tests and all 63 earlier matching tests
   pass unmodified. None encoded the old re-baseline, because every earlier in-tolerance test
   either went forward or looked at a single check.
3. **Base for clock_guard files.** No repo copies of `clock_guard.py` or `test_clock_guard.py` were
   uploaded, so I used my own previous output as the base. If the repo versions differ, the
   replacement will overwrite those differences. `matching.py` and `test_matching.py` were
   taken from your uploads.
4. **Test environment.** pytest, pydantic and `common.models` are unavailable in my sandbox.
   Tests ran under a stand-in runner against a scratch dataclass copy of `common.models`.
   Real model validation was not exercised. Please run `pytest` from the repo root.
5. **Case of rule hashes.** §3 says a rule's sha256 is 64 lowercase hex, which the model
   validates. I lowercase only the supplied hash and do not re-lowercase `rule.sha256`. If an
   unvalidated rule could reach this function with uppercase hex, both the first pass and the
   new skip check would misbehave.
6. **No impostor signal.** A skipped pinned allow rule yields `matched_rule_id = None` and
   `matched_by = "mode_default"`, as the task specifies. A caller cannot tell "unknown app" from
   "impostor of an allowed name". Distinguishing them would need a new field, which rule 3
   forbids. Please say whether the agent needs that signal for logging.
7. **Unspecified: skipped rule plus later block rule.** If a pinned allow rule is skipped and a
   later rule with the same name is a block rule, that block rule matches by name. This follows
   from the task wording ("continue with later name matches") and the 7e rule that block rules
   always match by name.
8. **Fix 1 residual behaviour.** Within tolerance the trusted clock now always advances at least
   by the elapsed monotonic time. A wall clock set ahead by up to the tolerance is still
   accepted as trusted. That only costs the child quota, so I left it.
9. **Line endings.** Your uploaded `matching.py` and `test_matching.py` use CRLF. I output LF. If
   the repo is CRLF, a whole-file replacement may show as a whole-file diff.
10. **SURFACE_1.txt** differs from SURFACE.txt only by the rename `routers/command.py` →
    `commands.py`. It has no `agent.*` entries, so I took the matching signatures from your
    uploaded `matching.py`.
11. **Output format.** Rule 10(b) says "md file format". I deliver a markdown block, not a saved file.
