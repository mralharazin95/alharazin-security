# WP-I diff-review fixtures (synthetic, project-owned)

The git repositories of `tests/test_v060_diffreview.py` are built inside each test in a temporary directory from the small text
snippets in that module: introduction of a weakness, a fix, a benign change, the regression of an earlier security fix (a line brought
back and a `git revert`), a symlink change, a partial clone with missing blobs, a route that loses its guard, a workflow, registry and
lockfile change, and a large data file. `copilot-refusal.jsonl` is a saved reviewer event stream whose provider refused the task.
Reviewers are test doubles: `orchestrate.ScriptedAdapter` (marked simulated) and the WP-N fake agent CLI
(`tests/fixtures/v060/harness/fakecli.py`). No real model, network or secret is used; nothing here is a real vulnerability report.
