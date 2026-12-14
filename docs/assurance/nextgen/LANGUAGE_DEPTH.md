# Language depth (verification cycle): what each language actually gets

"The model can read it" is not support. Levels per language, from the code (`unitreview.LANG_LEVELS`, published in every plan's
inventory as `language_levels`) and from evidence. No language has verified detection quality (no category meets 0.95).

| Language | structural | lexical | scanner | model-semantic | framework defaults | verified benchmark | Evidence |
|---|---|---|---|---|---|---|---|
| Python | AST entry points, data flow, business-logic invariants, lifecycle by AST names | - | Bandit, Semgrep (if installed) | unit reviewers on architecture-derived units (run1, acceptance) | Django, Flask, FastAPI | no | run1 + acceptance (orchestrator fixtures) |
| JavaScript / TypeScript | - | source/sink co-occurrence (lang/js), lifecycle by function names | Semgrep | file-unit reviewers | Express, NestJS, Next.js | no | earlier lexical tests |
| C# | - | lifecycle/parser patterns by name | Semgrep (rules permitting) | file-unit reviewers: lang1 found the planted SQLi, not the parameterised negative | ASP.NET Core | no | acceptance/orchestrator/lang1 |
| Ruby | - | parser patterns | Semgrep | lang1: planted interpolated `where` found; hash-condition negative not reported | Rails | no | lang1 |
| Rust | - | lifecycle names (`pub fn`) | Semgrep | lang1: `sh -c` with argv found; constant argv negative not reported | - | no | lang1 |
| C | - | - | Semgrep | lang1: strcpy overflow found (CWE-121); snprintf negative not reported | - | no | lang1 |
| Kotlin | - | parser patterns | Semgrep | lang1: Runtime.exec string reported as CWE-88 (more precise than the fixture label CWE-78) | Spring Boot | no | lang1 |
| Swift | - | - | Semgrep | lang1: `/bin/sh -c` interpolation found; argv-with-`--` negative not reported | - | no | lang1 |

One positive and one negative per language, author-written, seen during development: these show model reading works on that code, not
coverage. Units for languages without structural analysis are file chunks (15 files), so no entry-point or trust-boundary model exists
for them; their passes are name/lexical heuristics. Depth was prioritised over adding languages this cycle.
