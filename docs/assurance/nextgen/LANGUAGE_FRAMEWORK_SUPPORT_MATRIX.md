# Language & Framework Support Matrix — Cloudflare b76cf16 vs Alharazin Security

Date: 2026-12-13. Text review only; no upstream code executed.
Depth legend: S structural (AST/data-flow), L lexical (regex/word scoring), SC scanner integration,
G model guidance, M model-based semantic reading, V verified on benchmark fixtures.
Neither product claims S for general code: Cloudflare = M+G+L (packet selection); Alharazin = M+G+SC.
File recognition or generic model reasoning is never counted as full support.

## Languages

| Language | Cloudflare evidence | Depth | Alharazin evidence | Depth | Gap |
|---|---|---|---|---|---|
| Python | bench cases 38; Django/Flask defaults; PyPI lock parsing | M/G/L | bench5/6 Python apps; Bandit+Semgrep; code precision measured | M/G/SC/V | framework defaults DB |
| JavaScript | bench 44; Express/Vite defaults; npm lock | M/G/L | bench6 TS/Next app; Semgrep | M/G/SC/V | Express/Next defaults |
| TypeScript | bench 42 | M/G/L | bench6 Next.js app | M/G/SC/V | type-aware checks none either side |
| Java | bench 50; Spring Boot defaults; Maven/Gradle lock | M/G/L | bench6 Java/Spring app; osv transitive collapse | M/G/SC/V | dependency paths; Spring defaults |
| Go | bench 74 (largest); go.mod direct/indirect | M/G/L | bench6 Go/Echo app | M/G/SC/V | Echo/Gin defaults |
| PHP | bench 68; Composer lock; no Laravel defaults section | M/G/L | bench6 PHP/Symfony app | M/G/SC/V | Laravel/Symfony defaults both sides weak |
| C# / .NET | NuGet lock parsing only; no bench cases; no defaults | L/G | not evidenced | U | both weak; ASP.NET defaults needed |
| Ruby | bench 53; Rails defaults; Gemfile.lock | M/G/L | not evidenced in bench5/6 | U | Alharazin Ruby fixtures |
| Rust | bench 55; Cargo lock; memory-safety classes | M/G/L | not evidenced | U | Alharazin Rust fixtures |
| C | bench 11; MEMORY-SAFETY-AND-BINARY.md | M/G | not evidenced | U | native analysis neither side structural |
| C++ | bench 2 | M/G | not evidenced | U | insufficient evidence both |
| Kotlin | bench 5; Gradle lock | M/G/L | not evidenced | U | insufficient |
| Swift | SwiftPM lock parsing; DESKTOP-MOBILE classes | L/G | not evidenced | U | both weak |
| Scala | bench 9 | M/G | not evidenced | U | niche |

## Frameworks / platforms (defaults knowledge)

Cloudflare FRAMEWORK-DEFAULTS.md sections (19): Superset, Django, Flask, Rails, Spring Boot,
Express, Vite, nginx, Caddy, Envoy, Cloudflare Workers, Pages, serverless/static, cloudflared,
Terraform (cloudflare provider), Durable Objects, Workers AI/AI Gateway, Workers services/runtime,
Cloudflare API in CI. Detection: framework-defaults.cjs config-file/import matching, <=3KB injected.
Assessment: strong on Cloudflare platform + classic web frameworks; missing Laravel, Next.js,
NestJS, ASP.NET Core, FastAPI, Gin/Echo, Symfony, Angular/React client defaults beyond CLIENT-SIDE.md.

Alharazin: no defaults database evidenced; hardening classification (MC-1 kind field) plus scanner
rules; bench6 hardening precision 0.579 / recall 0.688 shows defaults verification is the weak point.
Scanner config coverage (Trivy/Hadolint/Checkov-class) covers IaC/container/CI structurally (SC),
which Cloudflare covers by guidance only (G).

## Dependency ecosystems

Cloudflare deps/scan-deps.cjs parsers: npm/yarn/pnpm/bun, Go, PyPI, Maven, Gradle, RubyGems,
Composer, Cargo, NuGet, SwiftPM, Mix (per exports) + OSV advisories + registry latest + source unpack.
Alharazin: osv-scanner (broader ecosystem resolution, transitive graph) but reporting conflates
transitive advisories (bench6: 204/217 FP transitive, truth labelled direct only).
Owner decision: keep both direct+transitive, add structured paths/applicability/reachability.

## Verdict
Cloudflare breadth = bench-case languages + guidance; depth is model reading, not semantic analysis.
Alharazin depth = scanners + measured code track (bench6 code 0.935/0.967, different apps from bench5);
breadth unproven outside Python/JS/TS/Java/Go/PHP fixtures. Priority: defaults DB (Django/Flask/Rails/
Spring/Express/Laravel/Next.js/FastAPI), Ruby/Rust/C# fixtures, honest per-language V only after bench7.
