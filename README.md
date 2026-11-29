# Web3 & CI/CD Security Audits

Public, sanitized case studies by **GOUD3REN** — Offensive Security Engineer focused on
CI/CD supply-chain trust boundaries and Web3 business logic.

These write-ups show the full path from hypothesis to evidence: how the target was mapped,
which invariant failed, how the PoC was built, what it proves, and what it deliberately does
not prove. They are shared as portfolio pieces, not as vendor advisories.

## Write-ups

| Write-up | Class | Target | Outcome |
|---|---|---|---|
| [DFX CI/CD Trust-Boundary Bypass](writeups/dfx-cicd-trust-boundary.md) | CI/CD trust boundary — CWE-284 / CWE-94 | DFX.swiss release and signing pipelines | Reported; closed as `[Ineligible]`; formal objection submitted |
| [Frankencoin Free Mint & Equity Reserve Drain](writeups/frankencoin-freemint.md) | DeFi business logic — CWE-20 / CWE-682 | Frankencoin `MintingHubV2` / `PositionV2` (ZCHF, FPS) | Reported; closed as known issue `CS-ZCHF2-003`; independently derived and proven on a mainnet fork |

## Method

The work is done with **HackBot**, a local LLM-driven security agent built by GOUD3REN on
OpenCode, with custom agents and skills and a DB-first SQLite triage core.

- **Recon:** `scripts/recon_high_end.sh` produces surgical, DB-first reconnaissance artifacts
  (subdomains, endpoints, JS surfaces, historical URLs, secrets in bundles) — not blind mass
  scanning. The agent consumes those artifacts and validates target-by-target.
- **Validation:** human-in-the-loop browser control (Interceptor + Caido MCP) where the target
  uses authentication or anti-bot; manual, scoped requests otherwise.
- **Adversarial loop:** every finding is refuted before it is accepted — repro gap, impact gap,
  scope gap, duplicate/known, VRT mismatch and evidence hygiene.
- **Evidence gate:** one command per claim, expected output, sanitized captures, no mocks in
  the vulnerable layer unless explicitly declared.
- **Memory:** confirmed findings, closures and lessons are stored in a local triage database
  and in encrypted `age` exports, so the methodology compounds across engagements.

## Disclosure and sanitization

- No credentials, tokens, cookies, private keys, customer data or third-party PII are included.
- All secrets used in PoCs are explicitly mocked (`MOCK_*`) or proven by hash.
- Targets are either public incidents, public on-chain contracts, or issues already closed by
  the program. The author is solely responsible for the decision to publish these write-ups.
- If you are a program owner and believe something here should be redacted or removed, open an
  issue or contact GOUD3REN on GitHub; the request will be handled promptly.

## Contact

GitHub: [@GOUD3REN](https://github.com/GOUD3REN)
