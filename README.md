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

## Disclosure and sanitization

- No credentials, tokens, cookies, private keys, customer data or third-party PII are included.
- All secrets used in PoCs are explicitly mocked (`MOCK_*`) or proven by hash.
- Targets are either public incidents, public on-chain contracts, or issues already closed by
  the program. The author is solely responsible for the decision to publish these write-ups.
- If you are a program owner and believe something here should be redacted or removed, open an
  issue or contact GOUD3REN on GitHub; the request will be handled promptly.

## Contact

GitHub: [@GOUD3REN](https://github.com/GOUD3REN)
