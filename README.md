<img width="1672" height="941" alt="thumb1" src="https://github.com/user-attachments/assets/5dc20af6-faa2-4515-9e0a-bf222cd365e7" />

# Smart Contract & Web3 Security Audits

Public, sanitized case studies by **GOUD3REN**, Offensive Security Engineer focused on smart contract auditing, DeFi business logic, and CI/CD supply-chain security.

Each write-up covers the target context, the relevant code paths, the proof of concept, and the evidence behind the stated impact. They are portfolio pieces, not vendor advisories.

## Write-ups

| Write-up | Focus | Target | Class |
|---|---|---|---|
| [Valantis STEX: LP Yield Theft via Phantom Lending Reserves](writeups/valantis-stex.md) | DeFi fee accounting | Valantis StepwiseFeeModule / STEXAMM | CWE-682 / CWE-840 |
| [Frankencoin: Free Mint & Equity Reserve Drain](writeups/frankencoin-freemint.md) | DeFi position lifecycle | Frankencoin MintingHubV2 / PositionV2 | CWE-20 / CWE-682 |
| [UFarm: Operator Approval Signature Replay](writeups/ufarm-signature-replay.md) | DeFi authorization | UFarmVault EIP-712 approvals | CWE-613 / CWE-863 |
| [DFX CI/CD Trust-Boundary Bypass](writeups/dfx-cicd-trust-boundary.md) | CI/CD supply chain | DFX release and signing pipelines | CWE-284 / CWE-94 |
| [Spark: Token Allowance Revocation TOCTOU](writeups/spark-allowance-revocation-toctou.md) | DeFi authorization race | Spark SO token handlers | CWE-367 / CWE-863 |
| [Ember Protocol: AtomicLiquidity Absorbs Source Vault Withdrawal Fees](writeups/ember-atomicliquidity-fee-absorption.md) | DeFi accounting | AtomicLiquidity / EmberVault | CWE-682 |

## Approach

I map the target's code paths and intended invariants, build a reproduction against the relevant state, and document what the evidence supports and where the boundaries of the proof are. Web3 reproductions use Foundry with pinned mainnet forks where applicable; other cases use local harnesses or platform-hosted reproductions as described in each write-up.

## Disclosure and sanitization

- No credentials, tokens, cookies, private keys, customer data, or third-party PII are included.
- All secrets used in PoCs are explicitly mocked (`MOCK_*`) or proven by hash.
- Targets are public incidents, public on-chain contracts, or issues handled through the relevant disclosure program. The author is solely responsible for the decision to publish these write-ups.
- If you are a program owner and believe something here should be redacted or removed, open an issue or contact GOUD3REN on GitHub; the request will be handled promptly.

## Contact

GitHub: @GOUD3REN
