# Smart Contract & Web3 Security Audits

Public, sanitized case studies by **GOUD3REN**. Offensive Security Engineer focused on smart contract auditing, DeFi business logic, and CI/CD supply-chain security.

These write-ups document the full path from hypothesis to evidence: how the target was mapped, which invariant failed, how the PoC was built, what it proves, and what it deliberately does not prove. They are shared as portfolio pieces, not as vendor advisories.

## Write-ups

| Write-up | Class | Target | Outcome |
|---|---|---|---|
| Valantis STEX: LP Yield Theft via Phantom Lending Reserves | DeFi fee logic — CWE-682 | Valantis StepwiseFeeModule / STEXAMM | Submitted to Remedy; High severity |
| Frankencoin: Free Mint & Equity Reserve Drain | DeFi business logic — CWE-20 / CWE-682 | Frankencoin MintingHubV2 / PositionV2 (ZCHF, FPS) | Closed as known issue CS-ZCHF2-003; independently derived and proven on mainnet fork (block 26365460) |
| StakedCelo: Cross-Group Overbooking in CGP-0244 Fix | DeFi accounting — CWE-682 | StakedCelo Account contract (Celo mainnet) | Submitted to Remedy; Medium severity |
| UFarm: Operator Approval Signature Replay | DeFi authorization — CWE-294 | UFarmVault EIP-712 nonce asymmetry | Closed as duplicate on Remedy |
| DFX CI/CD Trust-Boundary Bypass | CI/CD trust boundary — CWE-284 / CWE-94 | DFX.swiss release and signing pipelines | Reported; closed |

## Methodology

Every engagement runs through an 8-layer Bug Lifecycle — from scope gating and surface mapping through hypothesis, validation, adversarial refutation, impact chaining, sanitization and disclosure.

Web3 work additionally uses a 5-layer Business Logic framework: intended economic invariant, enforcing code path, breaking state transition, value at risk, and repeatability. All Web3 PoCs are validated on mainnet forks at pinned blocks with governance-approved parents where applicable.

## Disclosure and sanitization

- No credentials, tokens, cookies, private keys, customer data or third-party PII are included.
- All secrets used in PoCs are explicitly mocked (`MOCK_*`) or proven by hash.
- Targets are either public incidents, public on-chain contracts, or issues already closed by the program. The author is solely responsible for the decision to publish these write-ups.
- If you are a program owner and believe something here should be redacted or removed, open an issue or contact GOUD3REN on GitHub; the request will be handled promptly.

## Contact

GitHub: @GOUD3REN
