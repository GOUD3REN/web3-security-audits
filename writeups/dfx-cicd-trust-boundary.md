# DFX CI/CD Trust-Boundary Bypass

**Target:** DFX.swiss release and signing pipelines  
**Repositories reviewed:** `DFXswiss/landing-page`, `DFXswiss/btc-wallet`  
**Class:** CI/CD trust boundary — CWE-284 (Improper Access Control), CWE-94 (Code Injection)  
**Impact:** Repository write access could reach release and signing credentials without a human approval gate

## Background

I started from the public DFX security incident of 18 November 2026. The incident notice described an attacker who obtained a DFX administrator's GitHub account, used that access to deploy to production, copied hot-wallet private keys, and moved roughly CHF 50,000. The bounty ceiling was later raised to CHF 50,000 on 20 November 2026.

The incident was not a wallet implementation bug. It was a trust-boundary problem: a GitHub identity with write access was able to convert repository access into production deployment and signing material. I looked at which controls should have stopped a write-level compromise from reaching the release pipeline.

Work was limited to reading the two public repositories. I did not interact with DFX infrastructure, deploy to production, or use real secrets.

## Release workflows and the missing review boundary

I mapped the workflows that publish and sign:

- `landing-page/.github/workflows/prd.yaml`
- `btc-wallet/.github/workflows/release.yml`
- `btc-wallet/.github/workflows/deploy-develop.yml`

The workflows had a conventional structure: a release guard, a version generator, a signing step, and a deploy step. The important gap was what they did not have. None of the jobs that consumed production secrets used a protected GitHub `environment:` with required reviewers.

GitHub Environment Protection Rules exist to put a human review boundary between a repository write and a production or signing credential. In these workflows, the pipelines held the secrets, deploy targets, and signing material, but no review gate stood in front of them. A repository compromise could therefore flow directly into the release path.

## Branch and tag execution

The next question was which code the runner actually executes. GitHub Actions runs the ref that triggered the workflow, not necessarily `main`.

A `workflow_dispatch` can target an arbitrary branch. A tag push executes the workflow and the build scripts contained in that tag. Branch protection on `main` protects `main`, but it does not protect the code that a dispatch or tag asks the runner to execute. The repository could look governed while the execution path read from a different trust domain than the governance model assumed.

## Shell interpolation in release.yml

I inspected the release workflow around line 51, where the reference name was interpolated into a shell variable. The evaluation order is the problem. GitHub Actions interpolates `${{ ... }}` into the shell program before the shell starts. This is not a variable assignment that the shell later sanitizes; the expression is substituted as text into the program itself. If the ref name contains shell metacharacters, those characters become part of the program.

The release guard matched the expected version-tag shape. I tested whether a ref name could satisfy that guard while still containing shell metacharacters that the runner would interpret during interpolation. The workflow executed the substituted command and still recorded `proceed=true` because the guard evaluated the collapsed output of the assignment. The guard and the shell saw different values of the same variable.

The repository had a prior claim that the release-version generator was "injection-safe" (PR #181). I did not dispute the script itself. `scripts/release-version.sh` handled its `$1` argument safely. The issue was introduced one layer earlier, in the workflow, because the ref name was assembled by GitHub's expression engine before `release-version.sh` was invoked. Reviewing the script in isolation gives a false sense of safety.

## Proving execution and secret exposure

GitHub masks direct echoes of registered secrets with `***`, and a screenshot of `***` proves little. To show that a secret was reachable without printing it, the workflow produced a SHA-256 digest of the value instead of echoing the secret itself. The digest matched the known mock value (`MOCK_*`), proving the secret was present without disclosing it. In the same run, a filesystem marker confirmed command execution. Two independent signals, a cryptographic hash and a side effect, are harder to dismiss than a masked log line.

I also verified that the workflow files used in the reproduction were byte-identical to the DFX HEADs by comparing Git blob SHAs. The reproduction carried the same blobs rather than paraphrased copies. Together with execution on GitHub-hosted runners, this confirmed the behavior of the target artifact on the target platform.

## Downstream exposure and limits

Credential access is only part of the impact. The pipeline could reach an Android upload keystore, a Play Store service-account JSON, and an App Store Connect key. To show that this was more than the existence of secrets, I traced the downstream authentication surface and replayed an authenticated request in sanitized form, observing state changes through an authenticated account endpoint. The logs were sanitized and no customer data was reproduced. The link from pipeline exposure to that API replay is an inference; it is not an end-to-end production compromise.

I stopped short of deploying to DFX production, using a real DFX secret, or modifying production state. All PoC secrets were mocked (`MOCK_*`) and verified by SHA-256. The chain is supported by the artifact and replay rather than an actual production compromise.

The issue would not exist if the signing and deploy jobs were protected by a GitHub Environment Protection Rule, or if the workflow enforced a ref check such as `if: github.ref == 'refs/heads/main'` before the shell step. Neither control was present at the audited HEADs.
