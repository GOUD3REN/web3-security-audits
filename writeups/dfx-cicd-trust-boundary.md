# DFX CI/CD Trust-Boundary Bypass — Hunt Narrative

**Case:** FLAGSHIP 1 · public portfolio  
**Target:** DFX.swiss (Hacking-Lab / Compass Security)  
**Class:** CI/CD trust boundary — CWE-284 (Improper Access Control), CWE-94 (Code Injection)  
**Disclosure:** PUBLIC PORTFOLIO  
**Status:** rejected as `[Ineligible]`; formal objection submitted, awaiting response.

> **Evidence tags.** Every technical claim below is marked **[OBSERVED]** when it is backed by
> the facts and artifacts of this hunt, or **[RECONSTRUCTED]** when it
> is an inference I am making about sequence, motive or impact. The distinction is deliberate:
> a portfolio piece that cannot separate observation from inference is not evidence.

---

## Beat 1 — Scope Gate

I started from the public DFX security incident of 18 November 2026, not from a scanner.

The incident notice described an attacker who obtained a DFX administrator's GitHub account,
used that access to deploy to production, copied hot-wallet private keys and moved roughly
CHF 50,000; the bounty ceiling was raised to CHF 50,000 on 20 November 2026. [OBSERVED]

That sequence is not a wallet bug. It is a **trust-boundary bug**: a GitHub identity with write
access converted repository access into production deployment and signing material. The
interesting question was therefore not "can I find a bug in the wallet?" but "what stops a
write-level compromise from reaching the release pipeline?" [RECONSTRUCTED]

Before touching anything I ran the scope gate: both repositories I intended to read
(`DFXswiss/landing-page`, `DFXswiss/btc-wallet`) were public and in scope, the activity was
read-only, and the rule of engagement was explicit — no interaction with DFX infrastructure,
no production deployment, no real secret exfiltration. Everything below stays inside that
boundary. [OBSERVED]

## Beat 2 — Tech Map

I mapped the workflows that actually publish and sign: `landing-page/.github/workflows/prd.yaml`,
`btc-wallet/.github/workflows/release.yml` and `btc-wallet/.github/workflows/deploy-develop.yml`.

The structure was conventional and, at first glance, reasonable: a release guard, a version
generator, a signing step and a deploy step. What mattered was what was **absent**. None of the
jobs that consume production secrets used a protected GitHub `environment:` with required
reviewers. [OBSERVED]

That absence is the finding's centre of gravity. GitHub Environment Protection Rules exist
precisely to create a human review boundary between a repository write and a
production/signing credential. The pipelines had the secrets, the deploy targets and the
signing material, but no review gate in front of them. [OBSERVED]

## Beat 3 — The Drift

The next question was which code the runner actually executes. The answer is the ref that
triggered the run, not `main`.

A `workflow_dispatch` can target an arbitrary branch. A tag push executes the workflow and the
build scripts contained in that tag. Branch protection on `main` therefore protects `main` —
it does not protect the code that a dispatch or a tag asks the runner to execute.
[OBSERVED]

That is the drift: the repository looks governed, but the execution path reads from a
different trust domain than the one the governance model assumes. [OBSERVED]

## Beat 4 — The Pivot

I then read `release.yml:51` closely.

```yaml
TAG="${{ github.ref_name }}"
```

The important detail is evaluation order. GitHub Actions interpolates `${{ … }}` into the shell
program **before** the shell starts. This is not a variable assignment that the shell later
sanitizes; it is text substitution into the program itself. If the ref name contains shell
metacharacters, those characters become part of the program. [OBSERVED]

That reframed the problem from "is the version parser safe?" to "is the workflow interpolation
safe?" — two different layers, and only one of them had been hardened. [OBSERVED]

## Beat 5 — The Exploit Primitive

The primitive had to satisfy two constraints at once: execute a command, and leave the release
guard believing the ref was a normal version tag.

The guard regex was `^v[0-9]+\.[0-9]+\.[0-9]+$`. I crafted:

```text
v9.9.9$(touch${IFS}/tmp/PWNED_F02B)
```

When interpolated, the command substitution executes. It writes no output, so the assignment
still captures `v9.9.9`; that collapsed value satisfies the guard regex exactly, and the
pipeline records `proceed=true` instead of aborting. [OBSERVED]

The significance is not the marker file. It is that **the guard and the shell see different
values of the same variable**: the guard sees the collapsed tag, while the shell executes the
substituted command. A control that validates one representation and executes another is not a
control. [OBSERVED]

## Beat 6 — Refuting "Injection-Safe"

The repository carried a prior claim that the release-version generator was "injection-safe"
(PR #181). I did not dispute the script; I disputed the layer.

`scripts/release-version.sh` handled its `$1` argument safely. That is true and irrelevant to
this path. The poison was introduced one layer earlier, in the workflow: `TAG="${{ github.ref_name }}"`
is assembled by GitHub's expression engine before `release-version.sh` is ever invoked.
[OBSERVED]

So the correct statement is not "the generator is unsafe". It is: **the generator is safe, and
the workflow hands it a program that was already poisoned**. Reviewing the script in isolation
produced a false sense of safety. [OBSERVED]

## Beat 7 — Anti-Masking Proof

GitHub masks direct echoes of registered secrets with `***`. A screenshot of `***` proves
nothing, so I designed the proof to survive masking.

Instead of printing the secret, the workflow printed its digest:

```bash
printf '%s' "$SECRET" | sha256sum
# SECRET_SHA256=c587f035868d...
```

The digest corresponds to the known mock value `DFX_POC_SUCCESS_123`, so the presence of the
secret is provable without disclosing it. In the same run, the filesystem marker `/tmp/PWNED_F01`
confirmed arbitrary command execution. [OBSERVED]

Two independent signals — a cryptographic hash and a side effect — are much harder to dismiss
than a masked log line. This is the evidence pattern I now use by default for secret-exposure
findings. [OBSERVED]

## Beat 8 — Byte-Identical Validation

A reproduction is only as strong as its fidelity to the target. I verified that the workflow
files in the repro repository were byte-identical to the DFX HEADs by comparing Git blob SHAs.
For example:

```text
prd.yaml  → 9b3f2ce724bcd987564b4ffc05c8b76775f5458c
```

The repro did not paraphrase the workflow; it carried the same blob. Combined with execution on
GitHub's own hosted runners, this converts "I built something similar" into "the target's
artifact, executing on the target platform". [OBSERVED]

## Beat 9 — The Chained Impact

Credential access is only half the story. The material reachable from the pipeline included the
Android upload keystore, the Play Store service-account JSON and the App Store Connect key.
[OBSERVED]

To show that this is not merely "a secret exists", I traced the downstream authentication
surface and replayed an authenticated request in sanitized form, observing state changes via
`PUT /v1/user`. The logs are sanitized; no customer data is reproduced.
[OBSERVED] · causal link from pipeline to API: [RECONSTRUCTED]

I deliberately stopped at the "extent necessary" line in the RoE. I did not deploy to DFX
production, did not use a real DFX secret, and did not modify production state. The chain is
argued from the artifact and the replay, not from an actual production compromise. [OBSERVED]

## Beat 10 — The Wall & The Lesson

The report was rejected with a generic template: `[Ineligible] local harness`, no unauthorized
production deployment, no practical impact. [OBSERVED]

The rejection did not engage with the actual proof: GitHub-hosted runs, byte-identical blobs,
SHA-256 anti-masking and a chained-impact argument. I drafted a formal objection citing the
Platform Standards on chained vulnerabilities, the definition of practical impact, and the RoE
that required me **not** to deploy to production. [OBSERVED]

The lesson is uncomfortable but useful: a technically correct report can still die on a
process mismatch. The defense of the finding — the objection — is part of the security work,
not an afterthought. [OBSERVED]

---

## Mental Models

1. **Trust boundaries are config, not code.** A secure script is useless if the workflow runner
   grants it secrets without human review. Read the `environment:` block before you read the code.
2. **Evaluation order matters.** GitHub Actions interpolates `${{ }}` before shell execution.
   That is a code-injection surface, not a variable assignment.
3. **Anti-masking by design.** When a platform masks direct output, prove presence with
   cryptographic hashes and side effects, never with `***` screenshots.
4. **The "local harness" fallacy.** A repro on the actual platform, with byte-identical blobs,
   is an environmental mirror — not a local harness. Name the distinction explicitly in the report.
5. **RoE is a shield, not a hindrance.** Stating why you did *not* deploy to production proves
   professional discipline and removes the "you caused damage" objection before it is raised.
6. **Triager fatigue is a threat model.** Complex, multi-step infrastructure findings are the
   most likely to be closed with a template. Budget for the objection as part of the work.

## Refutation Table

| Claim by reviewer | Technical refutation | Evidence pointer |
|---|---|---|
| "Proof runs only in a local harness." | The repro runs on GitHub's actual hosted runners, using byte-identical workflow blobs verified by Git blob SHA. | F-01/F-02b run logs; blob SHA table |
| "No practical impact." | The chained-impact rule applies: CI/CD secret access plus a sanitized API replay proving account-state modification. | Sanitized API logs; Platform Standards quote |
| "Requires an already compromised user." | The finding is the *absence of the mitigation* — Environment Protection Rules — designed exactly for this threat model, as the 18 Nov incident demonstrates. | DFX security incident page |
| "The generator is injection-safe." | The shell script (`release-version.sh`) is safe, but the workflow interpolation `TAG="${{ github.ref_name }}"` evaluates command substitution *before* the shell runs. | `release.yml:51` vs PR #181 comment |

## Honesty Notes

- **Status:** the objection has been submitted and is awaiting a response. This is treated as a
  high-value portfolio piece regardless of the final platform payout. [OBSERVED]
- **Limitation:** no actual deployment to DFX production and no real secret exfiltration were
  performed. All PoC secrets were explicitly mocked (`MOCK_*`) and proven via SHA-256. [OBSERVED]
- **Attribution boundary:** the causal link between the pipeline exposure and the downstream API
  replay is an inference, not an end-to-end production demonstration. It is marked
  `[RECONSTRUCTED]` above and should stay marked in any PDF. [OBSERVED]
- **What would falsify this case:** a GitHub Environment Protection Rule on the signing/deploy
  jobs, or a workflow-level ref check (`if: github.ref == 'refs/heads/main'`) that runs before
  the shell. Neither was present at the audited HEADs. [OBSERVED]
