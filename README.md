# Identity & Cloud Posture Health Check

A read-only tool that reviews the identity and access settings of an
organization's **Google Workspace**, **Microsoft 365** and **AWS** environments,
and produces a clear, prioritized report of what to fix.

It only reads settings. It never changes anything.

---

## How it works

```
collect  ->  snapshot  ->  assess  ->  report
```

1. **Collect** reads the settings from each platform and saves them to an
   encrypted snapshot on your machine.
2. **Assess** runs the checks against the snapshot, with no network access.
3. **Report** writes an HTML and PDF report: findings ranked by risk, with
   step-by-step fixes.

Only the collect step connects to the client's environment. Everything after it
works on local files, so you can re-run the analysis as often as you like.

---

## What it checks

64 checks (21 Google Workspace, 21 Microsoft 365, 22 AWS) in seven areas:

| Area | What it looks for |
|---|---|
| MFA coverage | Accounts that can sign in with a password alone, or with a weak second factor |
| Admin accounts | Too many administrators, or admins who no longer sign in |
| Stale accounts | Active accounts that nobody uses |
| Service accounts | Automated accounts and apps with administrator-level access |
| External sharing | Files or sites anyone with a link can open |
| Logging | Whether there is enough audit history to investigate an incident |
| Third-party apps | Apps that staff have given access to mail, files or the directory |

Run `icp list-rules` to see every check.

---

## Read-only by design

- **Permission allowlist:** only reviewed, read-only permissions can be
  requested.
- **Request guard:** any request that could change data (POST, PUT, PATCH,
  DELETE) is blocked before it is sent.
- **Code check:** a build-time scan fails if write-capable code is added.
- **Audit trail:** every API call is logged next to the snapshot, so it can be
  matched against the client's own audit log.

For AWS, settings are read by [Prowler](https://github.com/prowler-cloud/prowler)
using a role limited to AWS-managed read-only policies.

No email or file contents are ever collected, only configuration and metadata.
If a check cannot run (for example, a missing permission), the report says so.
It is never shown as a pass.

---

## Requirements

- Python 3.12 or later
- Docker (optional, recommended for PDF output)
- For AWS: Prowler

---

## Try it without a real environment

The repository includes sample data with planted problems, so you can see a
full report straight away:

```bash
pip install -e ".[dev]"
icp run --fixtures --client-name "Sample Organization" --assessor "Your Name"
```

The report is written to `output/`.

PDF output needs WeasyPrint's system libraries. If they are missing you still
get the HTML report. Docker includes everything:

```bash
make image
make demo
```

---

## Running a real assessment

### 1. Get written authorization

Do not run anything until the client has signed an authorization letter. Use
the letter for the platform being assessed:

- `docs/authorization-letter-google-workspace.md`
- `docs/authorization-letter-microsoft-365.md`
- `docs/authorization-letter-aws.md`

For a client using more than one platform, use the combined letter,
`docs/authorization-letter.md`, which covers all three.

Attach the matching data handling policy: `docs/data-handling-policy-google-workspace.md`
for a Google Workspace letter, otherwise `docs/data-handling-policy.md`.

### 2. Configure

```bash
cp .env.example .env     # then fill in the values for each platform
icp keygen               # creates the snapshot encryption key
icp verify-scopes        # lists the Google permissions the client must grant
```

Keep `.env` and key files private. They are excluded from git.

### 3. Run

**Windows, all platforms in one go:**

```powershell
.\run-all.ps1
```

This collects every platform configured in `.env` and writes one combined
report.

**Step by step:**

```bash
icp preflight                 # check Google access first
icp collect                   # Google Workspace
icp preflight-m365            # check Microsoft 365 access first
icp collect-m365              # Microsoft 365
icp collect-aws               # AWS (after running Prowler)
icp report --latest --client-name "Client Name" --assessor "Your Name"
```

Or with Docker:

```bash
docker compose run --rm preflight
docker compose run --rm collect
docker compose run --rm assess
docker compose run --rm report
```

### 4. Re-run later and compare

```bash
icp report --latest --with-progress
```

This adds a "progress since the previous review" section to the report.

### 5. Delete client data

```bash
icp purge --operator "Your Name"
```

This deletes data past its retention period and writes a deletion record you
can give to the client.

---

## Accepted exceptions

Some findings can be intentional, such as an emergency-access account. Record
the client's decision in an exceptions file (see
`docs/exceptions.example.yaml`). Excepted findings are not hidden: they are
listed in their own section of the report.

---

## How risk is scored

```
risk score = severity x privilege x number affected x confidence
```

- **Severity** comes from an impact and exposure table in
  `config/risk_matrix.yaml`.
- **Privilege** raises the score if any affected account is an administrator.
- **Number affected** raises the score as more accounts are involved, up to a
  limit.
- **Confidence** lowers the score when a finding is based on indirect evidence.

The action plan puts quick, high-value fixes first.

---

## Project layout

```
src/icp/         source code (collectors, rules, scoring, reporting)
config/          check content, fix steps and scoring tables
fixtures/        sample data for testing
docs/            authorization letters, data handling policy, rules of engagement
tests/           automated tests
tools/           helper scripts
run-all.ps1      one-command run for Windows
```

---

## Development

```bash
pytest                      # run all tests (offline)
pytest -m security          # read-only and data-protection tests
ruff check src tests tools  # lint
mypy                        # type check
```

To add a check:

1. Add the rule in `src/icp/rules/`.
2. Add its description and fix steps to `config/remediation.yaml`. A report
   will not build without them.
3. Add a test that proves it finds the problem, and one that proves it does not
   flag a healthy setup.

---

## Important

This is a technical configuration review. It is not an audit, a certification
or legal advice.

## License

Proprietary. All rights reserved. See [LICENSE](LICENSE).
