# Meridian Expenses — Automated Security Testing Pipeline

Complete setup, local testing, GitHub Actions CI integration, and vulnerability demonstration guide for the Meridian Expenses Express application.

---

## 1. Repository Structure

```text
meridian-expenses-pipeline/
├── .github/
│   └── workflows/
│       └── security.yml            # 6-gate GitHub Actions security CI workflow
├── .semgrep/
│   └── meridian-rules.yml          # Custom Semgrep SAST rule enforcing currentUser(req) (CWE-306)
├── scripts/
│   └── seed-test.js                # Deterministic SQLite database seeder for CI/local testing
├── tests/
│   └── security/
│       └── policy.test.js          # Jest + Supertest authorization, mass-assignment & business-logic suite
├── .gitleaksignore                 # Allowlist for intentional test fixtures
├── eslint.config.js                # ESLint 9 flat config with tuned security rules
├── package.json                    # Dependencies and test/lint scripts
├── server_fix.js                   # Hardened Meridian Expenses Express server (exportable for Supertest)
└── README.md                       # This guide
```

> **Important Note on EJS Views & Receipts:** Copy your existing `views/` directory (`index.ejs`, `login.ejs`, `claim.ejs`, `admin.ejs`) and `receipts/` folder from your CA1 project into the root of this repository so Express can render HTML views during Supertest HTTP calls.

---

## 2. Local Installation & Setup

### Prerequisites
* **Node.js 22 LTS** (`node -v` >= 22.0.0)
* **Git** (`git --version`)
* **Python 3 + pipx** (optional, if running Semgrep locally: `pipx install semgrep`)
* **Gitleaks CLI** (optional, if running secret scans locally: `winget install Gitleaks.Gitleaks` on Windows or `brew install gitleaks` on macOS)

### Step-by-Step Installation
1. **Extract the archive** into your workspace (e.g., `C:\Course\SecureProg\CA2\meridian-expenses-pipeline`) and copy your CA1 `views/` and `receipts/` folders into it.
2. **Install dependencies and generate `package-lock.json`:**
   ```bash
   npm install
   ```
   *(Verify that `package-lock.json` is generated—`npm ci` and `npm audit` in CI require a committed lockfile.)*

3. **Run the application locally:**
   * **PowerShell (Windows):**
     ```powershell
     $env:JWT_SECRET="local-dev-secret-key-at-least-32-characters-long!"
     npm start
     ```
   * **Bash / macOS / Linux:**
     ```bash
     export JWT_SECRET="local-dev-secret-key-at-least-32-characters-long!"
     npm start
     ```

---

## 3. Running the Security Checks Locally

### A. Seed Database & Run Custom Policy Tests (Jest + Supertest)
```bash
npm run test:security
```
* Seeds `test_ci.db` with three users (`alice`, `bob`, `admin`) and two claims.
* Executes 12 automated security assertions covering:
  * Horizontal IDOR (`GET /claim/1` as `bob` -> `403`, verifying `CONFIDENTIAL_ALICE_FLIGHT_REF_991` is absent).
  * Vertical privilege escalation (`GET /admin/users` and `GET /export` as `alice` -> `403`).
  * Mass-assignment / field-level authorization (`POST /profile` attempting to inject `role: 'admin'`).
  * Negative/zero expense claim validation (`POST /claims` with `amount: '-250.00'` -> `400`).
  * Open redirect protection (`GET /go?next=//evil.example.com` -> `/`).

### B. Run Fast Pattern SAST (ESLint 9)
```bash
npx eslint .
```
* High-precision rules (`detect-child-process`, `detect-eval-with-expression`, `detect-non-literal-fs-filename`, `detect-unsafe-regex`, `detect-pseudoRandomBytes`) fail with exit code `1`.
* `security/detect-object-injection` runs at `warn` level so noisy bracket-notation lookups do not block builds.

### C. Run Taint & Custom Rule SAST (Semgrep CE)
```bash
semgrep scan --config p/javascript --config .semgrep/meridian-rules.yml --severity ERROR --error
```

### D. Run Software Composition Analysis (SCA)
```bash
npm audit --audit-level=high --omit=dev
npm audit signatures
```

### E. Run Secret Detection (Gitleaks)
```bash
gitleaks detect --source . --verbose --redact --exit-code 1
```

---

## 4. Setting Up GitHub Actions & Branch Protection

1. **Initialize Git & Push to GitHub:**
   ```bash
   git init
   git branch -M main
   git add .
   git commit -m "Initial hardened Meridian Expenses codebase and 6-gate security pipeline"
   git remote add origin https://github.com/<YOUR-USERNAME>/meridian-expenses-pipeline.git
   git push -u origin main
   ```

2. **Verify Action Commit SHAs (Supply-Chain Hardening):**
   To pin actions to their latest 40-character commit SHAs (preventing tag-hijacking attacks such as CVE-2025-30066), run:
   ```bash
   git ls-remote https://github.com/actions/checkout refs/tags/v6.0.0
   git ls-remote https://github.com/actions/setup-node refs/tags/v6.0.0
   ```
   Update the `uses:` hashes in `.github/workflows/security.yml` if needed.

3. **Configure Branch Protection on `main` (Making the Check Unavoidable):**
   * Open your GitHub repository -> **Settings** -> **Branches** -> **Add branch protection rule** (or **Rulesets** -> **New branch ruleset**).
   * Target branch: `main`.
   * Enable **Require a pull request before merging**.
   * Enable **Require status checks to pass before merging** and search for `SAST, SCA, Secrets & Custom Policy Tests`.
   * Enable **Do not allow bypassing the above settings** (or document administrator override logging).
   * **Take a screenshot** of this rule configuration for Section 4 of your report.

---

## 5. Executing Controlled Vulnerability Demonstrations (For Section 5 & 6)

Create separate branches and open Pull Requests against `main` to capture commit SHAs, failing job logs, fix commits, and green runs:

1. **Demonstration 1 — SAST Gate (Command Injection / SQLi Revert):**
   * Branch: `git checkout -b demo/sast-sqli`
   * Re-introduce `require('child_process').exec(...)` in `/export` or string concatenation in `/login`.
   * Commit, push, open a PR, and screenshot/copy the failing ESLint or Semgrep job log (including exact rule ID, file, and line number).
   * Revert the flaw, push the fix commit, and capture the green CI run.

2. **Demonstration 2 — SCA Gate (Vulnerable Dependency):**
   * Branch: `git checkout -b demo/sca-vuln`
   * Install an older package with a known high/critical CVE: `npm install minimist@1.2.5 --save-exact`
   * Commit `package.json` and `package-lock.json`, open a PR, and capture the `npm audit` failure log.
   * Uninstall `minimist`, push the fix commit, and capture the green CI run.

3. **Demonstration 3 — Secret Detection Gate (Gitleaks):**
   * Branch: `git checkout -b demo/secret-leak`
   * Add a synthetic AWS key (`const testKey = "AKIAIOSFODNN7EXAMPLE";`) to a temporary config file.
   * Push (note: if GitHub Push Protection blocks the push locally, screenshot that too as a secondary control, or bypass/test via Gitleaks in CI).
   * Remove the secret, commit the fix, and capture the green CI run.

4. **Demonstration 4 — Custom Security Test Gate (IDOR Regression):**
   * Branch: `git checkout -b demo/idor-regression`
   * Comment out `if (row.user_id !== u.uid && u.role !== 'admin')` in `GET /claim/:id` inside `server_fix.js`.
   * Open a PR and capture Jest failing `[bob] get /claim/1 -> 403` (expected `403`, received `200`).
   * Restore the check, push the fix, and capture the green CI run.

5. **Demonstration 5 — Intentional Blind Spot (For Critical Evaluation):**
   * Branch: `git checkout -b demo/blind-spot`
   * Remove `httpOnly: true` from `res.cookie('token', ...)` in `server_fix.js` (or introduce a cross-file taint flow across two helper modules).
   * Open a PR and show that all 6 gates pass green—providing empirical evidence of architectural blind spots for Section 6.
