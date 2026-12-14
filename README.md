# SentinelPass — Cyber Security Password Strength Analyzer

A university Cyber Security web application built with **Python (Flask) + HTML5 + CSS3** that evaluates password resilience using information theory, heuristic attack-pattern detection, breach corpus screening, attacker threat modeling, NIST SP 800-63B compliance checks, batch credential auditing, and CSPRNG credential generation.

## Key Features

1. **Single Password Strength Analyzer (`/`)**
   - **Pool Entropy & Shannon Entropy** calculation with pattern-based penalty deductions.
   - **Breach & Dictionary Screening** (`data/common_passwords.txt`) supporting exact, case-folded, leetspeak (`P@ssw0rd2025!`), and stripped-core detection.
   - **Structural Attack Detectors**: keyboard walks (`qwerty`, `ytrewq`), alphabetical/numeric sequences (`abcd`, `4321`), repeated characters/chunks (`aaaa`, `abcabc`), and 4-digit years (`1950–2039`).
   - **Attacker Threat-Model Crack Time Estimator**: estimates time-to-crack across 5 realistic adversary profiles (online throttled, credential stuffing, Argon2id/bcrypt offline, single-GPU MD5/SHA-1, and 8-GPU cracking rig).
   - **NIST SP 800-63B Compliance Checklist**.

2. **Batch Policy Audit (`/batch`)**
   - Paste multiple passwords, upload `.txt` or `.csv` files (`data/sample_audit.csv`), or load the built-in sample dataset (`data/sample_passwords.txt`).
   - Computes organizational pass rate, breach hits, average entropy, and exports a **sanitized CSV report** (passwords masked so no plaintext leaks).

3. **CSPRNG Password & Passphrase Generator (`/generator`)**
   - Uses Python's `secrets` module (`os.urandom`) to generate high-entropy random passwords and NIST-recommended Diceware-style passphrases (`data/wordlist.txt`).

4. **Security & Privacy Design**
   - **Zero-Persistence Architecture**: analyzed passwords are never written to disk, databases, or log files.
   - **Hardened HTTP Headers**: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: default-src 'self'`.

---

## Project Structure

```text
password-strength-analyzer/
├── app.py                     # Flask application & hardened routes
├── requirements.txt           # Python dependencies (Flask)
├── .gitignore                 # Git ignore rules
├── README.md                  # Setup, demo script & GitHub guide
├── PROJECT_REPORT.md          # Complete university project report
├── analyzer/
│   ├── __init__.py
│   ├── engine.py              # Entropy math, threat models, NIST checks, batch audit
│   ├── patterns.py            # Dictionary, leetspeak, keyboard walk, sequence detectors
│   └── generator.py           # CSPRNG password & Diceware passphrase generator
├── data/
│   ├── common_passwords.txt   # Sample breach/common password corpus
│   ├── wordlist.txt           # Diceware passphrase wordlist
│   ├── sample_passwords.txt   # Sample newline dataset for Batch Audit
│   └── sample_audit.csv       # Sample CSV dataset for Batch Audit upload
├── templates/
│   ├── base.html              # Shared layout & navigation
│   ├── index.html             # Single Password Analyzer UI
│   ├── batch.html             # Batch Policy Audit UI
│   ├── generator.html         # CSPRNG Generator UI
│   └── methodology.html       # Mathematical & NIST reference page
├── static/
│   └── style.css              # Dark-slate cyber security dashboard theme
└── tests/
    └── test_analyzer.py       # 16 unit & Flask integration tests
```

---

## Setup & Installation Instructions (Windows / macOS / Linux)

### 1. Create and activate a virtual environment (recommended)

**Windows (PowerShell):**
```powershell
cd C:\Users\Mitul\.gemini\antigravity\scratch\password-strength-analyzer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

*(Note: Flask is already installed globally on this machine, so `python app.py` also works directly without creating a virtual environment.)*

### 2. Run automated tests
```powershell
python -m unittest discover -s tests -v
```

### 3. Start the web application
```powershell
python app.py
```
Open your browser and go to: **http://127.0.0.1:5000**

---

## Connecting & Pushing to Your GitHub (`https://github.com/mrahmanmitul-spec`)

> **Note:** `git` is not currently installed in this Windows terminal's PATH. Follow these steps once to install Git and push the repository to your GitHub account.

1. **Install Git for Windows:**
   ```powershell
   winget install --id Git.Git -e --source winget
   ```
   *(Or download from https://git-scm.com/download/win — then reopen PowerShell.)*

2. **Configure your Git identity (one-time):**
   ```powershell
   git config --global user.name "mrahmanmitul-spec"
   git config --global user.email "your-github-email@example.com"
   ```

3. **Create a new empty repository on GitHub:**
   - Sign in at https://github.com/mrahmanmitul-spec
   - Click **New repository**, name it `password-strength-analyzer`, keep it **empty** (do not initialize with README/gitignore since they already exist locally), and click **Create repository**.

4. **Initialize Git locally and push to GitHub:**
   ```powershell
   cd C:\Users\Mitul\.gemini\antigravity\scratch\password-strength-analyzer
   git init
   git add .
   git commit -m "Initial commit: SentinelPass Cyber Security Password Strength Analyzer"
   git branch -M main
   git remote add origin https://github.com/mrahmanmitul-spec/password-strength-analyzer.git
   git push -u origin main
   ```
   When prompted by Git Credential Manager, sign in to your GitHub account in the browser window to complete the push.

---

## Live Classroom Demonstration Steps (3–5 Minutes)

1. **Launch & Architecture Intro (30 sec):** Run `python app.py`, open `http://127.0.0.1:5000`, and explain the zero-persistence, in-memory evaluation model and `Cache-Control: no-store` header.
2. **Demo 1 — Breached Password (`123456` preset):** Click **Breached Numeric**. Show the `Critical` score, NIST failure, and instant offline crack time.
3. **Demo 2 — False Security of Leetspeak (`P@ssw0rd2025!` preset):** Click **Leetspeak + Year**. Explain why traditional complexity rules fail: attackers normalize `@ -> a`, `0 -> o` and strip `2025!`, recovering `password`.
4. **Demo 3 — Keyboard Walk (`qwerty12345` preset):** Click **Keyboard Walk** to demonstrate sliding-window row detection.
5. **Demo 4 — Strong Passphrase vs. Random (`amber-glacier-lantern-quartz-42` & `K9!mP2$vL8@xQ4#z`):** Show high effective entropy, NIST SP 800-63B compliance, and multi-million/billion-year offline crack resilience.
6. **Demo 5 — Batch Policy Audit (`/batch`):** Click **Batch Audit** &rarr; **Load Sample Dataset** (or upload `data/sample_audit.csv`). Highlight the NIST pass rate, breach hit count, masked credentials, and **Download Sanitized CSV Report**.
7. **Demo 6 — CSPRNG Generator (`/generator`):** Generate a 5-word Diceware passphrase and show its live security audit backed by Python's `secrets` module.
8. **Q&A Backup (`/methodology`):** Open **Methodology & NIST** to show formulas ($E_{\text{pool}}$, Shannon $H$) and hashing comparison (MD5 vs. Argon2id).
