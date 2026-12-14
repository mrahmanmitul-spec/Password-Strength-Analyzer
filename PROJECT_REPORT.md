# University Cyber Security Project Report
## SentinelPass: Entropy-Driven & Heuristic Password Strength Analyzer

---

## 1. Abstract

Weak, reused, and predictable passwords remain one of the primary vectors for unauthorized access, credential stuffing, and offline hash cracking breaches. Legacy password meters rely on naive composition checklists (e.g., requiring one uppercase letter, one digit, and one symbol), which often assign high ratings to easily cracked credentials such as `P@ssw0rd2025!` or `Qwerty123!`.

**SentinelPass** is a web-based Cyber Security application implemented using **Python (Flask)**, **HTML5**, and **CSS3**. It evaluates password security through a multi-layered defense-in-depth engine combining theoretical brute-force pool entropy, Shannon information entropy, leetspeak-aware breach corpus screening, keyboard-walk and sequence heuristics, and multi-profile attacker crack-time simulation aligned with **NIST SP 800-63B** digital identity guidelines. Additionally, it provides a batch policy auditing module with masked CSV reporting and a cryptographically secure (`secrets`) password and Diceware-style passphrase generator.

---

## 2. Problem Statement

1. **Limitations of Naive Complexity Meters:** Traditional web forms reward length-8 passwords containing a single uppercase letter and symbol even when they follow predictable human patterns (`Summer2024!`, `Admin@123`).
2. **Lack of Threat-Model Awareness:** End users rarely understand the difference between rate-limited online guessing (100 guesses/sec) and offline GPU cracking of leaked fast hashes ($10^{10}$–$10^{11}$ guesses/sec).
3. **Privacy Risks in Online Checkers:** Submitting real passwords to third-party web checkers risks logging, caching, or transmitting sensitive credentials.

---

## 3. Project Objectives

- Design and implement an accurate, transparent password strength analyzer in Python without external third-party cracking APIs.
- Combine **Pool Entropy** and **Shannon Entropy** with explicit bit penalties for structural weaknesses.
- Detect common attack vectors: breached dictionary hits, leetspeak substitutions, keyboard walks, sequential characters, repetitions, and 4-digit years.
- Evaluate compliance against **NIST SP 800-63B** recommendations.
- Provide a **Batch Audit** workflow for organizational password hygiene assessment with privacy-preserving credential masking.
- Offer a **CSPRNG Generator** using Python's `secrets` module (`os.urandom`) to generate compliant replacements.
- Enforce strict web security headers (`Cache-Control: no-store`, `CSP`, `X-Frame-Options: DENY`) and zero persistence.

---

## 4. Literature & Standards Review (NIST SP 800-63B)

Under **NIST Special Publication 800-63B** (*Digital Identity Guidelines — Authentication and Lifecycle Management*):
- Memorized secrets must be at least **8 characters** in length (12–16+ characters recommended in practice).
- Verifiers must screen prospective secrets against **lists of commonly used, expected, or compromised passwords** (dictionary/breach corpora).
- Arbitrary composition rules (forcing specific symbol sets or periodic 90-day password expiration) are **discouraged**, as empirical studies show they push users toward predictable transformations (`Password1!` &rarr; `Password2!`).
- **Passphrases** (multiple random words) and **password managers** paired with Multi-Factor Authentication (MFA) are encouraged.

---

## 5. System Architecture

SentinelPass follows a modular Model-Template-Controller architecture:

```text
+---------------------------------------------------------------+
|               Browser Client (HTML5 + CSS3)                   |
|  - Single Analyzer (/)     - Batch Policy Audit (/batch)      |
|  - CSPRNG Generator (/generator) - Methodology (/methodology) |
+------------------------------+--------------------------------+
                               | HTTP (Localhost / TLS in Prod)
                               v
+---------------------------------------------------------------+
|            Flask Web Controller (app.py)                      |
|  - Input Validation (<=256 chars, <=512 KB upload)            |
|  - Security Headers (no-store, CSP, X-Frame-Options: DENY)    |
|  - Zero Disk/Log Persistence of Submitted Secrets             |
+------------------------------+--------------------------------+
                               |
          +--------------------+--------------------+
          v                                         v
+---------------------------+     +-----------------------------+
|  analyzer/engine.py       |     |  analyzer/generator.py      |
|  - Pool & Shannon Entropy |     |  - secrets.choice() CSPRNG  |
|  - Penalty Deduction      |     |  - Random Password Builder  |
|  - 5 Attacker Benchmarks  |     |  - Diceware Passphrase      |
|  - NIST SP 800-63B Audit  |     +--------------+--------------+
|  - Batch Aggregation      |                    |
+-------------+-------------+                    v
              |                     data/wordlist.txt
              v
+---------------------------+
|  analyzer/patterns.py     |
|  - Leetspeak Normalizer   |
|  - Breach Corpus Matcher  |-----> data/common_passwords.txt
|  - Keyboard Walk Scanner  |
|  - Sequence / Year / Rep  |
+---------------------------+
```

---

## 6. Mathematical Formulation

### 6.1 Brute-Force Pool Entropy
Given a password of length $L$ drawn from character classes totaling pool size $N$:
$$E_{\text{pool}} = L \times \log_2(N)$$
where $N$ sums active character sets: lowercase ($26$), uppercase ($26$), digits ($10$), symbols/spaces ($33$), and extended Unicode ($64$).

### 6.2 Shannon Information Entropy
To prevent repetitive strings (e.g., `AAAAaaaa1111!!!!`) from achieving inflated scores, character frequency distribution is measured via Shannon entropy:
$$H = -\sum_{i=1}^{k} p_i \log_2(p_i), \qquad E_{\text{Shannon}} = L \times H$$
where $p_i = \frac{\text{count}(c_i)}{L}$ is the empirical probability of unique character $c_i$.

### 6.3 Effective Entropy & Crack-Time Modeling
The engine computes a conservative baseline bounded by both metrics and subtracts structural penalty bits $P$:
$$E_{\text{effective}} = \max\left(0,\ \min(E_{\text{pool}},\ 1.35 \cdot E_{\text{Shannon}}) - P\right)$$
Using average expected brute-force effort ($2^{E_{\text{effective}} - 1}$ guesses), crack time $T$ for an attacker speed $R$ (guesses/sec) is:
$$T = \frac{2^{\max(E_{\text{effective}} - 1,\ 0)}}{R}$$

Evaluated threat profiles:
1. **Online Throttled Attack:** $R = 10^2$ guesses/sec
2. **Online Unthrottled / Credential Stuffing:** $R = 10^4$ guesses/sec
3. **Offline Slow Hash (Argon2id / bcrypt):** $R = 10^5$ guesses/sec
4. **Offline Fast Hash (Single GPU — MD5/SHA-1):** $R = 10^{10}$ guesses/sec
5. **Massive GPU Cracking Cluster (8× GPUs):** $R = 10^{11}$ guesses/sec

---

## 7. Implementation Details

- **`analyzer/patterns.py`:** Implements `normalize_leetspeak()`, `detect_dictionary_match()` (exact, leetspeak, stripped-core, and length-proportional substring matching), `detect_keyboard_walks()` (forward/reverse QWERTY sliding window), `detect_sequences()`, `detect_repetitions()`, and `detect_years()`.
- **`analyzer/engine.py`:** Implements `classify_charset()`, `calculate_pool_entropy()`, `calculate_shannon_entropy()`, `analyze_password()`, `mask_password()`, and `analyze_batch()`.
- **`analyzer/generator.py`:** Uses Python's `secrets` module (`secrets.choice`, `secrets.SystemRandom`, `secrets.randbelow`) backed by the OS CSPRNG rather than Mersenne Twister (`random`).
- **`app.py`:** Exposes `/`, `/batch`, `/generator`, and `/methodology` with strict HTTP security headers and pure HTML5/CSS3 templates requiring zero client-side JavaScript or external CDNs.

---

## 8. Testing & Experimental Results

Automated verification was performed using Python's `unittest` framework (`tests/test_analyzer.py`, 16 test cases covering pattern detection, entropy math, NIST checks, CSPRNG output, batch CSV upload/export, and HTTP security headers).

### Sample Evaluation Results

| Sample Credential | Effective Entropy | Score | Rating | NIST 800-63B | Offline GPU (MD5) Crack Time |
| :--- | :---: | :---: | :--- | :---: | :--- |
| `123456` | 0.00 bits | 0/100 | Critical / Very Weak | FAIL | Instant (< 1 second) |
| `P@ssw0rd2025!` | 0.00 bits | 0/100 | Critical / Very Weak | FAIL | Instant (< 1 second) |
| `qwerty12345` | 0.00 bits | 0/100 | Critical / Very Weak | FAIL | Instant (< 1 second) |
| `aaaaBBBB1111!` | 20.55 bits | 24/100 | Critical / Very Weak | FAIL | Instant (< 1 second) |
| `CampusWiFi#78` | 62.25 bits | 73/100 | Strong | PASS | 8.7 years |
| `K9!mP2$vL8@xQ4#z` | 86.40 bits | 100/100 | Very Strong | PASS | 161.8 million years |
| `amber-glacier-lantern-quartz-42` | 160.42 bits | 100/100 | Very Strong | PASS | Centuries+ (> 1 trillion years) |

*(Values above are reproducible directly inside the application and batch audit sample dataset.)*

---

## 9. Security & Privacy Considerations

1. **Zero Data Retention:** Passwords reside strictly in transient request memory and are garbage-collected immediately after rendering.
2. **Cache Prevention:** Every response sets `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` to prevent browser disk caching of evaluated credentials.
3. **Clickjacking & Injection Defense:** `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'self'; style-src 'self'` mitigate XSS and UI redressing.
4. **Sanitized Exports:** Batch CSV downloads export `Masked_Password` (`pa*******23`) rather than plaintext credentials.

---

## 10. Conclusion & Future Scope

SentinelPass demonstrates why modern password security requires entropy-aware analysis, attacker threat modeling, and breached-pattern detection rather than rigid character-class checklists.

**Future Enhancements:**
- Integration of a full offline k-anonymity Bloom filter or SHA-1 prefix lookup against Have I Been Pwned (HIBP) datasets.
- Multilingual keyboard layout walk detection (AZERTY, QWERTZ) and Markov-chain / PCFG probability scoring.
- Optional enterprise Active Directory / LDAP policy rule customizer.

---

## 11. References

1. Grassi, P. A., et al. (2017/2020). *NIST Special Publication 800-63B: Digital Identity Guidelines — Authentication and Lifecycle Management*. National Institute of Standards and Technology.
2. Shannon, C. E. (1948). *A Mathematical Theory of Communication*. Bell System Technical Journal.
3. OWASP Foundation. *Password Storage Cheat Sheet & Authentication Cheat Sheet*.
4. Python Software Foundation. *`secrets` — Generate secure random numbers for managing secrets (Python Standard Library)*.
