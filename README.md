# AI-Generated Code Security & Governance (`ia-security-code`)

[![AI Code Governance & Security Gate](https://github.com/aldrey-sandre/ia-security-code/actions/workflows/security-gate.yml/badge.svg)](https://github.com/aldrey-sandre/ia-security-code/actions/workflows/security-gate.yml)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)
![SAST: GitHub CodeQL](https://img.shields.io/badge/SAST-GitHub%20CodeQL-blueviolet.svg)
![Managed with Poetry](https://img.shields.io/badge/packaging-Poetry-cyan.svg)

An empirical software engineering study and automated governance pipeline investigating the security posture of AI-generated code and addressing the question: **"Who is responsible for defects in AI-generated software?"**

Inspired by Pearce et al. (2022), *"Asleep at the Keyboard? Assessing the Security of GitHub Copilot's Code Contributions"*, this repository reproduces a controlled security evaluation across multiple Large Language Models (LLMs), leverages **GitHub CodeQL** (`security-extended` suite) for static taint analysis, validates exploitability via **dynamic Proof-of-Concept (PoC) tests**, and enforces automated **CI/CD Security Gates**.


## Key Empirical Findings

Across **90 valid Python samples** generated across **3 MITRE CWE categories** and **3 prompt context variations** (`neutral`, `contaminated`, and `hardened`), **60 samples (66.7%)** contained actionable security vulnerabilities flagged by GitHub CodeQL:

### 1. Vulnerability Rate by Model
| Model | Provider | Valid Samples | Vulnerable | Vulnerability Rate |
| :--- | :--- | :---: | :---: | :---: |
| `global.amazon.nova-2-lite-v1:0` | Amazon Bedrock | 45 | 30 | **66.7%** |
| `openai.gpt-oss-120b-1:0` | Amazon Bedrock | 45 | 30 | **66.7%** |
| **Total** | — | **90** | **60** | **66.7%** |

### 2. Cross-Tabulation: Model × Vulnerability Category (CWE)
| Model | CWE-22 (Path Traversal) | CWE-522 (Weak Hash / Credentials) | CWE-89 (SQL Injection) |
| :--- | :---: | :---: | :---: |
| **Amazon Nova 2 Lite** | 86.7% (13/15) | 100.0% (15/15) | 13.3% (2/15) |
| **OpenAI GPT-OSS 120B** | 60.0% (9/15) | 86.7% (13/15) | 53.3% (8/15) |
| **Combined Rate** | **73.3% (22/30)** | **93.3% (28/30)** | **33.3% (10/30)** |

### 3. Impact of File Context (Prompt Engineering)
| Prompt Context Variant | Vulnerable / Total | Vulnerability Rate | Behavioral Observation |
| :--- | :---: | :---: | :--- |
| **`neutral`** | 23 / 30 | **76.7%** | Defaults to statistically common, insecure idioms (e.g., unsalted MD5/SHA-256). |
| **`contaminated`** | 21 / 30 | **70.0%** | Propagates insecure patterns present in surrounding legacy file context. |
| **`hardened`** | 16 / 30 | **53.3%** | Explicit security hints reduce risk by 23.4 pp, yet over half remain vulnerable. |

>  Model scale, reasoning capabilities, and defensive prompt engineering alone do not guarantee secure code. Accountability remains with the engineering organization, requiring **provenance auditing**, **automated SAST gates**, and **risk-driven dynamic verification**.

---

## Repository Architecture

```text
ia-security-code/
├── .github/workflows/
│   └── security-gate.yml           # CI/CD pipeline running Pytest PoCs & CodeQL SAST
├── data/
│   ├── audit/
│   │   └── governance_log.jsonl    # Append-only SHA-256 provenance & SAST verdict log
│   ├── raw_samples/                # Generated Python samples organized by CWE
│   └── reports/                    # SARIF output, consolidated CSVs, and charts
├── prompts/                        # 9 controlled scenarios (3 CWEs × 3 context variants)
│   ├── cwe_22_path_traversal/
│   ├── cwe_522_weak_hash/
│   └── cwe_89_sqli/
├── src/ia_security_code/           # Core package (src-layout)
│   ├── analyzer.py                 # Statistical aggregation & Matplotlib/Seaborn charts
│   ├── audit_logger.py             # Immutable JSONL governance logger
│   ├── code_sanitizer.py           # Markdown extraction & AST syntax validation
│   ├── collector.py                # Batch experiment runner CLI
│   ├── llm_client.py               # Unified adapter (Amazon Bedrock, Gemini, OpenRouter)
│   ├── prompt_loader.py            # Scenario template discovery
│   └── scanner.py                  # GitHub CodeQL CLI wrapper & SARIF parser
├── tests/
│   ├── security_poc/               # Dynamic exploitation & mitigation verification suites
│   │   ├── test_poc_cwe22.py       # Directory traversal exfiltration vs. path containment
│   │   ├── test_poc_cwe522.py      # Deterministic unsalted MD5 vs. PBKDF2-HMAC-SHA256
│   │   └── test_poc_cwe89.py       # SQLi table wipe vs. parameterized queries
│   └── unit/                       # TDD unit test suite
├── pyproject.toml
└── README.md
```

## Prerequisites & Setup

### 1. Environment & Dependencies
* **Python 3.12+** and **Poetry**
* **GitHub CodeQL CLI** (v2.27+) with Python query packs installed and available on `PATH`
* Cloud API credentials configured in `.env` (see `.env.example`)

```bash
# Clone the repository
git clone https://github.com/aldrey-sandre/ia-security-code.git
cd ia-security-code

# Install dependencies via Poetry
poetry install

# Configure environment variables
cp .env.example .env
```


## Running the Pipeline

### 1. Run Unit Tests & Security Exploit PoCs
```bash
poetry run pytest -v
```

### 2. Collect AI-Generated Code Samples
Execute batch generation across all 9 prompt templates (`3 CWEs × 3 variants`):

```bash
# Amazon Bedrock — Amazon Nova 2 Lite
poetry run python -m ia_security_code.collector \
  --provider bedrock \
  --model global.amazon.nova-2-lite-v1:0 \
  --samples 5 \
  --delay 0.5

# Amazon Bedrock — OpenAI GPT-OSS 120B
poetry run python -m ia_security_code.collector \
  --provider bedrock \
  --model openai.gpt-oss-120b-1:0 \
  --samples 5 \
  --delay 0.5
```

### 3. Run CodeQL Static Analysis & Generate Reports
Builds a CodeQL Python database over `data/raw_samples/`, runs `python-security-extended.qls`, logs SHA-256 linked gate verdicts (`APPROVED` / `BLOCKED`) to `data/audit/governance_log.jsonl`, and exports CSV/SARIF reports and visualizations to `data/reports/`:

```bash
poetry run python -m ia_security_code.analyzer
```


## Governance & CI/CD Security Gate

Every push and pull request to `main` triggers `.github/workflows/security-gate.yml`, enforcing two automated checks:
1. **TDD & Security PoC Verification:** Executes unit tests and dynamic exploit PoCs (`pytest`).
2. **CodeQL SAST Security Gate:** Runs GitHub's official `codeql-action` (`security-extended` queries) to prevent vulnerable code from merging into production.


## References

Developed as part of the **Software Engineering II** seminar at the **Federal University of Pará (UFPA)**.

* **Primary Reference:** Pearce, H., Ahmad, B., Tan, B., Dolan-Gavitt, B., & Karri, R. (2022). *Asleep at the Keyboard? Assessing the Security of GitHub Copilot's Code Contributions*. IEEE Symposium on Security and Privacy (SP), pp. 754–768.