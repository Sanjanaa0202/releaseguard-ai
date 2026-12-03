# AI DevOps Release Risk Analyzer 🛡️⚡

An intelligent, multi-signal release gate decision system built for DevOps engineers, SREs, and developers. It evaluates code changes, test coverage, failed unit tests, SonarQube code smells, Trivy container security vulnerabilities, critical module paths, and deployment history to compute a normalized risk score (0-100), decide deployment outcome (**ALLOW**, **WARN**, **BLOCK**), and generate AI-driven remediation guidance.

---

## 🌟 Key Architecture: Two Layers of Intelligence

```text
               Release Data / Signals Payload
                             │
                             ▼
                Risk Scoring Engine (Layer 1)
        (Multi-Signal Rule Matrix + Weight Normalization)
                             │
                             ▼
                     Risk Score & Level
                     (e.g., 87/100 - HIGH)
                             │
                             ▼
                 AI Explanation Engine (Layer 2)
       (Google Gemini LLM SDK / Local Offline AI Fallback)
                             │
                             ▼
      Human-Readable ASCII / Streamlit Report & Action Plan
                             │
                             ▼
                    Deployment Gate Action
          (Exit Code 0 = ALLOW  |  Exit Code 1 = BLOCK)
```

---

## 📊 Analyzed DevOps Signals

| Signal Category | Measured Metric | Risk Penalty |
| :--- | :--- | :--- |
| **Code Volume** | 39 files modified, 1,450 lines changed | Blast radius evaluation |
| **Test Coverage** | Coverage dropped from 78% → 61% | High risk penalty |
| **Failed Tests** | 5 unit tests failed | Heavy penalty (Hard block >= 75) |
| **Security CVEs** | Trivy scan: 1 Critical, 4 High CVEs | Critical vulnerability penalty |
| **Code Quality** | SonarQube bugs & code smells | Technical debt factor |
| **Critical Modules** | Modified `auth`, `payment`, `billing` | High blast radius multiplier |
| **Deployment History**| Previous release failed twice | Instability penalty |

---

## ❓ FAQ: Do I need to create any DevOps accounts to run this?

> [!NOTE]
> **NO! You do NOT need to create any paid accounts on GitHub, SonarQube, or Kubernetes to run and test this project.**
> 
> The application includes built-in **Simulation & Standalone Mode**:
> 1. It comes pre-packaged with sample release payloads (`sample_data/high_risk_release.json`, `medium_risk_release.json`, `low_risk_release.json`).
> 2. It has an intelligent **Offline Local AI Engine** that generates step-by-step remediation plans without needing an active Gemini API key.
> 3. If you *do* want to connect Google Gemini LLM, simply set `export GEMINI_API_KEY="your_api_key"` and it automatically upgrades to live Gemini 2.5 LLM responses.

---

## 🚀 How to Run the Project

### Option 1: Local Python & Streamlit Dashboard (Recommended)

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Launch Interactive Streamlit Dashboard**:
   ```bash
   python -m streamlit run app/main.py
   ```
   Or using the runner helper:
   ```bash
   python run.py --dashboard
   ```
   Open your browser at `http://localhost:8501`.

---

### Option 2: Run CLI Risk Gatekeeper (CI/CD Mode)

Evaluate a release payload JSON file directly from terminal:

```bash
# Test High Risk Release (Outputs ASCII report and exits with code 1 -> BLOCK)
python cli.py --file sample_data/high_risk_release.json

# Test Low Risk Release (Outputs ASCII report and exits with code 0 -> ALLOW)
python cli.py --file sample_data/low_risk_release.json
```

**Sample Terminal ASCII Output**:
```text
╔══════════════════════════════════════════════════════════╗
║                 RELEASE RISK REPORT                      ║
╠══════════════════════════════════════════════════════════╣
║ Release       : v2.4.1                                   ║
║ Risk Score    : 87.0 / 100                               ║
║ Risk Level    : HIGH                                     ║
║ Deployment    : BLOCK                                    ║
╠══════════════════════════════════════════════════════════╣
║ Key Risk Factors                                         ║
║                                                          ║
║ • Failed Unit/Integration Tests (5 test(s) failed)      ║
║ • Security Vulnerabilities (1 Critical CVE identified)   ║
║ • Critical System Modules Modified (auth, payment)       ║
║ • Test Coverage Drop (Coverage dropped 78% → 61%)        ║
╠══════════════════════════════════════════════════════════╣
║ AI Recommendation                                        ║
║                                                          ║
║ Fix 5 failing unit tests and patch 1 critical CVE       ║
║ before re-attempting deployment.                         ║
╚══════════════════════════════════════════════════════════╝
```

---

### Option 3: Run with Docker & Docker Compose

Build and run the containerized Streamlit dashboard:

```bash
docker-compose -f docker/docker-compose.yml up --build
```
Access at `http://localhost:8501`.

---

### Option 4: Deploy to Kubernetes

Deploy the analyzer to any local Kubernetes cluster (Minikube / Docker Desktop / Kind):

```bash
kubectl apply -f k8s/deployment.yaml
kubectl apply -f k8s/service.yaml
```

---

## 🧪 Running Unit Tests

Run the test suite to verify scoring accuracy and CLI exit codes:

```bash
pytest -v
```

---

## 📁 Repository Structure

```text
risk-analyzer/
├── app/
│   ├── main.py                  # Streamlit Web App Dashboard
│   ├── config.py                # Risk thresholds & scoring weights
│   ├── core/
│   │   ├── risk_calculator.py   # Multi-signal risk scoring engine & ASCII report
│   │   ├── ai_explainer.py      # Dual Gemini LLM & Offline AI synthesizer
│   │   └── models.py            # Pydantic data schemas
│   ├── collectors/              # Data parsers for Git, Pytest, Trivy, SonarQube
│   ├── storage/                 # SQLite release history database
│   └── notifications/           # Slack/Webhook alert notifications
├── sample_data/                 # Pre-configured test payloads (High/Med/Low risk)
├── docker/                      # Dockerfile & Docker Compose
├── k8s/                         # Kubernetes deployment & service manifests
├── .github/workflows/           # GitHub Actions CI/CD quality gate template
├── cli.py                       # CI/CD command-line tool with exit codes (0/1)
├── run.py                       # App launcher script
└── tests/                       # Unit tests
```
