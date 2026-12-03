# Secure LLM Agent for PCI-Compliant Card Transaction Intelligence

## Project Overview

The Secure LLM Agent for PCI-Compliant Card Transaction Intelligence is a sophisticated system designed to enhance security, ensure compliance, and provide actionable insights from simulated card transaction logs. Leveraging Large Language Models (LLMs), this project automates the process of data ingestion, sanitization, risk analysis, and comprehensive compliance reporting, making it an invaluable tool for organizations handling sensitive payment data.

## Key Features

The system is built around a multi-agent architecture, each specialized in a critical aspect of transaction intelligence:

1.  **Data Sanitization Agent:**
    *   **Purpose:** Ensures data privacy and compliance by meticulously identifying and removing Payment Account Numbers (PAN) and masking Personally Identifiable Information (PII) from ingested transaction logs.
    *   **Benefit:** Reduces the risk of data breaches and supports adherence to PCI DSS requirements.

2.  **Risk Analysis Agent:**
    *   **Purpose:** Employs advanced analytical techniques, powered by LLMs, to detect anomalies, identify potential fraud patterns, and flag suspicious transactions within the sanitized data.
    *   **Benefit:** Proactively identifies and mitigates financial risks, enhancing the security posture of transaction processing.

3.  **Compliance Explanation Agent:**
    *   **Purpose:** Generates clear, human-readable compliance reports that explain PCI DSS violations, their implications, and recommended remediation steps.
    *   **Benefit:** Simplifies complex compliance documentation, facilitates auditing, and aids in rapid decision-making for compliance officers.

## Architecture

The project employs a robust and integrated architecture:

*   **Data Ingestion:** Simulated card transaction logs serve as the input, designed to mimic real-world scenarios.
*   **Central LLM Integration (`ollama_client.py`):** A core component that provides intelligent capabilities to all agents, enabling sophisticated data processing, analysis, and natural language generation.
*   **Automated Pipeline:** All agents are seamlessly integrated into an automated pipeline, ensuring a smooth flow of data from ingestion through analysis to final reporting.
*   **Comprehensive Reporting:** The system generates detailed reports in both JSON and PDF formats, offering flexible options for data consumption and presentation.

## Getting Started

### Requirements

- Python 3.11+
- [Ollama](https://ollama.com) running locally with these models:
  - `mistral:7b-instruct` (data sanitization): `ollama pull mistral:7b-instruct`
  - `sentinel-risk-analyzer` and `sentinel-compliance-explainer`: custom models built from Modelfiles
- A LaTeX distribution (TeX Live or MiKTeX) for the PDF report

```bash
pip install -r requirements.txt
python data/generate_synthetic_data.py   # writes transactions.json
streamlit run app.py                     # UI
python main.py                           # or run the pipeline from the command line
```

## Tests and Benchmarks

```bash
pip install pytest
pytest tests                              # sanitizer and risk-rule tests
python benchmarks/bench_sanitizer.py      # 10,000 synthetic records
```

The regex PAN sanitizer recognises Visa (incl. 19-digit), Mastercard (incl. 2-series), Amex, Discover, JCB, Diners and Maestro, and masks any other Luhn-valid 12–19 digit number. On 30,000 synthetic records (3 seeds) it leaves **0 card numbers unmasked** and alters **0 non-card fields**, at about **110,000 records/s** on a single CPU core.

## Reporting

The system produces:

*   **JSON Reports:** Machine-readable outputs for integration with other systems or for programmatic analysis.
*   **PDF Compliance Reports:** Professional, human-readable documents suitable for auditors, compliance officers, and management, detailing violations and explanations.