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

## LLM Performance (RTX 4060 Laptop, 8 GB)

The sanitizer agent was the bottleneck: every record is a Mistral-7B call, run one at a time. Benchmarked on 50 synthetic records with `benchmarks/bench_llm.py`.

![LLM benchmark](benchmarks/results/llm_benchmark.png)

| Run | Records/min | Speedup | Latency p50 / p95 | Output tokens | Valid JSON | VRAM |
|---|---|---|---|---|---|---|
| Baseline (original prompt, sequential) | 9.5 | 1.0× | 5.5 s / 9.9 s | 320 | 98% | 4.6 GB |
| Structured output, sequential | 13.8 | 1.5× | 4.4 s / 4.7 s | 220 | 100% | 4.6 GB |
| Original prompt, 4 parallel | 32.2 | 3.4× | 7.0 s / 9.5 s | 286 | 100% | 5.4 GB |
| **Structured output, 4 parallel** | **41.2** | **4.4×** | 5.5 s / 6.2 s | 220 | 100% | 5.4 GB |

What the numbers say:

- **Decoding is the whole cost.** Time to first token is ~0.1 s; the rest is the model writing ~320 tokens at ~51 tokens/s. The default Ollama model is already 4-bit, so the lever is fewer output tokens and more of them in flight, not more quantisation.
- **Structured output** (JSON schema + a tighter prompt) cut output by 31%, halved p95 latency and fixed the 2% of records whose JSON didn't parse.
- **4 parallel sequences** (`OLLAMA_NUM_PARALLEL=4`) used ~0.8 GB more VRAM and lifted aggregate decode from ~52 to ~166 tokens/s.
- **Next:** most of the remaining 220 tokens are the model rewriting the whole log. The regex sanitizer already masks cards at ~110k records/s, so the LLM only needs to return violations, and only for records the rules flag.

Raw results: [`benchmarks/results/`](benchmarks/results/).

## Reporting

The system produces:

*   **JSON Reports:** Machine-readable outputs for integration with other systems or for programmatic analysis.
*   **PDF Compliance Reports:** Professional, human-readable documents suitable for auditors, compliance officers, and management, detailing violations and explanations.