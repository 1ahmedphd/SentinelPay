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

The sanitizer agent was the bottleneck: every record was a Mistral-7B call that rewrote the whole log, one record at a time. Benchmarked with `benchmarks/bench_llm.py`.

![LLM benchmark](benchmarks/results/llm_benchmark.png)

| Run | Records/min | Speedup | Latency p50 / p95 | Output tokens | Valid JSON |
|---|---|---|---|---|---|
| Baseline (original prompt, sequential) | 9.5 | 1.0× | 5.5 s / 9.9 s | 320 | 98% |
| Structured output, sequential | 13.8 | 1.5× | 4.4 s / 4.7 s | 220 | 100% |
| Original prompt, 4 parallel | 32.2 | 3.4× | 7.0 s / 9.5 s | 286 | 100% |
| Structured output, 4 parallel | 41.2 | 4.3× | 5.5 s / 6.2 s | 220 | 100% |
| Hybrid, sequential | 83.6 | 8.8× | 0.7 s / 1.1 s | 31 | 100% |
| **Hybrid, 4 parallel** | **200.8** | **21×** | 1.1 s / 1.9 s | 31 | 100% |

Baseline, structured and original-prompt runs used 50 records; hybrid runs used 100 seeded records. All on Mistral-7B Q4 via Ollama, ~4.6–5.4 GB VRAM.

**Hybrid** means the regex sanitizer does the card masking (~0.002 s for all 100 records) and the LLM only returns the list of violations, under a JSON schema. Output drops from ~220 tokens to ~31, so each record is decode-cheap and four run in parallel.

### Detection quality (CVV-in-log, 100 seeded records, 11 contain a CVV)

| Run | Precision | Recall |
|---|---|---|
| Structured output, 4 parallel | 12% | 100% |
| **Hybrid, 4 parallel** | **100%** | **100%** |

The faster design is also the more accurate one. When the model had to rewrite the log, it flagged "CVV in log" on nearly every record. Asked only for violations, it flagged exactly the 11 that had one. Eleven positives is a small sample, so treat the precision number as indicative.

What the numbers say:

- **Decoding is the whole cost.** Time to first token is ~0.1 s; everything else is the model writing tokens at ~50/s. The default model is already 4-bit, so the levers are fewer output tokens and more sequences in flight.
- **Don't make the LLM do what a regex does.** Masking moved to deterministic code that runs at ~110k records/s, and the LLM kept the judgment work.
- **Parallel sequences** (`OLLAMA_NUM_PARALLEL=4`) cost ~0.8 GB more VRAM and multiplied aggregate throughput by 2.4–3.4×.

Raw results: [`benchmarks/results/`](benchmarks/results/).

## Reporting

The system produces:

*   **JSON Reports:** Machine-readable outputs for integration with other systems or for programmatic analysis.
*   **PDF Compliance Reports:** Professional, human-readable documents suitable for auditors, compliance officers, and management, detailing violations and explanations.