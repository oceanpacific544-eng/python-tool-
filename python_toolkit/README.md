# NumTrace-DF: Telecom OSINT, CDR Link Analysis & Digital Forensics Framework

Cross-platform (Windows, Linux, Android Termux) CLI and Dark-Mode Flask Web Dashboard featuring offline `phonenumbers` metadata, configurable HLR/MNP portability hooks, non-intrusive WhatsApp/Telegram & breach-exposure pivots, batch CSV/XLSX enrichment, CDR link analysis with night-activity anomaly detection (`00:00–04:59`), Vis.js interactive node-graph visualization, hash-chained SQLite auditing (`forensic_audit.db`), and SHA-256 stamped PDF/JSON reports.

## Complete Directory Tree

```text
python_toolkit/
├── app.py                     # Dual-mode Rich CLI & Flask Web Backend
├── core/
│   ├── __init__.py
│   ├── metadata_hlr.py        # Offline phonenumbers metadata, HLR/MNP API hook & Risk Score
│   ├── osint_pivot.py         # Non-intrusive WhatsApp/Telegram & breach-exposure pivots
│   ├── cdr_engine.py          # Batch CSV/XLSX enrichment & CDR night-activity link analysis
│   └── forensics_report.py    # Hash-chained SQLite audit DB & SHA-256 PDF/JSON exporter
├── templates/
│   └── dashboard.html         # Dark-mode Web UI with Vis.js Network interactive node graph
├── tests/
│   └── test_analyzer.py       # Automated mocked unit tests
├── sample_numbers.csv         # Viva-ready batch dataset
├── sample_cdr.csv             # Viva-ready CDR dataset with 00:00-04:59 anomalies
├── requirements.txt
└── README.md
```

## Installation & Execution Commands

### Windows (CMD / PowerShell)
```powershell
cd python_toolkit
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Single investigation + PDF forensic report
python app.py --number +919876543210 --region IN --case-id CASE-2026-01 --investigator "Examiner" --export pdf

# Batch enrichment & CDR night-activity analysis
python app.py --batch sample_numbers.csv --export json
python app.py --cdr sample_cdr.csv --export pdf

# Launch Web Dashboard
python app.py --web --port 5000
```

### Linux (Ubuntu / Debian / Kali)
```bash
cd python_toolkit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python3 app.py --number +919876543210 --region IN --export pdf
python3 app.py --cdr sample_cdr.csv --export json
python3 app.py --web --port 5000
```

### Android (Termux)
```bash
pkg update && pkg upgrade -y
pkg install python -y
cd python_toolkit
pip install phonenumbers requests rich Flask pytest
# Optional: pip install reportlab openpyxl (built-in pure-Python PDF 1.4 fallback works without C compilers)

python app.py --number +919876543210 --region IN --export pdf
python app.py --cdr sample_cdr.csv
python app.py --web --host 127.0.0.1 --port 5000
```

## Ethical & Legal Compliance Note (College Capstone Report)

NumTrace-DF is strictly designed for authorized academic Digital Forensics education, incident triage, and lawful OSINT analysis. It relies solely on public ITU-T numbering allocations (`libphonenumber`), passive deep-link surfaces (zero OTPs, zero brute-force, zero unauthorized scraping), and investigator-supplied CSV/CDR files. Accessing live Call Detail Records (CDR), Subscriber Detail Records (SDR), or cell-tower dumps requires formal judicial authorization (e.g., Section 91 CrPC / BNSS & Section 69 IT Act in India, ECPA warrants in the US) and full compliance with GDPR/DPDP data-minimization standards.
