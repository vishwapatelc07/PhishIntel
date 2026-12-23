# 🛡️ PhishIntel
### Phishing Email Investigation & Threat Intelligence Platform

## 📌 Project Overview

PhishIntel is a Python-based cybersecurity project designed to investigate suspicious emails and identify potential phishing indicators.

The platform analyzes email headers, extracts URLs, domains and IP addresses, examines attachments, and integrates external threat-intelligence services to support phishing investigations.

It provides a multi-page Streamlit dashboard where users can upload `.eml` files, view investigation results, assess email risk and download JSON reports.

## ✨ Key Features

- **Email Parsing:** Extracts sender, recipient, subject, date and email content.
- **IOC Extraction:** Identifies URLs, domains and IP addresses.
- **Email Header Analysis:** Examines SPF, DKIM, DMARC results and Reply-To mismatches.
- **Attachment Analysis:** Extracts attachment details and calculates SHA-256 hashes.
- **Threat Intelligence:** Integrates VirusTotal, URLhaus and AbuseIPDB.
- **Risk Assessment:** Calculates a rule-based risk score and classifies investigation findings.
- **Interactive Dashboard:** Provides separate Overview, Investigation, Email Analysis and IOC Analysis pages.
- **JSON Reporting:** Generates downloadable investigation reports.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core development |
| Streamlit | Interactive dashboard |
| Requests | API communication |
| Python-dotenv | Environment variable management |
| VirusTotal API | Indicator reputation checks |
| URLhaus API | Malicious URL intelligence |
| AbuseIPDB API | IP reputation checks |
| SHA-256 | Attachment hashing |
| JSON | Investigation report storage |

## 🏗️ Project Structure

```text
PhishIntel/
│
├── dashboard/
│   ├── __init__.py
│   ├── overview.py
│   ├── email_analysis.py
│   ├── ioc.py
│   └── investigation.py
│
├── modules/
│   ├── email_parser.py
│   ├── ioc_extractor.py
│   ├── header_analyzer.py
│   ├── attachment_analyzer.py
│   ├── threat_intelligence.py
│   └── risk_engine.py
│
├── sample_emails/
├── reports/
├── app.py
├── main_pipeline.py
├── requirements.txt
├── .env
└── .gitignore
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_REPOSITORY_URL
cd PhishIntel
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment

Windows:

```bash
venv\Scripts\activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure API keys

Create a `.env` file in the project root:

```dotenv
VIRUSTOTAL_API_KEY=your_virustotal_key
URLHAUS_AUTH_KEY=your_urlhaus_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
```

Never upload your `.env` file or API keys to GitHub.

### 6. Run the application

```bash
streamlit run app.py
```

Open the local dashboard:

```text
http://localhost:8501
```

## 🔍 How PhishIntel Works

1. Upload an email file in `.eml` format.
2. Extract email information using the email parser.
3. Identify URLs, domains and IP addresses.
4. Analyze email headers and authentication results.
5. Examine attachments and calculate SHA-256 hashes.
6. Query external threat-intelligence services for supported indicators.
7. Calculate the risk score using the risk engine.
8. Display results through the Streamlit dashboard.
9. Download the investigation report in JSON format.

## 📊 Risk Assessment

PhishIntel uses predefined weights to calculate a risk score between 0 and 100.

| Score | Risk Level |
|---|---|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

These are project-defined heuristic thresholds and do not represent standardized industry classifications or the probability of an attack.

## 📸 Dashboard Screenshots

Screenshots of the following sections will be added:

- Overview Dashboard
- Email Investigation
- Email Analysis
- IOC Analysis
- Investigation Results

## 🔮 Future Improvements

- Machine-learning-based phishing email classification.
- Enhanced attachment analysis.
- Additional threat-intelligence integrations.
- Investigation history and database storage.
- Advanced dashboard visualizations.

## ⚠️ Disclaimer

This project is developed for educational and defensive cybersecurity purposes.

External threat-intelligence services may receive submitted indicators. Use authorized and sanitized test emails, and avoid submitting confidential information.

PhishIntel provides investigation support; its risk score should not be considered a definitive security verdict.
