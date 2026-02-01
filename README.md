# AI-Powered Unified Threat Detection & Security Intelligence Platform

A comprehensive, explainable, and multi-layer threat detection system that identifies phishing, malicious URLs, API abuse, and application-level attacks.

## 🚀 Features

- **Phishing Detection**: Analyzes emails, SMS, and messages for social engineering patterns
- **URL & Domain Analysis**: Detects malicious URLs, typosquatting, and suspicious domains
- **API Abuse Detection**: Monitors abnormal API usage and unauthorized access
- **Application Threat Scanning**: Identifies SQL injection, XSS, and OWASP Top 10 vulnerabilities
- **AI-Powered Explanations**: Provides human-readable risk assessments
- **Unified Risk Scoring**: Combines multiple threat vectors into a single intelligence platform

## 📋 Requirements

- Python 3.8+
- pip (Python package manager)

## 🛠️ Installation

1. **Clone the repository**
```bash
git clone https://github.com/yourusername/ai-threat-detection.git
cd ai-threat-detection
```

2. **Create a virtual environment** (recommended)
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Download NLTK data** (required for NLP processing)
```bash
python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords'); nltk.download('wordnet')"
```

## 📊 Dataset Setup

### Download Datasets from Kaggle

1. **Install Kaggle CLI**
```bash
pip install kaggle
```

2. **Setup Kaggle API credentials**
   - Go to [Kaggle Account Settings](https://www.kaggle.com/settings)
   - Click "Create New API Token"
   - Save the `kaggle.json` file to `~/.kaggle/kaggle.json`
   - On Linux/Mac: `chmod 600 ~/.kaggle/kaggle.json`

3. **Download Datasets**
```bash
# Phishing Email Dataset
kaggle datasets download -d subhajournal/phishingemails -p data/raw/
unzip data/raw/phishingemails.zip -d data/raw/phishing_emails/

# Phishing URL Dataset
kaggle datasets download -d sid321axn/malicious-urls-dataset -p data/raw/
unzip data/raw/malicious-urls-dataset.zip -d data/raw/phishing_urls/
```

## 🏗️ Project Structure

```
ai-threat-detection/
├── data/
│   ├── raw/              # Raw datasets from Kaggle
│   ├── processed/        # Processed datasets
│   └── models/           # Trained model files
├── src/
│   ├── __init__.py
│   ├── modules/
│   │   ├── __init__.py
│   │   ├── phishing_detector.py
│   │   ├── url_analyzer.py
│   │   ├── api_monitor.py
│   │   └── app_scanner.py
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── risk_scoring.py
│   │   └── explainer.py
│   └── main.py
├── notebooks/
│   └── exploratory_analysis.ipynb
├── tests/
│   └── test_modules.py
├── app/
│   ├── dashboard.py      # Streamlit dashboard
│   └── api.py           # FastAPI REST service
├── requirements.txt
├── setup.py
├── .gitignore
└── README.md
```

## 🚀 Quick Start

### 1. Train the Models
```bash
python src/main.py --mode train
```

### 2. Run Web Dashboard
```bash
streamlit run app/dashboard.py
```

### 3. Run REST API Service
```bash
uvicorn app.api:app --reload
```

## 💻 Usage Examples

### Phishing Detection
```python
from src.modules.phishing_detector import PhishingDetector

detector = PhishingDetector()
result = detector.analyze("Urgent! Your account will be locked. Click here immediately!")
print(result)
```

### URL Analysis
```python
from src.modules.url_analyzer import URLAnalyzer

analyzer = URLAnalyzer()
result = analyzer.check_url("http://suspicious-site.com")
print(result)
```

### API Request
```bash
curl -X POST "http://localhost:8000/api/analyze" \
  -H "Content-Type: application/json" \
  -d '{"text": "Your package is waiting. Confirm delivery here: bit.ly/xyz"}'
```

## 📈 Evaluation Metrics

The system is evaluated using:
- Accuracy
- Precision
- Recall
- F1-Score
- ROC-AUC
- False Positive Rate

## 🔮 Future Enhancements

- Real-time monitoring and alerting
- Browser extension integration
- Multilingual threat detection
- Enterprise SOC integration
- Threat intelligence feed integration

## 📝 License

MIT License

## 🤝 Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## 👥 Authors

- Your Name

## 🙏 Acknowledgments

- PhishTank for URL datasets
- Kaggle community for phishing datasets
- OWASP for security guidelines
