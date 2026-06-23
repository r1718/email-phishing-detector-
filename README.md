# CyberGuard Phishing Detector

A low-to-medium complexity phishing detection demo with a professional cybersecurity theme, advanced email logic, and a modern web interface.

The app analyzes email text for:
- suspicious keywords and phishing phrases
- brand impersonation clues
- malicious or unusual URLs
- urgency, financial lure, and invoice indicators

Quick start

1. Create a virtual environment and install dependencies:

```bash
python -m venv venv
venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

2. Run CLI analyzer:

```bash
python detector.py
```

3. Run web demo:

```bash
set FLASK_APP=app.py
flask run
```

Files

- `detector.py` - core detection logic and CLI
- `app.py` - Flask web interface
- `templates/index.html` - cybersecurity themed UI
- `requirements.txt` - Python dependencies

License: MIT
