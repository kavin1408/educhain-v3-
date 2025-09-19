# EduChain (Flask)

Minimal certificate management with SHA256-based verification.

## Setup

1. Create venv and install deps:
```bash
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
```

2. Run:
```bash
python app.py
```

Open http://127.0.0.1:5000

Uploads in `static/certs/`. Hash: SHA256(student_id + certificate_name + timestamp).
