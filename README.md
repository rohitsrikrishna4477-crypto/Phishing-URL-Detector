# Phishing URL Detector

A beginner-friendly Flask app that checks pasted URL text for common phishing
warning signs. The app does not visit or fetch the URL, and it does not use a
database or require a login.

## What it checks

- URL longer than 75 characters
- An `@` symbol
- An IP address used instead of a domain name
- More than 3 hyphens in the domain name
- More than 4 dots in the URL
- The words `login`, `verify`, `secure`, `account`, `update`, `free`, `bank`,
  or `password`
- HTTP instead of HTTPS

Each warning sign adds 1 point. A URL with 0–1 points is labeled **Safe**, 2–3
points is **Suspicious**, and 4 or more points is **Dangerous**. This is only a
basic text-based check; a low score does not guarantee that a website is safe.

## Install and run on Windows

Open PowerShell in this folder and run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

If PowerShell blocks virtual environment activation, run this command once in
the same PowerShell window, then activate the environment:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
```

Open <http://127.0.0.1:5000> in your browser. Press `Ctrl+C` in PowerShell to
stop the app.
