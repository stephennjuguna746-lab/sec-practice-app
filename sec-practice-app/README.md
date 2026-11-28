# Security Practice Lab

A small, deliberately vulnerable Flask web app for practicing cybersecurity
fundamentals — **with a built-in AI tutor** that gives staged hints and
explains each vulnerability once you find it. Runs entirely on your own
phone via Termux. No internet, no API key, no cost.

**Run this locally only.** Never expose it to a public network — it
contains real, working vulnerabilities on purpose, for learning.

## What's inside

Three challenges, each with a **vulnerable** mode (find the bug) and a
**fixed** mode (study the correct code):

1. **SQL Injection** — log in as admin without the password, by breaking a
   login form that builds SQL from raw string concatenation.
2. **Stored XSS** — get a comment box to run your own JavaScript for other
   visitors.
3. **Broken Authentication** — forge a valid login session by exploiting
   predictable, secretless session tokens.

A tutor button (bottom-right of every challenge page) gives you hints one
step at a time, then explains exactly why the bug works and how the fixed
version closes it. It's rule-based — no internet connection or API key
needed — but the code is structured so you can swap in a real LLM call
later if you ever get API access (see "Extending the tutor" below).

## Setup on Android (Termux)

1. Install Termux from F-Droid (the Play Store version is outdated).
2. In Termux:
   ```
   pkg update && pkg upgrade
   pkg install python
   pip install -r requirements.txt
   ```
3. Get the project onto your phone — easiest way is via GitHub:
   ```
   pkg install git
   git clone <your-repo-url>
   cd sec-practice-app
   ```
   (Or copy the files over with Termux's storage access / a USB cable if
   you're not using git yet.)
4. Run it:
   ```
   bash run.sh
   ```
5. Open **http://127.0.0.1:5000** in your phone's browser. Keep Termux
   running in the background while you use it.

Storage footprint: well under 50MB (Flask + Python standard library + a
tiny SQLite file). RAM usage is minimal — this comfortably fits your 2GB+
RAM / 2.4GB storage constraints with a lot of room to spare.

## Using it

- Start in **vulnerable mode** on each challenge page and try to break it
  yourself first.
- Tap the **💬 Tutor** button if you're stuck — it gives one hint at a
  time ("Next hint"), and once you've cracked the challenge, tap
  **"Explain the fix"** to understand why it worked and how to prevent it.
- Switch to **fixed mode** and try the same attack — it should no longer
  work. Open `app.py` and compare the vulnerable vs. fixed code paths for
  each route to see exactly what changed.

## Project structure

```
sec-practice-app/
├── app.py              # Flask app: routes, challenges, tutor hint API
├── templates/
│   ├── base.html        # shared layout, styling, tutor panel JS
│   ├── home.html
│   ├── sqli.html
│   ├── xss.html
│   └── authn.html
└── lab.db               # SQLite database (created on first run)
```

## Extending the tutor with a real AI model later

The hint logic lives entirely in the `TUTOR` dict and the
`/api/tutor/<challenge>` route in `app.py`. If you ever get access to a
free-tier LLM API, you can swap the fixed staged hints for a live call:
send the challenge name + the student's current stage + what they've
tried so far as context, and return the model's response in the same
JSON shape (`{"title", "message", "stage", "has_more"}`). Nothing else in
the app needs to change — the frontend just displays whatever the
endpoint returns.

## Adding more challenges

Each challenge is self-contained: a route pair (`GET` page + `POST`
action), a template, and an entry in the `TUTOR` dict. Good next additions
if you want to expand scope later: insecure file upload, command
injection, insecure direct object references (IDOR), CSRF.

## Project-ready additions

- `requirements.txt` pins the supported Flask major version.
- `.gitignore` excludes the generated SQLite database, virtual environments,
  and Python cache files.
- The database is initialized automatically when the app is imported or run.
- `debug=False` and `127.0.0.1` are used for the local launch.
- `tests/test_app.py` contains smoke tests for pages, tutor hints, and the
  fixed SQL-injection path. Run with `python -m unittest discover -s tests`.

**Important:** The vulnerable challenges intentionally demonstrate unsafe
behavior. Do not host this application publicly or use it with real accounts,
personal information, or production data.
