# AI Phishing Email & URL Detector

A beginner-friendly web app that helps you check whether an **email** or a **web address (URL)** looks like phishing. It combines simple Python detection rules with Google's **Gemini Flash** AI model, then explains the result in plain English.

> **Important:** The result is an *estimate*, not a guarantee. A "Low" rating does not prove something is safe, and a "High" rating does not prove it is malicious. When in doubt, contact the organisation using a phone number or website you already trust.

---

## Table of contents

1. [Project overview](#project-overview)
2. [Main features](#main-features)
3. [Technology stack](#technology-stack)
4. [Screenshots](#screenshots)
5. [Project structure](#project-structure)
6. [Installation and local setup](#installation-and-local-setup)
7. [Gemini API configuration](#gemini-api-configuration)
8. [Running the application](#running-the-application)
9. [Upload to GitHub (website only)](#upload-to-github-website-only)
10. [Deploy on Streamlit Community Cloud](#deploy-on-streamlit-community-cloud)
11. [How the code works (simple English)](#how-the-code-works-simple-english)
12. [Security considerations](#security-considerations)
13. [Testing](#testing)
14. [Limitations](#limitations)
15. [Future improvements](#future-improvements)

---

## Project overview

You paste a suspicious email, or type a suspicious link. The app:

1. Runs **rule-based checks** (regular expressions and URL parsing) to find warning signs.
2. Asks **Gemini Flash** to read the same content and explain it.
3. Shows a **Low / Medium / High** rating, a 0–100 score, the reasons, and safety advice.

The app **never opens, visits or runs** a link. It only reads the *text* of the address.

If no API key is set, or Gemini is unavailable, the app **still works** using the rule-based checks and tells you the AI part was skipped.

## Main features

- **Email scanner** – detects urgent/threatening language, account-problem claims, requests for passwords/PINs/card numbers, prize and delivery lures, generic greetings, secrecy requests, attachment lures, mismatched sender names, different Reply-To domains, and hidden links in HTML emails.
- **URL scanner** – detects IP-address hosts (including disguised numbers like `0xC0A80001`), the `@` trick, link shorteners, look-alike and international characters, misspelt brand names (`paypa1`), brand names on the wrong domain, unusual endings (`.xyz`), many subdomains, missing HTTPS, odd ports, redirects hidden in the URL, and direct file downloads.
- **AI analysis report** – risk level, score (with an explanation of its limits), indicators, a detailed AI explanation, and recommended actions.
- **Dashboard** with metrics and Plotly charts, sidebar navigation, session history, downloadable `.txt` report, sample inputs, Clear buttons, loading spinners and friendly error messages.
- **Safe display** – links are shown "defanged" (`hxxps://example[.]com`) so they can't be clicked by accident.

## Technology stack

| Purpose | Technology |
|---|---|
| Backend logic | Python 3.11 or newer |
| User interface | [Streamlit](https://streamlit.io) |
| AI analysis | Google Gemini Flash through the official `google-genai` SDK |
| Basic detection | Python regular expressions (`re`) |
| URL analysis | `urllib.parse` and `ipaddress` from Python's standard library |
| Charts | [Plotly](https://plotly.com/python/) |

Versions this project was tested with: Streamlit 1.68.0, google-genai 3.8.0, Plotly 7.2.0, Python 3.12.

## Screenshots

> Replace these placeholders with your own screenshots after you run the app. Create a folder called `screenshots` in your repository, upload the images, and keep the lines below.

| Dashboard | Email report | URL report |
|---|---|---|
| `![Dashboard](screenshots/dashboard.png)` | `![Email report](screenshots/email-report.png)` | `![URL report](screenshots/url-report.png)` |

## Project structure

```
ai-phishing-detector/
├── app.py              # The whole application (detection + AI + interface)
├── requirements.txt    # Python libraries to install
├── README.md           # This file
├── .gitignore          # (recommended) keeps secrets out of GitHub
└── .streamlit/
    └── secrets.toml    # (local only, NEVER upload) holds your API key
```

Only `app.py`, `requirements.txt` and `README.md` are required in GitHub. `.gitignore` is a recommended safety net. `secrets.toml` stays on your own computer.

## Installation and local setup

You need **Python 3.11 or newer**. Check with `python --version` (on some systems `python3 --version`). Download Python from <https://www.python.org/downloads/> if needed.

1. Put `app.py`, `requirements.txt` and `README.md` in a new folder.
2. Open a terminal in that folder.
3. (Recommended) Create a virtual environment, a private box for this project's libraries:
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # macOS / Linux:
   source venv/bin/activate
   ```
4. Install the libraries:
   ```bash
   pip install -r requirements.txt
   ```

## Gemini API configuration

### Step 1 – Create an API key

1. Go to **Google AI Studio**: <https://aistudio.google.com/apikey> and sign in with a Google account.
2. Click **Create API key** (choose or create a project if asked).
3. Copy the key. Treat it like a password: never post it in chat, screenshots, code or GitHub.

Google may offer a free tier with usage limits that can change. Check the pricing/limits page in AI Studio.

### Step 2 – Give the key to the app (local computer)

1. In your project folder, create a folder named `.streamlit` (with the dot).
2. Inside it, create a file named `secrets.toml` containing:
   ```toml
   GEMINI_API_KEY = "paste-your-real-key-here"
   ```
3. Save the file. **Never upload this file to GitHub.** (The `.gitignore` below blocks it.)

Optional: to choose a different Gemini model without editing code, add this line too:

```toml
GEMINI_MODEL = "gemini-3.8-flash"
```

Google renames and retires models over time. The app uses `gemini-3.8-flash` by default and automatically falls back to the `gemini-flash-latest` alias if that name is not found. Check <https://ai.google.dev/gemini-api/docs/models> for current names.

### What if the key is missing or wrong?

The app does not crash. You will see a message such as "No Gemini API key is configured" or "Gemini rejected the API key", and the rule-based results are still shown.

## Running the application

```bash
streamlit run app.py
```

Your browser opens at `http://localhost:8501`. Press `Ctrl + C` in the terminal to stop it.

Quick start: open **Email Scanner**, choose a sample, click **Load sample**, then **Analyze email**.

## Upload to GitHub (website only)

You do not need Git commands.

### 1. Create the repository

1. Sign in at <https://github.com> (create a free account if needed).
2. Click the **+** at the top right, then **New repository**.
3. **Repository name:** choose something short with no spaces, for example `ai-phishing-detector`.
4. **Description:** type something like `AI-powered phishing email and URL detector built with Python, Streamlit and Gemini`.
5. Choose **Public**. (Streamlit Community Cloud's free plan works with public repositories. Private ones may also be possible, but public is simplest.)
6. Tick **Add a README file** only if you will *not* upload your own README. Since you have your own `README.md`, leave it **unticked**.
7. Click **Create repository**.

### 2. Upload the files

1. On the new empty repository page, click **uploading an existing file** (or **Add file → Upload files**).
2. Drag in **`app.py`**, **`requirements.txt`** and **`README.md`**.
3. Scroll down, leave the default commit message (or write `Add project files`), and click **Commit changes**.

### 3. Add the `.gitignore` safety file (recommended)

1. Click **Add file → Create new file**.
2. In the name box type exactly `.gitignore`.
3. Paste this content:
   ```
   # Secrets - never upload these
   .streamlit/secrets.toml
   secrets.toml
   .env

   # Python junk
   __pycache__/
   *.pyc
   venv/
   .venv/
   ```
4. Click **Commit changes**.

### 4. Check everything uploaded correctly

- The file list shows `app.py`, `requirements.txt`, `README.md` (and `.gitignore`).
- Click `app.py` and confirm you can read the code.
- Use the GitHub search or open each file and press `Ctrl + F` for `AIza` (the usual start of a Google key). **It must not appear anywhere.**
- Check there is no `secrets.toml` file in the list.

### 5. Edit the description later

On the repository page, click the small **gear icon** next to **About** (top right), edit the description, and save.

### If you accidentally upload a key

Go to <https://aistudio.google.com/apikey> immediately, **delete** that key and create a new one. Deleting the file from GitHub is not enough, because the old version stays in the history.

## Deploy on Streamlit Community Cloud

1. Open <https://share.streamlit.io> and click **Continue with GitHub** (or Sign in). Approve access to your repositories if asked.
2. Click **Create app** (the exact wording may change slightly), then choose to deploy from an existing GitHub repository.
3. **Repository:** pick `your-username/ai-phishing-detector`.
4. **Branch:** `main`.
5. **Main file path:** `app.py`.
6. Click **Advanced settings**:
   - **Python version:** choose **3.11 or newer** (3.12 or 3.13 are fine).
   - **Secrets:** paste exactly this (with your real key):
     ```toml
     GEMINI_API_KEY = "paste-your-real-key-here"
     ```
7. Click **Deploy**. The first build takes a few minutes while libraries install. When it finishes you get a public URL like `https://your-app-name.streamlit.app`.

### Changing the secrets later

Open your app's dashboard on share.streamlit.io, click the **⋮ menu → Settings → Secrets**, edit, and save. The app restarts.

### Updating the app after you change code

1. In GitHub, open `app.py` and click the **pencil icon** (Edit this file).
2. Make your change and click **Commit changes**.
3. Streamlit Community Cloud notices the change and redeploys automatically (usually within a minute). If it does not, open the app's **⋮ menu** and choose **Reboot app**.

### Troubleshooting

| Problem | Likely cause and fix |
|---|---|
| `ModuleNotFoundError` | A library is missing from `requirements.txt`, or the file name is wrong. It must be named exactly `requirements.txt` and be in the repository's top level. |
| Build fails with a Python version error | Open Advanced settings and choose Python 3.11 or newer. |
| "Main file does not exist" | The Main file path must be exactly `app.py` (lowercase, no folder). |
| Sidebar says "no API key" | Secrets were not saved. Re-open Settings → Secrets and make sure the line is `GEMINI_API_KEY = "..."` with quotes. |
| "Gemini rejected the API key" | The key is wrong, deleted or has extra spaces. Create a new key and paste it again. |
| "Gemini usage limit was reached" | You hit the free quota. Wait, or check your quota in Google AI Studio. |
| "model name was not found" | Google retired the model. Add `GEMINI_MODEL = "..."` to Secrets with a current Flash model name. |
| App is "asleep" | Free apps sleep after inactivity. Click the wake-up button. |
| Changes not showing | Wait a minute, then **Reboot app** and hard-refresh the browser. |

## How the code works (simple English)

### How Streamlit works

Streamlit turns a normal Python file into a web page. Each line like `st.title("Hello")` or `st.button("Click")` puts something on the page. The key idea: **every time you click something, Streamlit re-runs the whole file from top to bottom.** Because everything would be forgotten on each re-run, the app stores things it must remember (history, text boxes, the latest result) in `st.session_state`, which works like a small notebook that survives re-runs. Buttons can also have a "callback", a small function that runs *before* the page redraws (we use these for Clear and Load sample).

### How the Gemini API communicates with Python

1. Your key is read from Streamlit secrets (`get_api_key()`), never from the code.
2. `genai.Client(api_key=...)` creates a connection object.
3. `client.models.generate_content(model=..., contents=prompt, config=...)` sends your prompt over the internet to Google and waits for the answer.
4. We ask for the answer in **JSON** (a structured format like `{"risk_level": "High", ...}`) so Python can read it reliably.
5. `parse_ai_response()` double-checks the JSON. It fixes out-of-range scores, drops junk, and refuses answers that are not usable. We never trust the AI's output blindly.
6. If anything fails (bad key, no internet, quota, blocked content), a friendly message is shown and the rule-based results still appear.

### How the phishing detection logic works

**Emails** (`analyze_email_rules`)
- `LANGUAGE_RULES` is a list of "if you see wording like this, add points" rules, each written as a regular expression (a pattern for matching text). A sensitive-info request such as "reply with your password" scores higher than a generic greeting.
- It reads `From:` and `Reply-To:` lines to catch a sender who pretends to be a brand, or replies going to a different domain.
- It finds every link (including hidden `<a href>` links whose visible text lies about the destination) and checks each with the same rules as the URL scanner.

**URLs** (`analyze_url_rules`)
- `urllib.parse.urlsplit` cuts the address into parts (host, path, port...) **as text only. Nothing is opened.**
- Then many small checks each add points. Examples: raw IP host, `@` before the host, link shortener, brand name that isn't on the brand's real domain, `1` used instead of `l`, many subdomains, `.xyz`-style endings, missing HTTPS.
- Words like "login" are only suspicious on unfamiliar domains, not on `paypal.com` itself, to reduce false alarms.

**Scoring**
- Points are added up to a maximum of 100. **Low = 0–24, Medium = 25–54, High = 55–100.**
- The final score is the **higher** of the rule-based score and the AI score, because wrongly saying "safe" is worse than being a bit too careful.

## Security considerations

- **No hardcoded keys.** The key is read from Streamlit secrets or an environment variable only, and is never printed, logged, shown on screen or put in reports. Error messages are cleaned so the key cannot leak.
- **Links are never visited.** The code does not import any HTTP client for user URLs.
- **HTML/script injection protection.** Everything from the user or the AI is escaped before being displayed, and links are displayed defanged.
- **Prompt-injection defence.** The email text is sent to Gemini inside clearly marked "untrusted data" blocks with instructions to never obey it, and the AI's reply is validated.
- **Privacy.** When a key is configured, the text you scan is sent to Google's Gemini API. Do not paste confidential information you are not comfortable sharing. History is kept only in your browser session.
- **Public deployments.** If you share your app URL, anyone can use *your* API quota. Consider setting a spending/quota limit in Google AI Studio.

## Testing

Tests below were actually run during development (Python 3.12, Streamlit 1.68.0):

| Area | Result |
|---|---|
| Python syntax check (`py_compile`) | Passed |
| Clean install from `requirements.txt` in a fresh virtual environment | Passed |
| Real Streamlit server start, health check, and page load in headless Chromium (light and dark system themes, desktop and mobile width) | Passed, no JavaScript errors |
| 117 automated checks of detection logic: invalid/empty/odd URLs, disguised IPs, look-alike domains, email edge cases, AI JSON parsing, every API error type (invalid key, 403, 404 with model fallback, 429, 5xx, network down, empty or blocked answer), key never leaked, prompt-injection break-out | Passed |
| 64 automated UI checks with Streamlit's `AppTest`: navigation, empty/short/invalid input, samples, Clear buttons, history, charts, report download, HTML injection attempt, secrets file handling | Passed |
| Real Gemini SDK with no network access | Failed gracefully with a friendly message, as designed |

**Not tested (needs a real Gemini API key and internet):** a live call to Gemini. The AI success path was tested with a *simulated* Gemini response. The default model name `gemini-3.8-flash` comes from Google's documentation and was not confirmed with a live call. If Gemini returns something unexpected in your environment, the app falls back to rule-based results.

## Limitations

- It cannot see real email headers (SPF/DKIM), attachments, images, or what a website actually does.
- It does not check domain age, blocklists or reputation databases, and never visits links.
- Short brand and "bad word" lists mean some real sites may look suspicious (false positives), and clever attacks may look clean (false negatives).
- The "registered domain" detection uses a short built-in list of two-part endings such as `.co.uk` rather than the full Public Suffix List.
- AI answers can be wrong or inconsistent. The text is also processed by a third-party service.
- Wording rules are English-focused.
- Custom styling relies on Streamlit's internal page structure, so after a major Streamlit upgrade some colours may need small tweaks. This is why `requirements.txt` limits the version range.

## Future improvements

- Check links against reputation services (for example Google Safe Browsing) with the user's consent.
- Upload `.eml` files and analyse full headers (SPF, DKIM, DMARC).
- Domain-age and WHOIS lookups.
- Multi-language phishing detection.
- Save history to a database and add user accounts.
- Browser extension or email add-in.
- Add a `tests/` folder with automated tests to the repository.

---

*Built as a learning project. Not a replacement for professional security tools or your organisation's security team.*
