from flask import Flask, render_template, request, redirect, url_for, session, jsonify, send_file
from datetime import datetime
from ml.serve import SpamModel
from io import BytesIO
import matplotlib
matplotlib.use("Agg")  # render images on server
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.metrics import roc_curve, auc, precision_recall_curve, ConfusionMatrixDisplay
import os
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import msal
import requests
import numpy as np
import matplotlib.ticker as mtick

app = Flask(__name__)
app.secret_key = os.urandom(24)  # For demo – in production this should be fixed

DATABASE = 'spam_scanner.db'

# -------------------------------
# ML model setup
# -------------------------------

# Load the spam model once when the app starts
spam_model = SpamModel()

# In-memory stats for the dashboard tiles
SCAN_STATS = {
    "emails_scanned": 0,
    "spam_found": 0,
    "last_scan": None,
}


# =========================
# Microsoft OAuth settings
# =========================
MS_CLIENT_ID = "44ab1198-c072-4ebf-8509-a20e466bf12e"
MS_TENANT_ID = "adbcaa49-5d68-4069-b38c-72190dabfbac"
MS_CLIENT_SECRET = "JQw8Q~eX35csTizEUqlCVOIIN9jySD5q~zqtfbnW"
MS_REDIRECT_URI = "http://localhost:5000/outlook/callback"

MS_AUTHORITY = f"https://login.microsoftonline.com/common"
MS_SCOPES = ["User.Read", "Mail.Read"]


def _load_token_cache():
    # For this project, we don't persist the MSAL cache between runs.
    return msal.SerializableTokenCache()


def _save_token_cache(cache: msal.SerializableTokenCache):
    # In a real app, you'd persist this somewhere.
    # Here, we just keep it in memory.
    pass


def _msal_app(cache=None):
    return msal.ConfidentialClientApplication(
        MS_CLIENT_ID,
        authority=MS_AUTHORITY,
        client_credential=MS_CLIENT_SECRET,
        token_cache=cache
    )


def _get_accounts(app_obj):
    try:
        return app_obj.get_accounts()
    except Exception:
        return []


# -------------------------------
# DB helpers
# -------------------------------

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with app.app_context():
        conn = get_db()
        cursor = conn.cursor()

        # Users table: simple username + password_hash
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        ''')

        # Stats table for cumulative scans
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                total_scanned INTEGER DEFAULT 0,
                total_spam INTEGER DEFAULT 0,
                last_scan_time TEXT DEFAULT 'N/A',
                average_confidence REAL DEFAULT 0.0
            )
        ''')

        # Detailed history of manual scans
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                is_spam INTEGER NOT NULL,
                confidence REAL NOT NULL
            )
        ''')

        # Make sure there is at least one stats row
        cursor.execute('SELECT COUNT(*) as cnt FROM scan_stats')
        row = cursor.fetchone()
        if row['cnt'] == 0:
            cursor.execute('''
                INSERT INTO scan_stats (total_scanned, total_spam, last_scan_time, average_confidence)
                VALUES (0, 0, 'N/A', 0.0)
            ''')

        # Create a default user: admin / Password123
        cursor.execute('SELECT COUNT(*) AS cnt FROM users')
        user_count = cursor.fetchone()['cnt']
        if user_count == 0:
            cursor.execute(
                'INSERT INTO users (username, password_hash) VALUES (?, ?)',
                ('admin', generate_password_hash('Password123'))
            )

        conn.commit()
        conn.close()


# -------------------------------
# Utility: dashboard stats
# -------------------------------

def get_dashboard_stats():
    """
    Dashboard tiles use the in-memory SCAN_STATS.
    These are updated by the Outlook scan and manual scan endpoints.
    """
    return {
        "total_scanned": SCAN_STATS["emails_scanned"],
        "total_spam": SCAN_STATS["spam_found"],
        "last_scan_time": SCAN_STATS["last_scan"] or "N/A",
        # you can wire real confidence later if you want
        "average_confidence": 0.0
    }


def compute_outlook_summary(max_messages=50):
    """
    Look at the user's Outlook inbox,
    run the spam model on the latest messages,
    and return stats for the dashboard tiles.

    This uses the live Outlook inbox, not the SQLite database.
    """
    if 'username' not in session:
        return None, ("Unauthorized", 401)

    access_token = session.get("ms_access_token")
    if not access_token:
        return None, ("Outlook not connected", 400)

    headers = {"Authorization": f"Bearer {access_token}"}
    params = {
        "$top": max_messages,
        "$select": "id,subject,bodyPreview,from,receivedDateTime"
    }

    graph_res = requests.get(
        "https://graph.microsoft.com/v1.0/me/messages",
        headers=headers,
        params=params
    )

    print("GRAPH /me/messages (summary) STATUS:", graph_res.status_code)

    if graph_res.status_code != 200:
        return None, ("Microsoft Graph error", 500)

    data = graph_res.json()
    messages = data.get("value", [])

    if not messages:
        return {
            "emails_scanned": 0,
            "total_spam": 0,
            "avg_confidence": 0.0,
            "spam_ratio": 0.0,
        }, None

    probs = []
    spam_count = 0

    for msg in messages:
        subject = (msg.get("subject") or "").strip()
        preview = (msg.get("bodyPreview") or "").strip()
        text = f"{subject}\n\n{preview}"
        prob_spam = float(spam_model.predict_proba([text])[0])
        probs.append(prob_spam)
        if prob_spam >= 0.5:
            spam_count += 1

    probs = np.array(probs)
    avg_confidence = float(np.mean(probs)) if len(probs) > 0 else 0.0
    spam_ratio = spam_count / len(messages) if messages else 0.0

    return {
        "emails_scanned": len(messages),
        "total_spam": spam_count,
        "avg_confidence": avg_confidence,
        "spam_ratio": spam_ratio,
    }, None


# -------------------------------
# Charts (model evaluation)
# -------------------------------

def _load_eval_data():
    """
    Load evaluation CSV and compute predictions for the ML charts.
    """
    eval_path = os.path.join("ml", "eval_data.csv")
    df = pd.read_csv(eval_path)
    texts = df["text"].astype(str).tolist()
    y = df["label"].astype(int).values
    y_score = np.array([spam_model.predict_proba([t])[0] for t in texts])
    y_pred = (y_score >= 0.5).astype(int)
    return y, y_score, y_pred


@app.route('/charts/roc.png')
def chart_roc():
    y, y_score, _ = _load_eval_data()
    fpr, tpr, _ = roc_curve(y, y_score)
    roc_auc = auc(fpr, tpr)

    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)
    ax.plot(fpr, tpr, label=f"ROC curve (AUC = {roc_auc:.2f})")
    ax.plot([0, 1], [0, 1], linestyle="--")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curve")
    ax.legend(loc="lower right")

    buf = BytesIO()
    plt.tight_layout()
    fig.savefig(buf, format='png')
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype='image/png')


@app.route('/charts/pr.png')
def chart_pr():
    y, y_score, _ = _load_eval_data()
    precision, recall, _ = precision_recall_curve(y, y_score)
    pr_auc = auc(recall, precision)

    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)
    ax.plot(recall, precision, label=f"PR curve (AUC = {pr_auc:.2f})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision–Recall Curve")
    ax.legend(loc="lower left")

    buf = BytesIO()
    plt.tight_layout()
    fig.savefig(buf, format='png')
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype='image/png')


@app.route('/charts/confusion.png')
def chart_confusion():
    y, _, y_pred = _load_eval_data()
    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)
    ConfusionMatrixDisplay.from_predictions(
        y,
        y_pred,
        display_labels=["Ham", "Spam"],
        cmap="Blues",
        ax=ax
    )
    ax.set_title("Confusion Matrix")

    buf = BytesIO()
    plt.tight_layout()
    fig.savefig(buf, format='png')
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype='image/png')


@app.route('/charts/inbox_summary.png')
def chart_inbox_summary():
    """
    Simple bar chart: Spam vs Not Spam for this user's Outlook inbox.
    Uses compute_outlook_summary(), which reads their real messages.
    """
    stats, err = compute_outlook_summary()

    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)

    if err is not None:
        ax.text(
            0.5,
            0.5,
            "No inbox data\navailable",
            ha="center",
            va="center",
            fontsize=10
        )
        ax.set_xticks([])
        ax.set_yticks([])
    else:
        total = stats["emails_scanned"]
        spam = stats["total_spam"]
        ham = total - spam

        labels = ["Not spam", "Spam"]
        values = [ham, spam]

        ax.bar(labels, values)
        ax.set_ylabel("Number of emails")
        ax.set_title("Your Inbox (last scan)")
        ax.yaxis.set_major_locator(mtick.MaxNLocator(integer=True))

    buf = BytesIO()
    plt.tight_layout()
    fig.savefig(buf, format='png')
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype='image/png')


# -------------------------------
# App routes (pages)
# -------------------------------

@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('post_login'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'username' in session:
        return redirect(url_for('post_login'))

    error = None

    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        conn = get_db()
        cur = conn.cursor()
        cur.execute('SELECT * FROM users WHERE username=?', (username,))
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user['password_hash'], password):
            session['username'] = username
            return redirect(url_for('post_login'))

        error = 'Invalid username or password'

    return render_template('login.html', error=error)


@app.route('/post_login')
def post_login():
    if 'username' not in session:
        return redirect(url_for('login'))

    # If Outlook is already connected, go straight to the dashboard
    if outlook_connected():
        return redirect(url_for('dashboard'))

    # If they haven't acknowledged privacy yet, send them there first
    if not session.get('privacy_ack'):
        return redirect(url_for('privacy'))

    # After acknowledgment, go to connect
    return redirect(url_for('connect'))


@app.route('/privacy', methods=['GET', 'POST'])
def privacy():
    if 'username' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        acknowledged = request.form.get('accept_privacy')
        if not acknowledged:
            return render_template(
                'privacy.html',
                error="You must acknowledge the privacy notice before continuing."
            )

        session['privacy_ack'] = True
        return redirect(url_for('connect'))

    return render_template('privacy.html')


@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))

    stats = get_dashboard_stats()
    return render_template(
        'dashboard.html',
        total_scanned=stats['total_scanned'],
        total_spam=stats['total_spam'],
        last_scan_time=stats['last_scan_time'],
        average_confidence=stats['average_confidence']
    )


@app.route('/logout')
def logout():
    session.clear()
    return render_template('logout.html')


@app.route('/blocked')
def blocked():
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template('blocked emails.html')


# -------------------------------
# Outlook connect flow
# -------------------------------

def outlook_connected():
    return bool(session.get("outlook_connected"))


@app.route('/connect')
def connect():
    if 'username' not in session:
        return redirect(url_for('login'))

    # Force users through the privacy page first
    if not session.get('privacy_ack'):
        return redirect(url_for('privacy'))

    if outlook_connected():
        return redirect(url_for('dashboard'))

    return render_template('connect.html')


@app.route("/outlook/auth")
def outlook_auth():
    if 'username' not in session:
        return jsonify({"error": "not_logged_in"}), 401

    cache = _load_token_cache()
    app_obj = _msal_app(cache)

    # Force consent screen every time
    auth_url = app_obj.get_authorization_request_url(
        MS_SCOPES,
        redirect_uri=MS_REDIRECT_URI,
        prompt="consent"
    )

    _save_token_cache(cache)
    return jsonify({"url": auth_url})


@app.route('/disconnect', methods=['GET', 'POST'])
def disconnect():
    if 'username' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        # Actually disconnect Outlook
        session.pop("ms_access_token", None)
        session.pop("ms_username", None)
        session["outlook_connected"] = False

        # Reset in-memory stats so tiles show "empty" numbers
        SCAN_STATS["emails_scanned"] = 0
        SCAN_STATS["spam_found"] = 0
        SCAN_STATS["last_scan"] = None

        return redirect(url_for('dashboard'))

    # GET → show confirmation page
    return render_template('disconnect.html')


@app.route("/outlook/callback")
def outlook_callback():
    if 'username' not in session:
        return redirect(url_for('login'))

    code = request.args.get("code")
    if not code:
        return "Missing authorization code from Microsoft.", 400

    cache = _load_token_cache()
    app_obj = _msal_app(cache)

    result = app_obj.acquire_token_by_authorization_code(
        code,
        scopes=MS_SCOPES,
        redirect_uri=MS_REDIRECT_URI
    )
    _save_token_cache(cache)

    print("MSAL AUTH RESULT (keys):", list(result.keys()))

    if "access_token" in result:
        session["ms_access_token"] = result["access_token"]

        accounts = _get_accounts(app_obj)
        if accounts:
            session["ms_username"] = accounts[0].get("username")

        session["outlook_connected"] = True
        return redirect(url_for('dashboard'))

    error = result.get("error", "unknown_error")
    desc = result.get("error_description", "No description from Microsoft.")
    return f"Microsoft sign-in failed: {error}<br><br>{desc}", 400


# -------------------------------
# Outlook scan endpoint
# -------------------------------

@app.route("/api/outlook/scan", methods=["POST"])
def outlook_scan():
    """
    Scan the user's Outlook inbox with the ML model and
    update the in-memory stats used by the dashboard tiles.
    """
    if 'username' not in session:
        return jsonify({"error": "Unauthorized"}), 401

    access_token = session.get("ms_access_token")
    if not access_token:
        return jsonify({"error": "Outlook not connected"}), 400

    headers = {"Authorization": f"Bearer {access_token}"}
    params = {
        "$top": 50,  # last 50 messages
        "$select": "id,subject,from,receivedDateTime,bodyPreview"
    }

    graph_url = "https://graph.microsoft.com/v1.0/me/messages"
    res = requests.get(graph_url, headers=headers, params=params)

    print("GRAPH /me/messages STATUS:", res.status_code)
    print("GRAPH /me/messages BODY:", res.text[:500])

    if res.status_code != 200:
        return jsonify({
            "error": "Graph request failed",
            "status": res.status_code,
            "details": res.text
        }), 500

    data = res.json()
    messages = data.get("value", [])

    emails_scanned = 0
    spam_found = 0

    for msg in messages:
        subject = (msg.get("subject") or "").strip()
        preview = (msg.get("bodyPreview") or "").strip()
        text = f"{subject}\n\n{preview}"

        prob_spam = float(spam_model.predict_proba([text])[0])
        if prob_spam >= 0.5:
            spam_found += 1
        emails_scanned += 1

    SCAN_STATS["emails_scanned"] = emails_scanned
    SCAN_STATS["spam_found"] = spam_found
    SCAN_STATS["last_scan"] = datetime.now().strftime(
        "%-I:%M %p" if os.name != "nt" else "%#I:%M %p"
    )

    return jsonify({
        "success": True,
        "emails_scanned": emails_scanned,
        "spam_found": spam_found,
        "last_scan": SCAN_STATS["last_scan"],
    })


# -------------------------------
# Dashboard APIs for frontend
# -------------------------------

@app.route('/api/stats', methods=['GET'])
def get_stats_api():
    """
    Stats for the dashboard tiles, based ONLY on the user's Outlook inbox.
    """
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    outlook_stats, err = compute_outlook_summary()

    if err is not None:
        message, code = err
        return jsonify({'error': message}), code

    now_str = datetime.now().strftime(
        "%-I:%M %p" if os.name != "nt" else "%#I:%M %p"
    )

    return jsonify({
        'total_scanned': outlook_stats['emails_scanned'],
        'total_spam': outlook_stats['total_spam'],
        'last_scan_time': now_str,
        # dashboard expects 0–100; convert from 0–1
        'average_confidence': round(outlook_stats['avg_confidence'] * 100.0, 2),
    })


@app.route('/api/scan', methods=['POST'])
def add_scan():
    """
    Classify a single piece of text with the ML model,
    log it into SQLite, and update the in-memory stats.
    """
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json() or {}
    text = data.get('text', '')
    threshold = float(data.get('threshold', 0.5))

    prob_spam = float(spam_model.predict_proba([text])[0])
    is_spam = prob_spam >= threshold
    confidence_pct = round(prob_spam * 100.0, 2)
    scan_time = datetime.now().strftime(
        "%-I:%M %p" if os.name != 'nt' else "%#I:%M %p"
    )

    conn = get_db()
    cursor = conn.cursor()

    # Insert into detailed history
    cursor.execute(
        'INSERT INTO scan_history (scan_time, is_spam, confidence) VALUES (?, ?, ?)',
        (scan_time, int(is_spam), confidence_pct)
    )

    # Read the latest stats row
    cursor.execute('SELECT * FROM scan_stats ORDER BY id DESC LIMIT 1')
    current_stats = cursor.fetchone()

    new_total_scanned = (current_stats['total_scanned'] if current_stats else 0) + 1
    new_total_spam = (current_stats['total_spam'] if current_stats else 0) + (1 if is_spam else 0)

    cursor.execute('SELECT AVG(confidence) AS avg_conf FROM scan_history')
    avg_row = cursor.fetchone()
    new_avg_confidence = round(avg_row['avg_conf'], 2) if avg_row and avg_row['avg_conf'] is not None else 0.0

    if current_stats:
        cursor.execute('''
            UPDATE scan_stats 
            SET total_scanned = ?, total_spam = ?, last_scan_time = ?, average_confidence = ?
            WHERE id = ?
        ''', (new_total_scanned, new_total_spam, scan_time, new_avg_confidence, current_stats['id']))
    else:
        cursor.execute('''
            INSERT INTO scan_stats (total_scanned, total_spam, last_scan_time, average_confidence)
            VALUES (?, ?, ?, ?)
        ''', (new_total_scanned, new_total_spam, scan_time, new_avg_confidence))

    conn.commit()
    conn.close()

    # Update in-memory stats as well
    SCAN_STATS["emails_scanned"] += 1
    if is_spam:
        SCAN_STATS["spam_found"] += 1
    SCAN_STATS["last_scan"] = scan_time

    return jsonify({
        'success': True,
        'message': 'Scan added successfully',
        'stats': get_dashboard_stats(),
        'model_output': {
            'prob_spam': prob_spam,
            'label': int(is_spam),
            'threshold': threshold
        }
    })


# -------------------------------
# Outlook helper API for inbox table
# -------------------------------

@app.route("/api/outlook/messages", methods=["GET"])
def outlook_messages():
    """
    Return a cleaned list of Outlook messages for the dashboard inbox table:
    - from: display name or simple address
    - received: date only
    - prob_spam: 0–1 (frontend shows %)
    """
    if 'username' not in session:
        return jsonify({"error": "Unauthorized"}), 401

    access_token = session.get("ms_access_token")
    if not access_token:
        return jsonify({"error": "Outlook not connected"}), 400

    headers = {"Authorization": f"Bearer {access_token}"}
    params = {
        "$top": 20,
        "$select": "id,subject,bodyPreview,from,receivedDateTime"
    }

    graph_res = requests.get(
        "https://graph.microsoft.com/v1.0/me/messages",
        headers=headers,
        params=params
    )

    print("GRAPH /me/messages STATUS:", graph_res.status_code)
    print("GRAPH /me/messages BODY:", graph_res.text[:500])

    if graph_res.status_code != 200:
        return jsonify({
            "error": "Graph request failed",
            "status": graph_res.status_code,
            "details": graph_res.text
        }), 500

    data = graph_res.json()
    messages = data.get("value", [])

    results = []
    for msg in messages:
        # ----- FROM (clean) -----
        from_info = (msg.get("from") or {}).get("emailAddress", {}) or {}
        from_name = (from_info.get("name") or "").strip()
        from_addr = (from_info.get("address") or "").strip()

        # Hide the long /O=FIRST ORGANIZATION/... strings
        if from_addr.startswith("/O="):
            from_addr = ""

        display_from = from_name or from_addr or "Unknown sender"

        # ----- SUBJECT + PREVIEW for model -----
        subject = (msg.get("subject") or "").strip()
        preview = (msg.get("bodyPreview") or "").strip()
        text = f"{subject}\n\n{preview}"

        # ----- RECEIVED → date only -----
        received_raw = msg.get("receivedDateTime") or ""
        if "T" in received_raw:
            received_display = received_raw.split("T", 1)[0]
        else:
            received_display = received_raw

        # ----- Spam prediction -----
        prob_spam = float(spam_model.predict_proba([text])[0])
        is_spam = prob_spam >= 0.5

        results.append({
            "id": msg.get("id"),
            "from": display_from,
            "subject": subject or "(no subject)",
            "received": received_display,
            "prob_spam": prob_spam,   # 0–1, frontend shows %
            "is_spam": is_spam
        })

    return jsonify({"messages": results})


# -------------------------------
# Boot
# -------------------------------
init_db()

if __name__ == '__main__':
    app.run(debug=True)
