from flask import Flask, render_template, request, redirect, url_for, session, jsonify, send_file
from datetime import datetime
import os
import sqlite3
import requests
import msal
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import numpy as np
from sklearn.metrics import roc_curve, auc, precision_recall_curve, ConfusionMatrixDisplay
from ml.serve import SpamModel
from io import BytesIO

app = Flask(__name__)
app.secret_key = os.urandom(24)

DATABASE = "spam_scanner.db"

# ============================================
#             MICROSOFT OAUTH
# ============================================
MS_CLIENT_ID = "44ab1198-c072-4ebf-8509-a20e466bf12e"
MS_TENANT_ID = "common"
MS_CLIENT_SECRET = "JQw8Q~eX35csTizEUqlCVOIIN9jySD5q~zqtfbnW"
MS_REDIRECT_URI = "http://localhost:5000/outlook/callback"
MS_SCOPES = ["User.Read", "Mail.Read"]

def msal_app(cache=None):
    return msal.ConfidentialClientApplication(
        MS_CLIENT_ID,
        authority=f"https://login.microsoftonline.com/{MS_TENANT_ID}",
        client_credential=MS_CLIENT_SECRET,
        token_cache=cache
    )

# ============================================
#                DATABASE HELPERS
# ============================================
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with app.app_context():
        conn = get_db()
        cur = conn.cursor()

        # User login
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        # Store only summary scan history
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                total_scanned INTEGER DEFAULT 0,
                total_spam INTEGER DEFAULT 0,
                last_scan_time TEXT,
                average_confidence REAL DEFAULT 0.0
            )
        """)

        # Individual scan logs
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                is_spam BOOLEAN NOT NULL,
                confidence REAL NOT NULL
            )
        """)

        # Seed one stats row
        cur.execute("SELECT COUNT(*) FROM scan_stats")
        if cur.fetchone()[0] == 0:
            cur.execute("""
                INSERT INTO scan_stats (total_scanned, total_spam, last_scan_time, average_confidence)
                VALUES (0, 0, 'N/A', 0.0)
            """)

        conn.commit()
        conn.close()

init_db()

# ============================================
#                SPAM MODEL
# ============================================
spam_model = SpamModel()

# ============================================
#           DASHBOARD SUMMARY (Outlook)
# ============================================
def compute_outlook_summary(limit=20):
    """Pull inbox messages, classify them, and return stats."""
    if "ms_access_token" not in session:
        return None, ("Outlook not connected", 400)

    headers = {"Authorization": f"Bearer {session['ms_access_token']}"}
    params = {
        "$top": limit,
        "$select": "id,subject,bodyPreview,from,receivedDateTime"
    }

    res = requests.get(
        "https://graph.microsoft.com/v1.0/me/messages",
        headers=headers,
        params=params
    )

    if res.status_code != 200:
        return None, ("Graph error", res.status_code)

    messages = res.json().get("value", [])
    if not messages:
        return {
            "emails_scanned": 0,
            "total_spam": 0,
            "avg_confidence": 0,
            "spam_ratio": 0
        }, None

    spam_count = 0
    probs = []

    for m in messages:
        subject = (m.get("subject") or "").strip()
        preview = (m.get("bodyPreview") or "").strip()

        email_text = subject + "\n\n" + preview
        p = float(spam_model.predict_proba([email_text])[0])
        probs.append(p)
        if p >= 0.5:
            spam_count += 1

    avg_conf = sum(probs) / len(probs)

    return {
        "emails_scanned": len(messages),
        "total_spam": spam_count,
        "avg_confidence": avg_conf,
        "spam_ratio": spam_count / len(messages)
    }, None

# ============================================
#                AUTH ROUTES
# ============================================
@app.route("/")
def index():
    if "username" in session:
        return redirect(url_for("post_login"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if "username" in session:
        return redirect(url_for("post_login"))

    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (u,))
        user = cur.fetchone()
        conn.close()

        if user and p == "password123":   # simple for class demo
            session["username"] = u
            return redirect(url_for("post_login"))
        error = "Invalid username or password"

    return render_template("login.html", error=error)

@app.route("/post_login")
def post_login():
    if "username" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    session.clear()
    return render_template("logout.html")

# ============================================
#            OUTLOOK CONNECT FLOW
# ============================================
@app.route("/connect")
def connect():
    if "username" not in session:
        return redirect(url_for("login"))
    return render_template("connect.html")

@app.route("/outlook/auth")
def outlook_auth():
    cache = msal.SerializableTokenCache()
    app_obj = msal_app(cache)
    url = app_obj.get_authorization_request_url(
        MS_SCOPES, redirect_uri=MS_REDIRECT_URI, prompt="consent"
    )
    return jsonify({"url": url})

@app.route("/outlook/callback")
def outlook_callback():
    code = request.args.get("code")
    if not code:
        return "Missing code", 400

    cache = msal.SerializableTokenCache()
    app_obj = msal_app(cache)

    result = app_obj.acquire_token_by_authorization_code(
        code,
        scopes=MS_SCOPES,
        redirect_uri=MS_REDIRECT_URI
    )

    if "access_token" not in result:
        return "Microsoft login failed", 400

    session["ms_access_token"] = result["access_token"]
    return redirect(url_for("dashboard"))

# ============================================
#         OUTLOOK INBOX → CLASSIFICATION
# ============================================
@app.route("/api/outlook/messages")
def outlook_messages():
    """Return inbox list with spam predictions."""
    summary, err = compute_outlook_summary()
    if err:
        message, code = err
        return jsonify({"error": message}), code

    # Pull full message objects for display
    headers = {"Authorization": f"Bearer {session['ms_access_token']}"}
    params = {"$top": 20, "$select": "id,subject,bodyPreview,from,receivedDateTime"}

    res = requests.get(
        "https://graph.microsoft.com/v1.0/me/messages",
        headers=headers,
        params=params
    )

    messages = res.json().get("value", [])
    output = []

    for m in messages:
        subject = m.get("subject", "(no subject)")
        preview = m.get("bodyPreview", "")
        text = subject + "\n\n" + preview
        prob = float(spam_model.predict_proba([text])[0])

        sender_info = (m.get("from") or {}).get("emailAddress", {})
        sender = sender_info.get("name") or sender_info.get("address") or "Unknown"

        received = m.get("receivedDateTime", "")
        if "T" in received:
            received = received.split("T")[0]

        output.append({
            "from": sender,
            "subject": subject,
            "received": received,
            "prob_spam": prob,
            "is_spam": prob >= 0.5
        })

    return jsonify({"messages": output})

# ============================================
#           DASHBOARD STATS ENDPOINT
# ============================================
@app.route("/api/stats")
def api_stats():
    summary, err = compute_outlook_summary()
    if err:
        m, c = err
        return jsonify({"error": m}), c

    now = datetime.now().strftime("%I:%M %p")

    return jsonify({
        "total_scanned": summary["emails_scanned"],
        "total_spam": summary["total_spam"],
        "last_scan_time": now,
        "average_confidence": summary["avg_confidence"] * 100
    })

# ============================================
#      MANUAL SCAN (LOG + UPDATE DB)
# ============================================
@app.route("/api/scan", methods=["POST"])
def manual_scan():
    data = request.get_json() or {}
    text = data.get("text", "")
    threshold = float(data.get("threshold", 0.5))

    prob = float(spam_model.predict_proba([text])[0])
    is_spam = prob >= threshold
    confidence_pct = prob * 100
    scan_time = datetime.now().strftime("%I:%M %p")

    conn = get_db()
    cur = conn.cursor()

    # Insert scan record
    cur.execute("""
        INSERT INTO scan_history (scan_time, is_spam, confidence)
        VALUES (?, ?, ?)
    """, (scan_time, int(is_spam), confidence_pct))

    # Update summary stats
    cur.execute("SELECT * FROM scan_stats LIMIT 1")
    stats = cur.fetchone()

    new_total = stats["total_scanned"] + 1
    new_spam = stats["total_spam"] + (1 if is_spam else 0)

    cur.execute("SELECT AVG(confidence) AS avg_conf FROM scan_history")
    avg_conf = cur.fetchone()["avg_conf"]

    cur.execute("""
        UPDATE scan_stats
        SET total_scanned=?, total_spam=?, last_scan_time=?, average_confidence=?
    """, (new_total, new_spam, scan_time, avg_conf))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "model_output": {
            "prob_spam": prob,
            "label": int(is_spam),
            "threshold": threshold
        }
    })

# ============================================
#           MODEL EVALUATION CHARTS
# ============================================
def load_eval_data():
    df = pd.read_csv("data/val.csv")
    X = df["text"].astype(str).tolist()
    y = df["spam"].astype(int)

    y_score = np.array(spam_model.predict_proba(X)).ravel()
    y_pred = (y_score >= 0.5).astype(int)

    return y, y_score, y_pred

@app.route("/charts/roc.png")
def chart_roc():
    y, y_score, _ = load_eval_data()
    fpr, tpr, _ = roc_curve(y, y_score)
    roc_auc = auc(fpr, tpr)

    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)
    ax.plot(fpr, tpr, label=f"AUC={roc_auc:.3f}")
    ax.plot([0, 1], [0, 1], "--")
    ax.set_xlabel("FPR")
    ax.set_ylabel("TPR")
    ax.set_title("ROC Curve")
    ax.legend()
    buf = BytesIO()
    fig.savefig(buf, format="png")
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype="image/png")

@app.route("/charts/pr.png")
def chart_pr():
    y, y_score, _ = load_eval_data()
    precision, recall, _ = precision_recall_curve(y, y_score)
    pr_auc = auc(recall, precision)
    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)
    ax.plot(recall, precision, label=f"AP={pr_auc:.3f}")
    ax.set_title("PR Curve")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.legend()
    buf = BytesIO()
    fig.savefig(buf, format="png")
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype="image/png")

@app.route("/charts/confusion.png")
def chart_confusion():
    y, _, y_pred = load_eval_data()
    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)
    ConfusionMatrixDisplay.from_predictions(y, y_pred, cmap="Blues", ax=ax)
    ax.set_title("Confusion Matrix")
    buf = BytesIO()
    fig.savefig(buf, format="png")
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype="image/png")

# ============================================
#                  RUN APP
# ============================================
if __name__ == "__main__":
    app.run(debug=True)
