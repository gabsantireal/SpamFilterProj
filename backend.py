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
from urllib.parse import unquote
 
 # Flask name, secret key
app = Flask(__name__)
app.secret_key = os.urandom(24)

# ============================================
#             MICROSOFT OAUTH
# ============================================
MS_CLIENT_ID = "44ab1198-c072-4ebf-8509-a20e466bf12e"
MS_TENANT_ID = "common"
MS_CLIENT_SECRET = "JQw8Q~eX35csTizEUqlCVOIIN9jySD5q~zqtfbnW"
MS_REDIRECT_URI = "http://localhost:5000/outlook/callback"
MS_SCOPES = ["User.Read", "Mail.Read"]

#MSAL Helper to request tokens
def msal_app(cache=None):
    return msal.ConfidentialClientApplication(
        MS_CLIENT_ID,
        authority=f"https://login.microsoftonline.com/{MS_TENANT_ID}",
        client_credential=MS_CLIENT_SECRET,
        token_cache=cache
    )

# ============================================
#                DATABASE
# ============================================

# Database Created
DATABASE = "spam_scanner.db"

# Opens connection to database
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

# Startup function 
# Creates required database tables and runs one time when backend starts
def init_db():
    with app.app_context():
        conn = get_db()
        # Executes SQL instructions to database
        cur = conn.cursor()

        # Users
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        # Scan_stats
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                total_scanned INTEGER DEFAULT 0,
                total_spam INTEGER DEFAULT 0,
                last_scan_time TEXT,
                average_confidence REAL DEFAULT 0.0
            )
        """)

        # Scan_history
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                is_spam BOOLEAN NOT NULL,
                confidence REAL NOT NULL
            )
        """)

        # Blocked emails
        cur.execute("""
            CREATE TABLE IF NOT EXISTS blocked_emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                added_at TEXT NOT NULL
            )
        """)

        # Seed one stats row
        # When dashboard is brand new, it will crash without seeding a row 
        # Populates dashboard with 0 values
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

# Cache for evaluation data so charts don't recompute everything each time
EVAL_CACHE = None  # will store (y, y_score, y_pred)


# ============================================
#           DASHBOARD SUMMARY (Outlook)
# ============================================
def compute_outlook_summary(limit=50):
    """
    Pull ALL inbox messages (paged), classify them, and return stats.

    limit = page size (how many emails per Graph request), NOT total cap.
    """
    if "ms_access_token" not in session:
        return None, ("Outlook not connected", 400)

    headers = {"Authorization": f"Bearer {session['ms_access_token']}"}

    # First page URL: ask for `limit` messages at a time
    url = (
        "https://graph.microsoft.com/v1.0/me/messages"
        f"?$top={limit}"
        "&$select=id,subject,bodyPreview,from,receivedDateTime"
    )

    total_emails = 0
    spam_count = 0
    prob_sum = 0.0

    # Loop through ALL pages until there is no @odata.nextLink
    while url:
        res = requests.get(url, headers=headers)

        if res.status_code != 200:
            return None, ("Graph error", res.status_code)

        data = res.json()
        messages = data.get("value", [])

        if not messages:
            break

        for m in messages:
            subject = (m.get("subject") or "").strip()
            preview = (m.get("bodyPreview") or "").strip()
            email_text = subject + "\n\n" + preview

            p = float(spam_model.predict_proba([email_text])[0])
            prob_sum += p
            total_emails += 1

            if p >= 0.5:
                spam_count += 1

        # Pagination: if Graph returns the next page URL, follow it
        url = data.get("@odata.nextLink")

    if total_emails == 0:
        return {
            "emails_scanned": 0,
            "total_spam": 0,
            "avg_confidence": 0.0,
            "spam_ratio": 0.0
        }, None

    avg_conf = prob_sum / total_emails
    spam_ratio = spam_count / total_emails

    return {
        "emails_scanned": total_emails,
        "total_spam": spam_count,
        "avg_confidence": avg_conf,
        "spam_ratio": spam_ratio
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
    import time
    if "username" in session:
        return redirect(url_for("post_login"))

    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")

        #Looks username and password in database table 
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (u,))
        user = cur.fetchone()
        conn.close()

        # If balid adds username to session
        if user and p == "password123":   # simple for class demo
            time.sleep(2)
            session["username"] = u
            return redirect(url_for("post_login"))
        error = "Invalid username or password"

    return render_template("login.html", error=error)

@app.route("/post_login")
def post_login():
    if "username" not in session:
        return redirect(url_for("login"))

    # Must see privacy first
    if not session.get("privacy_ack"):
        return redirect(url_for("privacy"))

    # Must connect Outlook next
    if "ms_access_token" not in session:
        return redirect(url_for("connect"))

    # Ready for dashboard
    return redirect(url_for("dashboard"))

@app.route("/privacy", methods=["GET", "POST"])
def privacy():
    if "username" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        # The user checked the box
        session["privacy_ack"] = True
        return redirect(url_for("connect"))

    # GET: just show the privacy page
    return render_template("privacy.html")

@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect(url_for("login"))
    # Just render the dashboard template; JS can call /api/stats, /api/outlook/messages, etc.
    return render_template("dashboard.html")

@app.route("/blocked")
def blocked():
    if "username" not in session:
        return redirect(url_for("login"))
    return render_template("blocked emails.html")

@app.route("/disconnect", methods=["GET", "POST"])
def disconnect():
    if "username" not in session:
        return redirect(url_for("login"))

    # If it's a GET request → show the disconnect confirmation page
    if request.method == "GET":
        return render_template("disconnect.html")

    # If it's a POST request → actually disconnect Outlook
    # Take away token
    session.pop("ms_access_token", None)
    session.pop("privacy_ack", None) 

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

    # If they didn't complete privacy yet, redirect them back
    if not session.get("privacy_ack"):
        return redirect(url_for("privacy"))

    # If Outlook is already connected, skip straight to dashboard
    if "ms_access_token" in session:
        return redirect(url_for("dashboard"))

    return render_template("connect.html")


@app.route("/outlook/auth")
def outlook_auth():
    app_obj = msal_app()
    url = app_obj.get_authorization_request_url(
        MS_SCOPES, redirect_uri=MS_REDIRECT_URI, prompt="consent"
    )
    return jsonify({"url": url})

@app.route("/outlook/callback")
def outlook_callback():
    #Recieves code from Microsoft and exchanges it for access_token
    code = request.args.get("code")
    if not code:
        return "Missing code", 400

    app_obj = msal_app()

    #Authorization code is exchanged for access token
    #Access token is needed for messages
    result = app_obj.acquire_token_by_authorization_code(
        code,
        #Permissions allowed, read user info and read mail
        scopes=MS_SCOPES,
        redirect_uri=MS_REDIRECT_URI
    )

    if "access_token" not in result:
        return "Microsoft login failed", 400

    #Once gotten token go to the dashboard
    session["ms_access_token"] = result["access_token"]
    return redirect(url_for("dashboard"))

@app.route("/relogin")
def relogin():
    # Clear session and go to login page
    session.clear()
    return redirect(url_for("login"))

# ============================================
#         OUTLOOK INBOX → CLASSIFICATION
# ============================================
@app.route("/api/outlook/messages")
def outlook_messages():
    """Return recent inbox messages with spam predictions."""
    if "ms_access_token" not in session:
        return jsonify({"error": "Outlook not connected"}), 400

    #Gets top 20 messages for inbox on dashboard
    headers = {"Authorization": f"Bearer {session['ms_access_token']}"}
    params = {
        "$top": 20,
        "$select": "id,subject,bodyPreview,from,receivedDateTime"
    }

    #Get messages based on parameters set
    res = requests.get(
        "https://graph.microsoft.com/v1.0/me/messages",
        headers=headers,
        params=params
    )

    if res.status_code != 200:
        return jsonify({
            "error": "Graph error",
            "status": res.status_code
        }), 500

    #Extarct the value from each
    messages = res.json().get("value", [])
    output = []

    #Loop through each email, predict spam probability
    for m in messages:
        subject = m.get("subject", "(no subject)")
        preview = m.get("bodyPreview", "")
        text = subject + "\n\n" + preview
        prob = float(spam_model.predict_proba([text])[0])

        #Ensures emailaddress, name or "Unknown" is shown
        sender_info = (m.get("from") or {}).get("emailAddress", {})
        sender = (
            sender_info.get("name")
            or sender_info.get("address")
            or "Unknown"
        )

        received = m.get("receivedDateTime", "")
        if "T" in received:
            received = received.split("T")[0]

    #Add everything to output list
        output.append({
            "from": sender,
            "subject": subject,
            "received": received,
            "prob_spam": prob,
            "is_spam": prob >= 0.5,
        })

    return jsonify({"messages": output})

# ============================================
#           DASHBOARD STATS ENDPOINT
# ============================================
@app.route("/api/stats")
def api_stats():
    """
    Dashboard tiles: show stats based ONLY on the connected Outlook inbox.
    """
    #Use access token, calls microsoft graph to get all inbox pages
    summary, err = compute_outlook_summary()
    if err:
        m, c = err
        return jsonify({"error": m}), c

    #Get current time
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
    """
    Manual Spam Check:
    - Takes raw text + threshold
    - Returns spam probability and label
    - Does NOT log anything or update the dashboard
    """
    data = request.get_json() or {}
    text = data.get("text", "")
    threshold = float(data.get("threshold", 0.5))

    if not text.strip():
        return jsonify({
            "success": False,
            "error": "No text provided."
        }), 400

    prob = float(spam_model.predict_proba([text])[0])
    is_spam = prob >= threshold

    return jsonify({
        "success": True,
        "model_output": {
            "prob_spam": prob,
            "label": int(is_spam),
            "threshold": threshold
        }
    })
# ============================================
#        BLOCKED EMAILS API (manual list)
# ============================================
@app.route("/api/blocked-emails", methods=["GET", "POST"])
def api_blocked_emails():
    conn = get_db()
    cur = conn.cursor()

    if request.method == "GET":
        # Return all blocked emails
        cur.execute("SELECT email, added_at FROM blocked_emails ORDER BY id DESC")
        rows = cur.fetchall()
        conn.close()

        #Fetch all rows turn them into dictonaries 
        emails = [
            {"email": row["email"], "added_at": row["added_at"], "source": "manual"}
            for row in rows
        ]
        return jsonify(emails)

    # POST: add a new blocked email using INSERT/IGNORE
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    added_at = data.get("added_at") or datetime.now().strftime("%Y-%m-%d %H:%M")

    if not email:
        conn.close()
        return jsonify({"message": "Email is required"}), 400

    try:
        #If email already exists ignore
        cur.execute(
            "INSERT OR IGNORE INTO blocked_emails (email, added_at) VALUES (?, ?)",
            (email, added_at),
        )
        conn.commit()
        conn.close()
        return jsonify({"message": f"{email} blocked successfully"})
    except Exception:
        conn.close()
        return jsonify({"message": "Error blocking email"}), 500


@app.route("/api/blocked-emails/<path:email>", methods=["DELETE"])
def api_delete_blocked_email(email):
    #format
    decoded = unquote(email).strip().lower()
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM blocked_emails WHERE email = ?", (decoded,))
    conn.commit()
    conn.close()

    return jsonify({"message": f"{decoded} removed from blocked list"}), 200


@app.route("/api/blocked-emails/clear", methods=["POST"])
def api_clear_blocked_emails():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM blocked_emails")
    conn.commit()
    conn.close()

    return jsonify({"message": "All blocked emails cleared"}), 200

# ============================================
#     FULL OUTLOOK INBOX (for blocked page)
# ============================================
@app.route("/api/outlook/all_messages")
def outlook_all_messages():
    """
    Return the entire Outlook inbox (paged through Microsoft Graph).
    """
    if "ms_access_token" not in session:
        return jsonify({"error": "Outlook not connected"}), 400

    headers = {"Authorization": f"Bearer {session['ms_access_token']}"}
    # Page size; Graph will return @odata.nextLink for more
    url = (
        "https://graph.microsoft.com/v1.0/me/messages"
        "?$top=50"
        "&$select=id,subject,bodyPreview,from,receivedDateTime"
        "&$orderby=receivedDateTime DESC"
    )

    all_messages = []

    while url:
        res = requests.get(url, headers=headers)
        if res.status_code != 200:
            return jsonify({
                "error": "Graph error",
                "status": res.status_code
            }), 500

        data = res.json()
        messages = data.get("value", [])
        #For each message extract this data and append them
        for m in messages:
            subject = m.get("subject", "(no subject)")
            preview = m.get("bodyPreview", "")
            sender_info = (m.get("from") or {}).get("emailAddress", {})
            sender_email = sender_info.get("address") or "unknown@example.com"

            received = m.get("receivedDateTime", "")
            if "T" in received:
                received = received.split("T")[0]

            all_messages.append({
                "from": sender_email,
                "subject": subject,
                "preview": preview,
                "received": received
            })

        url = data.get("@odata.nextLink")

    return jsonify({"messages": all_messages})

# ============================================
#           MODEL EVALUATION CHARTS
# ============================================

#Shares evaluation data
def load_eval_data():
    """
    Load evaluation CSV and compute predictions for the ML charts.
    We cache the result in memory so charts are fast.
    """
    global EVAL_CACHE

    # If we've already computed it, just return it
    if EVAL_CACHE is not None:
        return EVAL_CACHE

    #Read data from val.csv: emails and 0,1
    df = pd.read_csv("data/val.csv")
    X = df["text"].astype(str).tolist()
    y = df["spam"].astype(int)

    # Model output → 1D NumPy array of floats
    # SPAM PROBABILITY OF EACH EMAIL
    y_score = np.array(spam_model.predict_proba(X), dtype=float).ravel()
    # Threshold probabilities at 0.5 to get predicted labels
    # PREDICATED LABEL USING 0.5 THRESHOLD 
    y_pred = (y_score >= 0.5).astype(int)

    # store in the cache
    EVAL_CACHE = (y, y_score, y_pred)
    return EVAL_CACHE

# X-axis: shows how often ham is incorrectly labeled as spam 
# Y-axis: how often spam is correctly dectected 
@app.route("/charts/roc.png")
def chart_roc():
    y, y_score, _ = load_eval_data()
    #Compute FPR=False Positive Rate, TPR= True Positive Rate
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
    # PRECISIOON: How many were actually spam?
    # RECALL: How many spam emails did we actually catch?
    # Gives area under the curve 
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

# 2x2 CONFUSION MATRIX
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

#LIVE SNAPSHOT OF MODEL CLASSIFYING USER'S INBOX
#BASED ON OUTLOOK NOT VAL.CSV
@app.route("/charts/inbox_summary.png")
def chart_inbox_summary():
    """
    Simple bar chart: Not spam vs Spam based on compute_outlook_summary()
    """
    summary, err = compute_outlook_summary()
    fig, ax = plt.subplots(figsize=(4, 4), dpi=150)

    if err:
        # Outlook not connected or Graph error → show message instead of crashing
        message, _ = err
        ax.text(
            0.5,
            0.5,
            f"Inbox summary unavailable\n({message})",
            ha="center",
            va="center",
            fontsize=10,
            wrap=True,
        )
        ax.set_xticks([])
        ax.set_yticks([])
    else:
        total = summary["emails_scanned"]
        spam = summary["total_spam"]
        ham = max(total - spam, 0)

        if total == 0:
            ax.text(
                0.5,
                0.5,
                "No inbox emails found",
                ha="center",
                va="center",
                fontsize=10,
            )
            ax.set_xticks([])
            ax.set_yticks([])
        else:
            labels = ["Not spam", "Spam"]
            values = [ham, spam]

            ax.bar(labels, values)
            ax.set_ylabel("Number of emails")
            ax.set_title("Inbox classification (entire inbox)")

    buf = BytesIO()
    fig.tight_layout()
    fig.savefig(buf, format="png")
    plt.close(fig)
    buf.seek(0)
    return send_file(buf, mimetype="image/png")


# ============================================
#                  RUN APP
# ============================================
if __name__ == "__main__":
    # Precompute evaluation data once so charts are fast when viewed
    try:
        load_eval_data()
        print("Evaluation data precomputed and cached.")
    except Exception as e:
        print("Warning: could not precompute eval data:", e)

    app.run(debug=True)
  
