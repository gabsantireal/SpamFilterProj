from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from datetime import datetime
from ml.serve import SpamModel
from io import BytesIO
from flask import send_file
import matplotlib
matplotlib.use("Agg")  # render images on server
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.metrics import roc_curve, auc, precision_recall_curve, ConfusionMatrixDisplay
import os
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.urandom(24)  # Change this to a fixed secret key in production

DATABASE = 'spam_scanner.db'

# Database helper functions
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with app.app_context():
        conn = get_db()
        cursor = conn.cursor()
        
        # Create users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        ''')
        
        # Create scan_stats table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                total_scanned INTEGER DEFAULT 0,
                total_spam INTEGER DEFAULT 0,
                last_scan_time TEXT,
                average_confidence REAL DEFAULT 0.0
            )
        ''')
        
        # Create scan_history table for individual scans
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                is_spam BOOLEAN NOT NULL,
                confidence REAL NOT NULL
            )
        ''')
        
        # Insert default admin user if not exists
        try:
            cursor.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)',
                         ('admin', generate_password_hash('password123')))
        except sqlite3.IntegrityError:
            pass
        
        # Insert default stats if not exists
        cursor.execute('SELECT COUNT(*) FROM scan_stats')
        if cursor.fetchone()[0] == 0:
            cursor.execute('''
                INSERT INTO scan_stats (total_scanned, total_spam, last_scan_time, average_confidence)
                VALUES (?, ?, ?, ?)
            ''', (1247, 389, '2:45 PM', 94.2))
        
        conn.commit()
        conn.close()

def _load_eval_data():
    import pandas as pd

    df = pd.read_csv("data/val.csv")

    # text column is still named 'text'
    X = df["text"].astype(str).tolist()

    # your label column is named 'spam'
    # accept 1/0 or words like "spam"/"ham", trim spaces just in case
    lbl = df["spam"]

    if lbl.dtype.kind in "iu":  # int/unsigned
        y = lbl.astype(int).to_numpy()
    else:
        y = (
            lbl.astype(str).str.strip().str.lower()
              .map({"1": 1, "0": 0, "spam": 1, "ham": 0})
              .astype(int)
              .to_numpy()
        )

    y_score = spam_model.predict_proba(X)        # probabilities in [0,1]
    y_pred  = (y_score >= 0.5).astype(int)
    return y, y_score, y_pred


def get_dashboard_stats():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM scan_stats ORDER BY id DESC LIMIT 1')
    stats = cursor.fetchone()
    conn.close()
    
    if stats:
        return {
            'total_scanned': stats['total_scanned'],
            'total_spam': stats['total_spam'],
            'last_scan_time': stats['last_scan_time'],
            'average_confidence': stats['average_confidence']
        }
    return {
        'total_scanned': 0,
        'total_spam': 0,
        'last_scan_time': 'N/A',
        'average_confidence': 0.0
    }

# Initialize database on startup
init_db()

spam_model = SpamModel()

@app.route('/charts/roc.png')
def chart_roc():
    y, y_score, _ = _load_eval_data()
    fpr, tpr, _ = roc_curve(y, y_score)
    roc_auc = auc(fpr, tpr)
    fig, ax = plt.subplots(figsize=(4,4), dpi=150)
    ax.plot(fpr, tpr, label=f"AUC = {roc_auc:.3f}")
    ax.plot([0,1],[0,1],'--',alpha=.4)
    ax.set_xlabel("False Positive Rate"); ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curve"); ax.legend(loc="lower right")
    buf = BytesIO(); plt.tight_layout(); fig.savefig(buf, format='png'); plt.close(fig); buf.seek(0)
    return send_file(buf, mimetype='image/png')

@app.route('/charts/pr.png')
def chart_pr():
    y, y_score, _ = _load_eval_data()
    precision, recall, _ = precision_recall_curve(y, y_score)
    pr_auc = auc(recall, precision)
    fig, ax = plt.subplots(figsize=(4,4), dpi=150)
    ax.plot(recall, precision, label=f"AP = {pr_auc:.3f}")
    ax.set_xlabel("Recall"); ax.set_ylabel("Precision")
    ax.set_title("Precision–Recall Curve"); ax.legend(loc="lower left")
    buf = BytesIO(); plt.tight_layout(); fig.savefig(buf, format='png'); plt.close(fig); buf.seek(0)
    return send_file(buf, mimetype='image/png')

@app.route('/charts/confusion.png')
def chart_confusion():
    y, _, y_pred = _load_eval_data()
    fig, ax = plt.subplots(figsize=(4,4), dpi=150)
    ConfusionMatrixDisplay.from_predictions(y, y_pred, display_labels=["Ham","Spam"], cmap="Blues", ax=ax)
    ax.set_title("Confusion Matrix")
    buf = BytesIO(); plt.tight_layout(); fig.savefig(buf, format='png'); plt.close(fig); buf.seek(0)
    return send_file(buf, mimetype='image/png')

@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    
    error = None
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cursor.fetchone()
        conn.close()
        
        if user and check_password_hash(user['password_hash'], password):
            session['username'] = username
            return redirect(url_for('dashboard'))
        else:
            error = 'Invalid username or password'
    
    return render_template('login.html', error=error)

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    stats = get_dashboard_stats()
    return render_template('dashboard.html', 
                          total_scanned=stats['total_scanned'],
                          total_spam=stats['total_spam'],
                          last_scan_time=stats['last_scan_time'],
                          average_confidence=stats['average_confidence'])

@app.route('/logout')
def logout():
    session.pop('username', None)
    return render_template('logout.html')

# API Endpoints

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get current dashboard statistics"""
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    stats = get_dashboard_stats()
    return jsonify(stats)

@app.route('/api/summary', methods=['GET'])
def summary():
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    stats = get_dashboard_stats()
    total = stats['total_scanned']
    spam = stats['total_spam']
    spam_ratio = (spam / total) if total else 0.0

    # average_confidence is stored as 0–100; dashboard JS expects 0–1
    return jsonify({
        'emails_scanned': total,
        'avg_confidence': stats['average_confidence'] / 100.0,
        'spam_ratio': spam_ratio
    })

@app.route('/api/classify', methods=['POST'])
def classify_email():
    """Classify an email without logging it (for live demo/testing)."""
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json()
    if not data or 'text' not in data:
        return jsonify({'error': 'Missing required field: text'}), 400

    text = data['text']
    threshold = float(data.get('threshold', 0.5))

    # Use your trained model from ml/serve.py
    prob_spam = spam_model.predict_proba([text])[0]
    label = int(prob_spam >= threshold)

    return jsonify({
        'prob_spam': prob_spam,
        'label': label,
        'threshold': threshold
    })
@app.route('/blocked')
def blocked():
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template('blocked emails.html')

@app.route("/connect")
def connect():
    # Optional: require login first
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template("API Connection.html")  # rename to "connect.html" if you prefer

@app.route('/api/scan', methods=['POST'])
def add_scan():
    """Run ML on an email, log the result, and update dashboard stats."""
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json()
    if not data or 'text' not in data:
        return jsonify({'error': 'Missing required field: text'}), 400

    text = data['text']
    threshold = float(data.get('threshold', 0.5))

    # --- ML prediction (0..1) ---
    prob_spam = spam_model.predict_proba([text])[0]
    is_spam = prob_spam >= threshold
    confidence = round(prob_spam * 100.0, 2)  # store as 0–100 to match your schema/seed

    scan_time = datetime.now().strftime('%I:%M %p')

    conn = get_db()
    cursor = conn.cursor()

    # 1) log to scan_history
    cursor.execute('''
        INSERT INTO scan_history (scan_time, is_spam, confidence)
        VALUES (?, ?, ?)
    ''', (scan_time, int(is_spam), confidence))

    # 2) read current stats
    cursor.execute('SELECT * FROM scan_stats ORDER BY id DESC LIMIT 1')
    current_stats = cursor.fetchone()

    new_total_scanned = current_stats['total_scanned'] + 1
    new_total_spam = current_stats['total_spam'] + (1 if is_spam else 0)

    # 3) recompute average confidence from history
    cursor.execute('SELECT AVG(confidence) as avg_conf FROM scan_history')
    avg_result = cursor.fetchone()
    new_avg_confidence = round(avg_result['avg_conf'], 2) if avg_result['avg_conf'] else 0.0

    # 4) update stats row
    cursor.execute('''
        UPDATE scan_stats 
        SET total_scanned = ?, total_spam = ?, last_scan_time = ?, average_confidence = ?
        WHERE id = ?
    ''', (new_total_scanned, new_total_spam, scan_time, new_avg_confidence, current_stats['id']))

    conn.commit()
    conn.close()

    return jsonify({
        'success': True,
        'message': 'Scan added successfully',
        'stats': get_dashboard_stats(),
        'model_output': {
            'prob_spam': prob_spam,
            'label': int(is_spam),       # <-- fixed key
            'threshold': threshold
        }
    })

    # Update stats
    cursor.execute('SELECT * FROM scan_stats ORDER BY id DESC LIMIT 1')
    current_stats = cursor.fetchone()
    
    new_total_scanned = current_stats['total_scanned'] + 1
    new_total_spam = current_stats['total_spam'] + (1 if is_spam else 0)
    
    # Calculate new average confidence
    cursor.execute('SELECT AVG(confidence) as avg_conf FROM scan_history')
    avg_result = cursor.fetchone()
    new_avg_confidence = round(avg_result['avg_conf'], 2) if avg_result['avg_conf'] else 0.0
    
    cursor.execute('''
        UPDATE scan_stats 
        SET total_scanned = ?, total_spam = ?, last_scan_time = ?, average_confidence = ?
        WHERE id = ?
    ''', (new_total_scanned, new_total_spam, scan_time, new_avg_confidence, current_stats['id']))
    
    conn.commit()
    conn.close()
    
    return jsonify({
        'success': True,
        'message': 'Scan added successfully',
        'stats': get_dashboard_stats()
    })

@app.route('/api/scan/history', methods=['GET'])
def get_scan_history():
    """Get scan history with optional limit"""
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    limit = request.args.get('limit', 50, type=int)
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM scan_history ORDER BY id DESC LIMIT ?', (limit,))
    history = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return jsonify({'history': history})

@app.route('/api/stats/reset', methods=['POST'])
def reset_stats():
    """Reset all statistics (admin only)"""
    if 'username' not in session or session['username'] != 'admin':
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = get_db()
    cursor = conn.cursor()
    
    # Clear scan history
    cursor.execute('DELETE FROM scan_history')
    
    # Reset stats
    cursor.execute('''
        UPDATE scan_stats 
        SET total_scanned = 0, total_spam = 0, last_scan_time = 'N/A', average_confidence = 0.0
    ''')
    
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'Stats reset successfully'})

if __name__ == '__main__':
    app.run(debug=True)