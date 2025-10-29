from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from datetime import datetime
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
    return redirect(url_for('login'))

# API Endpoints

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get current dashboard statistics"""
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    stats = get_dashboard_stats()
    return jsonify(stats)

@app.route('/api/scan', methods=['POST'])
def add_scan():
    """Add a new scan result"""
    if 'username' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    if not data or 'is_spam' not in data or 'confidence' not in data:
        return jsonify({'error': 'Missing required fields: is_spam, confidence'}), 400
    
    is_spam = data['is_spam']
    confidence = data['confidence']
    scan_time = datetime.now().strftime('%I:%M %p')
    
    conn = get_db()
    cursor = conn.cursor()
    
    # Add to scan history
    cursor.execute('''
        INSERT INTO scan_history (scan_time, is_spam, confidence)
        VALUES (?, ?, ?)
    ''', (scan_time, is_spam, confidence))
    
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