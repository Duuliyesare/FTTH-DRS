from flask import Flask, request, jsonify, render_template_string
import sqlite3
import hashlib
import os
import time
from functools import wraps
import bcrypt

app = Flask(__name__)

# Bug 1: Logic Error - Incorrect password validation
def validate_password(password):
    """Validate password strength"""
    if len(password) < 8:
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c.isdigit() for c in password):
        return False
    # All conditions met, password is valid
    return True

# Optimized function with efficient database queries
def get_user_data(user_id):
    """Get user data with optimized queries using JOINs"""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Use LEFT JOINs to get all data in a single query
    cursor.execute("""
        SELECT 
            u.id, u.username, u.password,
            p.id as pref_id, p.preference, p.value,
            s.id as session_id, s.session_token, s.created_at,
            l.id as log_id, l.action, l.timestamp
        FROM users u
        LEFT JOIN user_preferences p ON u.id = p.user_id
        LEFT JOIN user_sessions s ON u.id = s.user_id
        LEFT JOIN user_logs l ON u.id = l.user_id
        WHERE u.id = ?
    """, (user_id,))
    
    results = cursor.fetchall()
    conn.close()
    
    if not results:
        return None, [], [], []
    
    # Parse the results
    user = (results[0][0], results[0][1], results[0][2])  # id, username, password
    preferences = []
    sessions = []
    logs = []
    
    for row in results:
        if row[3]:  # pref_id exists
            preferences.append((row[3], row[4], row[5]))
        if row[6]:  # session_id exists
            sessions.append((row[6], row[7], row[8]))
        if row[9]:  # log_id exists
            logs.append((row[9], row[10], row[11]))
    
    return user, preferences, sessions, logs

# Secure search function with parameterized queries
def search_users(search_term):
    """Search users with secure parameterized queries"""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Use parameterized query to prevent SQL injection
    cursor.execute("SELECT * FROM users WHERE username LIKE ?", (f'%{search_term}%',))
    results = cursor.fetchall()
    
    conn.close()
    return results

# Secure authentication function with proper password hashing
def authenticate_user(username, password):
    """Authenticate user with secure password hashing"""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Get user's stored password hash
    cursor.execute("SELECT password FROM users WHERE username = ?", (username,))
    result = cursor.fetchone()
    
    conn.close()
    
    if result:
        stored_hash = result[0]
        # Use bcrypt to verify password
        return bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8'))
    
    return False

# Simple in-memory rate limiting decorator
request_counts = {}

def rate_limit(max_requests=100, window_seconds=60):
    """Rate limiting decorator with actual rate limiting"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr
            current_time = time.time()
            
            # Clean old entries
            if client_ip in request_counts:
                request_counts[client_ip] = [
                    req_time for req_time in request_counts[client_ip]
                    if current_time - req_time < window_seconds
                ]
            else:
                request_counts[client_ip] = []
            
            # Check if limit exceeded
            if len(request_counts[client_ip]) >= max_requests:
                return jsonify({'error': 'Rate limit exceeded'}), 429
            
            # Add current request
            request_counts[client_ip].append(current_time)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

@app.route('/')
def index():
    return render_template_string('''
    <!DOCTYPE html>
    <html>
    <head><title>FTTH-DRS</title></head>
    <body>
        <h1>FTTH-DRS System</h1>
        <form action="/register" method="post">
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Register</button>
        </form>
        <form action="/search" method="get">
            <input type="text" name="q" placeholder="Search users">
            <button type="submit">Search</button>
        </form>
    </body>
    </html>
    ''')

@app.route('/register', methods=['POST'])
def register():
    username = request.form.get('username')
    password = request.form.get('password')
    
    if not validate_password(password):
        return jsonify({'error': 'Password does not meet requirements'}), 400
    
    # Hash password securely using bcrypt
    password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)", 
                   (username, password_hash))
    conn.commit()
    conn.close()
    
    return jsonify({'message': 'User registered successfully'})

@app.route('/search')
@rate_limit()
def search():
    search_term = request.args.get('q', '')
    if not search_term:
        return jsonify({'error': 'Search term required'}), 400
    
    results = search_users(search_term)
    return jsonify({'results': results})

@app.route('/user/<int:user_id>')
def get_user(user_id):
    user_data = get_user_data(user_id)
    return jsonify({'user': user_data})

if __name__ == '__main__':
    # Initialize database
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS user_preferences (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            preference TEXT,
            value TEXT
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            session_token TEXT,
            created_at TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS user_logs (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            action TEXT,
            timestamp TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()
    
    app.run(debug=True)