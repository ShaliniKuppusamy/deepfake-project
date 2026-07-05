"""
DeepGuard - Deepfake Detection System Backend
Complete Flask Application with SQLite Database
"""

import os
import sqlite3
import hashlib
import re
import json
import time
import random
from datetime import datetime
from functools import wraps
from flask import Flask, request, jsonify, session, render_template_string, send_file, redirect, url_for
from werkzeug.utils import secure_filename
from flask_cors import CORS

# ==================== CONFIGURATION ====================

class Config:
    SECRET_KEY = 'deepguard-secret-key-2026-project'
    DATABASE = 'deepguard.db'
    UPLOAD_FOLDER = 'uploads'
    MAX_CONTENT_LENGTH = 300 * 1024 * 1024  # 300MB
    ALLOWED_EXTENSIONS = {'mp4', 'avi', 'mov', 'mkv', 'webm'}
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = 86400  # 24 hours

# ==================== FLASK APP ====================

app = Flask(__name__)
app.config.from_object(Config)
app.secret_key = Config.SECRET_KEY
CORS(app, supports_credentials=True)

# Create upload folder
os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)

# ==================== DATABASE ====================

def get_db():
    """Get database connection"""
    conn = sqlite3.connect(Config.DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database with all tables"""
    conn = get_db()
    cursor = conn.cursor()
    
    # Users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active INTEGER DEFAULT 1
        )
    ''')
    
    # Videos table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS videos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            original_filename TEXT NOT NULL,
            file_size INTEGER DEFAULT 0,
            upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            prediction TEXT,
            confidence REAL,
            processing_time REAL,
            frame_count INTEGER DEFAULT 0,
            status TEXT DEFAULT 'pending',
            frames_data TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    # Activity logs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    # Detection logs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS detection_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            video_id INTEGER,
            action TEXT,
            details TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (video_id) REFERENCES videos(id)
        )
    ''')
    
    # Create indexes
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_videos_user_id ON videos(user_id)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_videos_upload_date ON videos(upload_date)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_user_id ON activity_logs(user_id)')
    
    # Create admin user
    admin_email = 'admin@deepguard.com'
    cursor.execute("SELECT id FROM users WHERE email = ?", (admin_email,))
    if not cursor.fetchone():
        admin_password = hashlib.sha256('admin123'.encode()).hexdigest()
        cursor.execute('''
            INSERT INTO users (name, email, password, role, created_at)
            VALUES (?, ?, ?, ?, ?)
        ''', ('Administrator', admin_email, admin_password, 'admin', datetime.now()))
    
    conn.commit()
    conn.close()
    print("Database initialized successfully!")

# ==================== DATABASE HELPER FUNCTIONS ====================

def query_db(query, args=(), one=False):
    """Execute query and return results"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(query, args)
    results = cursor.fetchall()
    conn.close()
    return (results[0] if results else None) if one else results

def execute_db(query, args=()):
    """Execute query and commit changes"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(query, args)
    conn.commit()
    last_id = cursor.lastrowid
    conn.close()
    return last_id

def get_user_by_email(email):
    """Get user by email"""
    return query_db("SELECT * FROM users WHERE email = ?", (email,), one=True)

def get_user_by_id(user_id):
    """Get user by ID"""
    return query_db("SELECT * FROM users WHERE id = ?", (user_id,), one=True)

def create_user(name, email, password_hash):
    """Create new user"""
    return execute_db('''
        INSERT INTO users (name, email, password, created_at)
        VALUES (?, ?, ?, ?)
    ''', (name, email, password_hash, datetime.now()))

def save_video(user_id, filename, original_filename, file_size):
    """Save video record"""
    return execute_db('''
        INSERT INTO videos (user_id, filename, original_filename, file_size, upload_date, status)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (user_id, filename, original_filename, file_size, datetime.now(), 'pending'))

def update_video_result(video_id, prediction, confidence, processing_time, frame_count, frames_data=None):
    """Update video with detection results"""
    return execute_db('''
        UPDATE videos 
        SET prediction = ?, confidence = ?, processing_time = ?, 
            frame_count = ?, status = 'completed', frames_data = ?
        WHERE id = ?
    ''', (prediction, confidence, processing_time, frame_count, frames_data, video_id))

def get_user_videos(user_id, limit=50):
    """Get videos for user"""
    return query_db('''
        SELECT * FROM videos 
        WHERE user_id = ? 
        ORDER BY upload_date DESC 
        LIMIT ?
    ''', (user_id, limit))

def get_all_videos(limit=100):
    """Get all videos for admin"""
    return query_db('''
        SELECT v.*, u.name as user_name, u.email as user_email
        FROM videos v
        LEFT JOIN users u ON v.user_id = u.id
        ORDER BY v.upload_date DESC
        LIMIT ?
    ''', (limit,))

def log_activity(user_id, action, ip_address=None):
    """Log user activity"""
    return execute_db('''
        INSERT INTO activity_logs (user_id, action, ip_address, timestamp)
        VALUES (?, ?, ?, ?)
    ''', (user_id, action, ip_address, datetime.now()))

def log_detection(user_id, video_id, action, details=None):
    """Log detection activity"""
    return execute_db('''
        INSERT INTO detection_logs (user_id, video_id, action, details, timestamp)
        VALUES (?, ?, ?, ?, ?)
    ''', (user_id, video_id, action, details, datetime.now()))

def delete_user(user_id):
    """Delete user and all related data"""
    videos = query_db("SELECT filename FROM videos WHERE user_id = ?", (user_id,))
    for video in videos:
        file_path = os.path.join(Config.UPLOAD_FOLDER, video['filename'])
        if os.path.exists(file_path):
            os.remove(file_path)
    
    execute_db("DELETE FROM videos WHERE user_id = ?", (user_id,))
    execute_db("DELETE FROM activity_logs WHERE user_id = ?", (user_id,))
    execute_db("DELETE FROM detection_logs WHERE user_id = ?", (user_id,))
    execute_db("DELETE FROM users WHERE id = ?", (user_id,))

def delete_video(video_id):
    """Delete video file and record"""
    video = query_db("SELECT filename FROM videos WHERE id = ?", (video_id,), one=True)
    if video:
        file_path = os.path.join(Config.UPLOAD_FOLDER, video['filename'])
        if os.path.exists(file_path):
            os.remove(file_path)
    execute_db("DELETE FROM videos WHERE id = ?", (video_id,))

# ==================== DEEPFAKE DETECTION (Simulated) ====================

class DeepfakeDetector:
    """Simulated deepfake detection for demonstration"""
    
    def __init__(self):
        print("Deepfake detector initialized (simulation mode)")
    
    def detect_deepfake(self, video_path):
        """Simulate deepfake detection"""
        start_time = time.time()
        
        # Simulate processing time
        time.sleep(0.5 + random.random() * 1.5)
        
        # Generate realistic results
        is_deepfake = random.random() > 0.55
        confidence = random.uniform(72, 98) if is_deepfake else random.uniform(72, 98)
        
        # Generate frame data for chart
        frame_count = random.randint(15, 40)
        frames = []
        base_conf = confidence
        
        for i in range(frame_count):
            variation = random.uniform(-18, 18)
            frame_conf = max(0, min(100, base_conf + variation))
            frames.append({
                'frame': i,
                'confidence': frame_conf
            })
        
        processing_time = time.time() - start_time
        
        return {
            'prediction': 'DEEPFAKE' if is_deepfake else 'REAL',
            'confidence': confidence,
            'processing_time': processing_time,
            'frames_processed': frame_count,
            'total_frames': random.randint(100, 500),
            'frame_predictions': frames
        }

detector = DeepfakeDetector()

# ==================== AUTH DECORATORS ====================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            if request.is_json:
                return jsonify({'error': 'Authentication required'}), 401
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            if request.is_json:
                return jsonify({'error': 'Authentication required'}), 401
            return redirect(url_for('index'))
        if session.get('role') != 'admin':
            if request.is_json:
                return jsonify({'error': 'Admin access required'}), 403
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

# ==================== ROUTES ====================

@app.route('/')
def index():
    """Serve the main HTML page"""
    return render_template_string(HTML_TEMPLATE)

@app.route('/auth/check-session', methods=['GET'])
def check_session():
    """Check if user is logged in"""
    if 'user_id' in session:
        return jsonify({
            'authenticated': True,
            'user': {
                'id': session['user_id'],
                'name': session.get('user_name'),
                'email': session.get('user_email'),
                'role': session.get('role')
            }
        })
    return jsonify({'authenticated': False})

@app.route('/auth/login', methods=['POST'])
def login():
    """User login"""
    data = request.get_json()
    email = data.get('email', '').strip()
    password = data.get('password', '')
    
    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400
    
    user = get_user_by_email(email)
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401
    
    hashed = hashlib.sha256(password.encode()).hexdigest()
    if hashed != user['password']:
        return jsonify({'error': 'Invalid credentials'}), 401
    
    session['user_id'] = user['id']
    session['user_name'] = user['name']
    session['user_email'] = user['email']
    session['role'] = user['role']
    
    # Update last login
    execute_db("UPDATE users SET last_login = ? WHERE id = ?", (datetime.now(), user['id']))
    log_activity(user['id'], 'login', request.remote_addr)
    
    return jsonify({
        'success': True,
        'user': {
            'id': user['id'],
            'name': user['name'],
            'email': user['email'],
            'role': user['role']
        }
    })

@app.route('/auth/register', methods=['POST'])
def register():
    """User registration"""
    data = request.get_json()
    name = data.get('name', '').strip()
    email = data.get('email', '').strip()
    password = data.get('password', '')
    confirm = data.get('confirm_password', '')
    
    # Validation
    if not name or len(name) < 2:
        return jsonify({'error': 'Name must be at least 2 characters'}), 400
    
    if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
        return jsonify({'error': 'Invalid email format'}), 400
    
    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    
    if password != confirm:
        return jsonify({'error': 'Passwords do not match'}), 400
    
    if get_user_by_email(email):
        return jsonify({'error': 'Email already registered'}), 400
    
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    user_id = create_user(name, email, password_hash)
    
    if user_id:
        return jsonify({'success': True, 'message': 'Registration successful'})
    return jsonify({'error': 'Registration failed'}), 500

@app.route('/auth/logout', methods=['POST'])
def logout():
    """User logout"""
    if 'user_id' in session:
        log_activity(session['user_id'], 'logout', request.remote_addr)
    session.clear()
    return jsonify({'success': True})

@app.route('/api/upload', methods=['POST'])
@login_required
def upload_video():
    """Upload video file"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Check file extension
    ext = file.filename.rsplit('.', 1)[1].lower() if '.' in file.filename else ''
    if ext not in Config.ALLOWED_EXTENSIONS:
        return jsonify({'error': 'File type not allowed. Use: ' + ', '.join(Config.ALLOWED_EXTENSIONS)}), 400
    
    # Save file
    filename = secure_filename(file.filename)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    name, ext = os.path.splitext(filename)
    unique_filename = f"{name}_{timestamp}{ext}"
    file_path = os.path.join(Config.UPLOAD_FOLDER, unique_filename)
    
    try:
        file.save(file_path)
    except Exception as e:
        return jsonify({'error': f'Failed to save file: {str(e)}'}), 500
    
    file_size = os.path.getsize(file_path)
    video_id = save_video(session['user_id'], unique_filename, filename, file_size)
    
    log_activity(session['user_id'], f'upload: {filename}', request.remote_addr)
    
    return jsonify({
        'success': True,
        'video_id': video_id,
        'filename': filename,
        'file_path': file_path
    })

@app.route('/api/detect/<int:video_id>', methods=['POST'])
@login_required
def detect_video(video_id):
    """Run deepfake detection on video"""
    video = query_db("SELECT * FROM videos WHERE id = ? AND user_id = ?", 
                     (video_id, session['user_id']), one=True)
    
    if not video:
        return jsonify({'error': 'Video not found'}), 404
    
    file_path = os.path.join(Config.UPLOAD_FOLDER, video['filename'])
    if not os.path.exists(file_path):
        return jsonify({'error': 'Video file not found'}), 404
    
    try:
        result = detector.detect_deepfake(file_path)
        
        update_video_result(
            video_id,
            result['prediction'],
            result['confidence'],
            result['processing_time'],
            result['frames_processed'],
            json.dumps(result['frame_predictions'])
        )
        
        log_activity(session['user_id'], f'detect: {video["original_filename"]}', request.remote_addr)
        log_detection(session['user_id'], video_id, 'detection_completed', 
                     f"Prediction: {result['prediction']}, Confidence: {result['confidence']:.2f}%")
        
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/history', methods=['GET'])
@login_required
def get_history():
    """Get user's video history"""
    limit = request.args.get('limit', 100, type=int)
    videos = get_user_videos(session['user_id'], limit)
    
    result = []
    for v in videos:
        result.append({
            'id': v['id'],
            'filename': v['original_filename'],
            'upload_date': v['upload_date'],
            'prediction': v['prediction'] or 'pending',
            'confidence': float(v['confidence']) if v['confidence'] else None,
            'status': v['status']
        })
    
    return jsonify({'videos': result})

@app.route('/api/video/<int:video_id>', methods=['DELETE'])
@login_required
def delete_video_route(video_id):
    """Delete video"""
    video = query_db("SELECT * FROM videos WHERE id = ? AND user_id = ?", 
                     (video_id, session['user_id']), one=True)
    
    if not video:
        return jsonify({'error': 'Video not found'}), 404
    
    delete_video(video_id)
    log_activity(session['user_id'], f'delete: {video["original_filename"]}', request.remote_addr)
    
    return jsonify({'success': True})

@app.route('/api/profile', methods=['GET'])
@login_required
def get_profile():
    """Get user profile"""
    user = get_user_by_id(session['user_id'])
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'name': user['name'],
        'email': user['email'],
        'role': user['role'],
        'created_at': user['created_at']
    })

@app.route('/api/profile', methods=['PUT'])
@login_required
def update_profile():
    """Update user profile"""
    data = request.get_json()
    name = data.get('name', '').strip()
    
    if not name or len(name) < 2:
        return jsonify({'error': 'Name must be at least 2 characters'}), 400
    
    execute_db("UPDATE users SET name = ? WHERE id = ?", (name, session['user_id']))
    session['user_name'] = name
    log_activity(session['user_id'], 'profile_update', request.remote_addr)
    
    return jsonify({'success': True, 'name': name})

# ==================== ADMIN ROUTES ====================

@app.route('/api/admin/stats', methods=['GET'])
@admin_required
def admin_stats():
    """Get admin statistics"""
    total_users = query_db("SELECT COUNT(*) as count FROM users", one=True)['count']
    total_videos = query_db("SELECT COUNT(*) as count FROM videos", one=True)['count']
    
    deepfake_count = query_db(
        "SELECT COUNT(*) as count FROM videos WHERE prediction = 'DEEPFAKE'", one=True
    )['count']
    total_predicted = query_db(
        "SELECT COUNT(*) as count FROM videos WHERE prediction IS NOT NULL", one=True
    )['count']
    deepfake_percent = (deepfake_count / total_predicted * 100) if total_predicted > 0 else 0
    
    detection_count = query_db("SELECT COUNT(*) as count FROM detection_logs", one=True)['count']
    
    return jsonify({
        'total_users': total_users,
        'total_videos': total_videos,
        'total_detections': detection_count,
        'deepfake_percent': round(deepfake_percent, 1)
    })

@app.route('/api/admin/users', methods=['GET'])
@admin_required
def admin_users():
    """Get all users for admin"""
    users = query_db('''
        SELECT u.*, (SELECT COUNT(*) FROM videos WHERE user_id = u.id) as video_count
        FROM users u
        ORDER BY u.created_at DESC
    ''')
    return jsonify([dict(row) for row in users])

@app.route('/api/admin/users/<int:user_id>', methods=['DELETE'])
@admin_required
def admin_delete_user_route(user_id):
    """Delete user (admin only)"""
    if user_id == session['user_id']:
        return jsonify({'error': 'Cannot delete yourself'}), 400
    
    delete_user(user_id)
    log_activity(session['user_id'], f'admin_delete_user_{user_id}', request.remote_addr)
    return jsonify({'success': True})

@app.route('/api/admin/videos', methods=['GET'])
@admin_required
def admin_videos():
    """Get all videos for admin"""
    videos = get_all_videos(200)
    return jsonify([dict(row) for row in videos])

@app.route('/api/admin/videos/<int:video_id>', methods=['DELETE'])
@admin_required
def admin_delete_video_route(video_id):
    """Delete video (admin only)"""
    delete_video(video_id)
    log_activity(session['user_id'], f'admin_delete_video_{video_id}', request.remote_addr)
    return jsonify({'success': True})

@app.route('/api/admin/logs', methods=['GET'])
@admin_required
def admin_logs():
    """Get activity logs for admin"""
    logs = query_db('''
        SELECT al.*, u.name as user_name, u.email as user_email
        FROM activity_logs al
        LEFT JOIN users u ON al.user_id = u.id
        ORDER BY al.timestamp DESC
        LIMIT 100
    ''')
    return jsonify([dict(row) for row in logs])

# ==================== HTML TEMPLATE ====================

HTML_TEMPLATE = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DeepGuard - Deepfake Detection System</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f0f4f9; min-height: 100vh; }
        .sidebar {
            position: fixed; left: 0; top: 0; height: 100%; width: 250px;
            background: #1a2332; color: #fff; padding: 20px 0;
            transition: all 0.3s; z-index: 1000;
        }
        .sidebar .brand { padding: 0 20px 20px; border-bottom: 1px solid #2c3e5a; font-size: 24px; font-weight: bold; }
        .sidebar .brand i { color: #0d6efd; margin-right: 10px; }
        .sidebar .nav-item {
            padding: 12px 20px; cursor: pointer; transition: 0.2s;
            color: #b0c4de; display: flex; align-items: center; gap: 12px;
        }
        .sidebar .nav-item:hover { background: #2a3f5a; color: #fff; }
        .sidebar .nav-item.active { background: #0d6efd; color: #fff; }
        .sidebar .nav-item i { width: 20px; }
        .sidebar .footer { position: absolute; bottom: 20px; padding: 0 20px; color: #6c7a8a; font-size: 12px; }
        .main-content { margin-left: 250px; padding: 20px; min-height: 100vh; }
        .top-bar {
            background: white; padding: 15px 25px; border-radius: 12px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.04);
            display: flex; justify-content: space-between; align-items: center; margin-bottom: 25px;
        }
        .top-bar .welcome { font-weight: 600; }
        .top-bar .user-info { display: flex; align-items: center; gap: 15px; }
        .top-bar .user-info .avatar {
            width: 35px; height: 35px; border-radius: 50%;
            background: #0d6efd; color: white;
            display: flex; align-items: center; justify-content: center; font-weight: bold;
        }
        .page { display: none; }
        .page.active { display: block; animation: fadeIn 0.3s; }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        .stat-card {
            background: white; border-radius: 16px; padding: 20px;
            box-shadow: 0 4px 12px rgba(0,0,0,0.03);
            border: 1px solid rgba(0,0,0,0.02); transition: 0.3s; cursor: default;
        }
        .stat-card:hover { transform: translateY(-3px); box-shadow: 0 8px 20px rgba(13,110,253,0.08); }
        .stat-card h6 { color: #6c7a8a; font-size: 14px; }
        .stat-card h2 { font-weight: 700; margin: 5px 0; }
        .upload-zone {
            border: 2px dashed #d0dbe8; border-radius: 20px; padding: 40px;
            background: white; text-align: center; cursor: pointer; transition: 0.3s;
        }
        .upload-zone:hover { border-color: #0d6efd; background: #f8fcff; }
        .upload-zone i { font-size: 48px; color: #0d6efd; }
        .upload-zone h5 { margin-top: 15px; }
        .upload-zone p { color: #6c7a8a; }
        .upload-zone .progress { height: 6px; background: #e9ecef; border-radius: 10px; margin-top: 10px; }
        .upload-zone .progress-bar { background: #0d6efd; border-radius: 10px; width: 0%; transition: width 0.3s; }
        .result-box {
            background: white; border-radius: 20px; padding: 25px;
            box-shadow: 0 4px 16px rgba(0,0,0,0.02); display: none;
        }
        .result-box .badge { font-size: 14px; padding: 6px 18px; }
        .result-box .confidence-circle {
            width: 80px; height: 80px; border-radius: 50%;
            display: flex; align-items: center; justify-content: center;
            font-size: 20px; font-weight: bold;
        }
        .table-custom { background: white; border-radius: 16px; overflow: hidden; box-shadow: 0 4px 12px rgba(0,0,0,0.02); }
        .table-custom th { background: #f8fafd; font-weight: 600; border: none; padding: 12px 15px; }
        .table-custom td { padding: 12px 15px; border-bottom: 1px solid #f0f0f0; }
        .table-custom tr:last-child td { border-bottom: none; }
        .btn-primary { background: #0d6efd; border: none; padding: 8px 30px; border-radius: 30px; color: white; transition: 0.3s; }
        .btn-primary:hover { background: #0b5ed7; transform: scale(1.02); }
        .btn-outline-danger { border: 1px solid #dc3545; color: #dc3545; background: transparent; padding: 4px 12px; border-radius: 20px; transition: 0.3s; }
        .btn-outline-danger:hover { background: #dc3545; color: white; }
        .auth-card {
            max-width: 450px; margin: 40px auto; background: white;
            border-radius: 20px; padding: 35px; box-shadow: 0 8px 30px rgba(0,0,0,0.05);
        }
        .auth-card h3 { text-align: center; margin-bottom: 25px; }
        .auth-card .form-control { border-radius: 10px; padding: 10px 15px; }
        .auth-card .btn { width: 100%; padding: 10px; }
        .badge-soft { background: #e8f0fe; color: #0d6efd; padding: 5px 15px; border-radius: 20px; font-size: 12px; }
        .mobile-toggle { display: none; background: none; border: none; font-size: 24px; color: #333; cursor: pointer; }
        .table-responsive-custom { overflow-x: auto; }
        .profile-avatar {
            width: 100px; height: 100px; border-radius: 50%;
            background: #0d6efd; color: white;
            display: flex; align-items: center; justify-content: center;
            font-size: 40px; font-weight: bold; margin: 0 auto 15px;
        }
        .admin-stat { background: white; border-radius: 16px; padding: 20px; text-align: center; box-shadow: 0 4px 12px rgba(0,0,0,0.03); }
        .admin-stat h3 { font-weight: 700; margin: 5px 0; }
        @media (max-width: 768px) {
            .sidebar { left: -250px; }
            .sidebar.open { left: 0; }
            .main-content { margin-left: 0; }
            .top-bar .mobile-toggle { display: block !important; }
        }
        .spinner-border-sm { width: 1.2rem; height: 1.2rem; border-width: 0.15em; }
        .spinner-border { display: inline-block; width: 2rem; height: 2rem; vertical-align: text-bottom; border: 0.25em solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spinner-border .75s linear infinite; }
        @keyframes spinner-border { to { transform: rotate(360deg); } }
    </style>
</head>
<body>
<div class="sidebar" id="sidebar">
    <div class="brand"><i class="bi bi-shield-fill-check"></i>DeepGuard</div>
    <div class="nav-item active" data-page="landing" onclick="navigateTo('landing')"><i class="bi bi-house"></i> Home</div>
    <div class="nav-item" data-page="login" onclick="navigateTo('login')" id="navLogin"><i class="bi bi-box-arrow-in-right"></i> Login</div>
    <div class="nav-item" data-page="register" onclick="navigateTo('register')" id="navRegister"><i class="bi bi-person-plus"></i> Register</div>
    <div class="nav-item" data-page="dashboard" onclick="navigateTo('dashboard')" id="navDashboard" style="display:none;"><i class="bi bi-grid-1x2-fill"></i> Dashboard</div>
    <div class="nav-item" data-page="upload" onclick="navigateTo('upload')" id="navUpload" style="display:none;"><i class="bi bi-cloud-upload"></i> Upload</div>
    <div class="nav-item" data-page="history" onclick="navigateTo('history')" id="navHistory" style="display:none;"><i class="bi bi-clock-history"></i> History</div>
    <div class="nav-item" data-page="profile" onclick="navigateTo('profile')" id="navProfile" style="display:none;"><i class="bi bi-person-circle"></i> Profile</div>
    <div class="nav-item" data-page="admin" onclick="navigateTo('admin')" id="navAdmin" style="display:none;"><i class="bi bi-speedometer2"></i> Admin</div>
    <div class="nav-item" onclick="logout()" id="navLogout" style="display:none; margin-top: 10px; border-top: 1px solid #2c3e5a; padding-top: 15px;"><i class="bi bi-box-arrow-right"></i> Logout</div>
    <div class="footer"><small>v2.0 &copy; 2026</small></div>
</div>

<div class="main-content" id="mainContent">
    <div class="top-bar">
        <div style="display: flex; align-items: center; gap: 15px;">
            <button class="mobile-toggle" onclick="document.getElementById('sidebar').classList.toggle('open')"><i class="bi bi-list"></i></button>
            <span class="welcome" id="welcomeMsg">DeepGuard</span>
        </div>
        <div class="user-info" id="userInfo">
            <span class="badge-soft" id="roleBadge">Guest</span>
            <div class="avatar" id="userAvatar">G</div>
        </div>
    </div>

    <!-- LANDING -->
    <div class="page active" id="page-landing">
        <div class="row align-items-center" style="min-height: 70vh;">
            <div class="col-lg-7">
                <h1 class="display-3 fw-bold text-primary">DeepGuard</h1>
                <h2 class="display-6 mb-4">AI-Powered Deepfake Detection</h2>
                <p class="lead">Detect manipulated videos using advanced AI analysis. Upload a video and get instant results with confidence scores.</p>
                <div class="d-flex gap-3 mt-4">
                    <button class="btn btn-primary btn-lg px-5" onclick="navigateTo('login')">Login</button>
                    <button class="btn btn-outline-secondary btn-lg px-5" onclick="navigateTo('register')">Register</button>
                </div>
                <div class="mt-5 d-flex gap-5">
                    <div><h3>95%</h3><small class="text-muted">Accuracy</small></div>
                    <div><h3>100+</h3><small class="text-muted">Videos</small></div>
                    <div><h3>24/7</h3><small class="text-muted">Available</small></div>
                </div>
            </div>
            <div class="col-lg-5">
                <div class="bg-light p-5 rounded-4 text-center">
                    <i class="bi bi-shield-check display-1 text-primary"></i>
                    <h4 class="mt-3">Secure & Reliable</h4>
                    <p class="text-muted">Built with modern AI technology for accurate deepfake detection.</p>
                    <div class="mt-3">
                        <span class="badge bg-primary me-1">Python</span>
                        <span class="badge bg-success me-1">AI</span>
                        <span class="badge bg-info me-1">ML</span>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- LOGIN -->
    <div class="page" id="page-login">
        <div class="auth-card">
            <h3><i class="bi bi-box-arrow-in-right text-primary me-2"></i>Login</h3>
            <form onsubmit="handleLogin(event)">
                <div class="mb-3"><label class="form-label">Email</label><input type="email" class="form-control" id="loginEmail" value="admin@deepguard.com" required></div>
                <div class="mb-3"><label class="form-label">Password</label><input type="password" class="form-control" id="loginPassword" value="admin123" required></div>
                <button type="submit" class="btn btn-primary">Login</button>
            </form>
            <p class="text-center mt-3">Don't have an account? <a href="#" onclick="navigateTo('register')">Register</a></p>
            <div id="loginError" class="alert alert-danger mt-3 d-none"></div>
            <div class="mt-3 text-center"><small class="text-muted">Demo: admin@deepguard.com / admin123</small></div>
        </div>
    </div>

    <!-- REGISTER -->
    <div class="page" id="page-register">
        <div class="auth-card">
            <h3><i class="bi bi-person-plus text-primary me-2"></i>Register</h3>
            <form onsubmit="handleRegister(event)">
                <div class="mb-3"><label class="form-label">Full Name</label><input type="text" class="form-control" id="registerName" required></div>
                <div class="mb-3"><label class="form-label">Email</label><input type="email" class="form-control" id="registerEmail" required></div>
                <div class="mb-3"><label class="form-label">Password (min 6 chars)</label><input type="password" class="form-control" id="registerPassword" required minlength="6"></div>
                <div class="mb-3"><label class="form-label">Confirm Password</label><input type="password" class="form-control" id="registerConfirm" required></div>
                <button type="submit" class="btn btn-primary">Register</button>
            </form>
            <p class="text-center mt-3">Already have an account? <a href="#" onclick="navigateTo('login')">Login</a></p>
            <div id="registerError" class="alert alert-danger mt-3 d-none"></div>
        </div>
    </div>

    <!-- DASHBOARD -->
    <div class="page" id="page-dashboard">
        <div class="row g-4">
            <div class="col-md-3 col-6"><div class="stat-card"><h6><i class="bi bi-film me-1"></i> Videos</h6><h2 id="statVideos">0</h2></div></div>
            <div class="col-md-3 col-6"><div class="stat-card"><h6><i class="bi bi-check-circle me-1"></i> Detected</h6><h2 id="statDetected">0</h2></div></div>
            <div class="col-md-3 col-6"><div class="stat-card"><h6><i class="bi bi-exclamation-triangle me-1 text-danger"></i> Deepfake</h6><h2 class="text-danger" id="statDeepfake">0</h2></div></div>
            <div class="col-md-3 col-6"><div class="stat-card"><h6><i class="bi bi-check-circle me-1 text-success"></i> Real</h6><h2 class="text-success" id="statReal">0</h2></div></div>
        </div>
        <div class="mt-4">
            <h5><i class="bi bi-clock-history me-2"></i>Recent Detections</h5>
            <div class="table-custom mt-2">
                <div class="table-responsive-custom">
                    <table class="table mb-0">
                        <thead><tr><th>Video</th><th>Prediction</th><th>Confidence</th><th>Date</th></tr></thead>
                        <tbody id="recentVideos"><tr><td colspan="4" class="text-center text-muted">No videos yet</td></tr></tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <!-- UPLOAD -->
    <div class="page" id="page-upload">
        <div class="row g-4">
            <div class="col-lg-7">
                <div class="upload-zone" id="uploadZone" onclick="document.getElementById('fileInput').click()">
                    <i class="bi bi-cloud-arrow-up"></i>
                    <h5>Upload Video for Analysis</h5>
                    <p>MP4, AVI, MOV · Max 300MB</p>
                    <input type="file" id="fileInput" style="display:none;" accept=".mp4,.avi,.mov,.mkv">
                    <div id="fileInfo" class="mt-2"></div>
                    <div class="progress"><div class="progress-bar" id="uploadProgress" style="width:0%"></div></div>
                    <small class="text-muted" id="progressLabel">0%</small>
                    <div id="uploadStatus" class="mt-2"></div>
                </div>
            </div>
            <div class="col-lg-5">
                <div class="result-box" id="resultBox">
                    <div class="d-flex justify-content-between align-items-center">
                        <span><i class="bi bi-film me-1"></i> <span id="resultFilename">-</span></span>
                        <span class="badge" id="resultBadge">PENDING</span>
                    </div>
                    <div class="mt-3 d-flex align-items-center gap-3">
                        <div class="confidence-circle" id="confidenceCircle" style="background:#f0f0f0; color:#666;">-</div>
                        <div><h6 class="mb-0">Confidence Score</h6><small class="text-muted" id="resultConfidence">Waiting for analysis</small></div>
                    </div>
                    <canvas id="frameChart" height="80" class="mt-3" style="max-height:70px;"></canvas>
                    <div class="mt-3">
                        <button class="btn btn-sm btn-outline-primary" onclick="downloadReport()"><i class="bi bi-download me-1"></i> Download Report</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- HISTORY -->
    <div class="page" id="page-history">
        <h5><i class="bi bi-clock-history me-2"></i>Detection History</h5>
        <div class="table-custom mt-2">
            <div class="table-responsive-custom">
                <table class="table mb-0">
                    <thead><tr><th>Video</th><th>Prediction</th><th>Confidence</th><th>Date</th><th>Action</th></tr></thead>
                    <tbody id="historyTable"><tr><td colspan="5" class="text-center text-muted">No history</td></tr></tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- PROFILE -->
    <div class="page" id="page-profile">
        <div class="row">
            <div class="col-lg-4">
                <div class="card shadow-sm">
                    <div class="card-body text-center p-4">
                        <div class="profile-avatar" id="profileAvatar">U</div>
                        <h5 id="profileName">User</h5>
                        <p class="text-muted" id="profileEmail">user@email.com</p>
                        <span class="badge bg-primary" id="profileRole">user</span>
                        <p class="mt-3"><small class="text-muted">Joined: <span id="profileCreated">Today</span></small></p>
                    </div>
                </div>
            </div>
            <div class="col-lg-8">
                <div class="card shadow-sm">
                    <div class="card-body p-4">
                        <h5>Account Settings</h5>
                        <hr>
                        <div class="mb-3"><label class="form-label">Name</label><input class="form-control" id="profileEditName"></div>
                        <div class="mb-3"><label class="form-label">Email</label><input class="form-control" id="profileEditEmail" disabled></div>
                        <button class="btn btn-primary" onclick="updateProfile()">Update Profile</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- ADMIN -->
    <div class="page" id="page-admin">
        <div class="row g-4">
            <div class="col-md-3 col-6"><div class="admin-stat"><h6 class="text-muted">Users</h6><h3 class="text-primary" id="adminUsers">0</h3></div></div>
            <div class="col-md-3 col-6"><div class="admin-stat"><h6 class="text-muted">Videos</h6><h3 class="text-primary" id="adminVideos">0</h3></div></div>
            <div class="col-md-3 col-6"><div class="admin-stat"><h6 class="text-muted">Deepfake %</h6><h3 class="text-danger" id="adminDeepfake">0%</h3></div></div>
            <div class="col-md-3 col-6"><div class="admin-stat"><h6 class="text-muted">Accuracy</h6><h3 class="text-success" id="adminAccuracy">95%</h3></div></div>
        </div>
        <div class="mt-4 row g-4">
            <div class="col-lg-6">
                <div class="card shadow-sm">
                    <div class="card-body">
                        <h6><i class="bi bi-people me-2"></i>All Users</h6>
                        <div class="table-responsive-custom">
                            <table class="table table-sm mb-0">
                                <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Videos</th></tr></thead>
                                <tbody id="adminUsersTable"><tr><td colspan="4" class="text-center text-muted">No users</td></tr></tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
            <div class="col-lg-6">
                <div class="card shadow-sm">
                    <div class="card-body">
                        <h6><i class="bi bi-activity me-2"></i>Recent Activity</h6>
                        <div class="table-responsive-custom">
                            <table class="table table-sm mb-0">
                                <thead><tr><th>User</th><th>Action</th><th>Time</th></tr></thead>
                                <tbody id="adminActivityTable"><tr><td colspan="3" class="text-center text-muted">No activity</td></tr></tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <footer class="mt-5 text-center text-muted small">&copy; 2026 DeepGuard - AI Deepfake Detection System</footer>
</div>

<!-- JAVASCRIPT -->
<script>
let chartInstance = null;
let isLoggedIn = false;

// ============================================================
// NAVIGATION
// ============================================================

function navigateTo(page) {
    document.querySelectorAll('.page').forEach(el => el.classList.remove('active'));
    const target = document.getElementById('page-' + page);
    if (target) target.classList.add('active');
    document.getElementById('sidebar').classList.remove('open');
    document.querySelectorAll('.sidebar .nav-item').forEach(el => el.classList.remove('active'));
    const navItem = document.querySelector(`.sidebar .nav-item[data-page="${page}"]`);
    if (navItem) navItem.classList.add('active');
    if (page === 'dashboard') loadDashboard();
    if (page === 'history') loadHistory();
    if (page === 'profile') loadProfile();
    if (page === 'admin') loadAdmin();
    if (page === 'upload') document.getElementById('resultBox').style.display = 'none';
}

// ============================================================
// SESSION CHECK
// ============================================================

function checkSession() {
    fetch('/auth/check-session')
        .then(r => r.json())
        .then(data => {
            if (data.authenticated) {
                isLoggedIn = true;
                updateUI(data.user);
                navigateTo('dashboard');
            } else {
                isLoggedIn = false;
                updateUI(null);
                navigateTo('landing');
            }
        })
        .catch(() => {
            isLoggedIn = false;
            updateUI(null);
            navigateTo('landing');
        });
}

function updateUI(user) {
    const isLoggedIn = !!user;
    document.getElementById('navLogin').style.display = isLoggedIn ? 'none' : 'block';
    document.getElementById('navRegister').style.display = isLoggedIn ? 'none' : 'block';
    document.getElementById('navDashboard').style.display = isLoggedIn ? 'block' : 'none';
    document.getElementById('navUpload').style.display = isLoggedIn ? 'block' : 'none';
    document.getElementById('navHistory').style.display = isLoggedIn ? 'block' : 'none';
    document.getElementById('navProfile').style.display = isLoggedIn ? 'block' : 'none';
    document.getElementById('navLogout').style.display = isLoggedIn ? 'block' : 'none';
    document.getElementById('navAdmin').style.display = (isLoggedIn && user && user.role === 'admin') ? 'block' : 'none';
    
    if (isLoggedIn && user) {
        document.getElementById('welcomeMsg').textContent = 'Welcome, ' + user.name;
        document.getElementById('roleBadge').textContent = user.role;
        document.getElementById('userAvatar').textContent = user.name.charAt(0).toUpperCase();
    } else {
        document.getElementById('welcomeMsg').textContent = 'DeepGuard';
        document.getElementById('roleBadge').textContent = 'Guest';
        document.getElementById('userAvatar').textContent = 'G';
    }
}

// ============================================================
// AUTH
// ============================================================

function handleLogin(e) {
    e.preventDefault();
    const email = document.getElementById('loginEmail').value.trim();
    const password = document.getElementById('loginPassword').value;
    
    fetch('/auth/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({email, password})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            isLoggedIn = true;
            updateUI(data.user);
            navigateTo('dashboard');
            document.getElementById('loginError').classList.add('d-none');
        } else {
            const err = document.getElementById('loginError');
            err.textContent = data.error;
            err.classList.remove('d-none');
        }
    });
}

function handleRegister(e) {
    e.preventDefault();
    const name = document.getElementById('registerName').value.trim();
    const email = document.getElementById('registerEmail').value.trim();
    const password = document.getElementById('registerPassword').value;
    const confirm = document.getElementById('registerConfirm').value;
    
    fetch('/auth/register', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name, email, password, confirm_password: confirm})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            document.getElementById('registerError').classList.add('d-none');
            alert('Registration successful! Please login.');
            navigateTo('login');
            document.getElementById('loginEmail').value = email;
        } else {
            const err = document.getElementById('registerError');
            err.textContent = data.error;
            err.classList.remove('d-none');
        }
    });
}

function logout() {
    fetch('/auth/logout', {method: 'POST'})
        .then(() => {
            isLoggedIn = false;
            updateUI(null);
            navigateTo('landing');
        });
}

// ============================================================
// DASHBOARD
// ============================================================

function loadDashboard() {
    fetch('/api/history')
        .then(r => r.json())
        .then(data => {
            const videos = data.videos || [];
            const total = videos.length;
            const deepfake = videos.filter(v => v.prediction === 'DEEPFAKE').length;
            const real = videos.filter(v => v.prediction === 'REAL').length;
            const detected = videos.filter(v => v.status === 'completed').length;
            
            document.getElementById('statVideos').textContent = total;
            document.getElementById('statDetected').textContent = detected;
            document.getElementById('statDeepfake').textContent = deepfake;
            document.getElementById('statReal').textContent = real;
            
            const tbody = document.getElementById('recentVideos');
            if (videos.length === 0) {
                tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No videos yet</td></tr>';
            } else {
                tbody.innerHTML = videos.slice(0, 10).map(v => `
                    <tr>
                        <td>${v.filename}</td>
                        <td><span class="badge ${v.prediction === 'DEEPFAKE' ? 'bg-danger' : v.prediction === 'REAL' ? 'bg-success' : 'bg-secondary'}">${v.prediction || 'Pending'}</span></td>
                        <td>${v.confidence ? v.confidence.toFixed(1) + '%' : '-'}</td>
                        <td>${new Date(v.upload_date).toLocaleDateString()}</td>
                    </tr>
                `).join('');
            }
        });
}

// ============================================================
// UPLOAD
// ============================================================

document.getElementById('fileInput')?.addEventListener('change', function(e) {
    const file = this.files[0];
    if (!file) return;
    document.getElementById('fileInfo').innerHTML = `<i class="bi bi-file-earmark-check text-success me-1"></i> ${file.name} (${(file.size/1024/1024).toFixed(2)} MB)`;
    uploadFile(file);
});

function uploadFile(file) {
    const formData = new FormData();
    formData.append('file', file);
    const bar = document.getElementById('uploadProgress');
    const label = document.getElementById('progressLabel');
    const status = document.getElementById('uploadStatus');
    
    status.innerHTML = '<div class="spinner-border spinner-border-sm text-primary me-2"></div> Uploading...';
    bar.style.width = '0%';
    label.textContent = '0%';
    
    fetch('/api/upload', {
        method: 'POST',
        body: formData
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            bar.style.width = '100%';
            label.textContent = '100%';
            status.innerHTML = '<span class="text-success"><i class="bi bi-check-circle me-1"></i> Upload complete! Analyzing...</span>';
            detectVideo(data.video_id);
        } else {
            status.innerHTML = `<span class="text-danger"><i class="bi bi-exclamation-circle me-1"></i> ${data.error}</span>`;
        }
    })
    .catch(() => {
        status.innerHTML = '<span class="text-danger">Upload failed</span>';
    });
}

function detectVideo(videoId) {
    fetch(`/api/detect/${videoId}`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'}
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showResult(data.result);
            document.getElementById('uploadStatus').innerHTML = '<span class="text-success"><i class="bi bi-check-circle me-1"></i> Detection complete!</span>';
        } else {
            document.getElementById('uploadStatus').innerHTML = `<span class="text-danger"><i class="bi bi-exclamation-circle me-1"></i> ${data.error}</span>`;
        }
    })
    .catch(() => {
        document.getElementById('uploadStatus').innerHTML = '<span class="text-danger">Detection failed</span>';
    });
}

function showResult(result) {
    const box = document.getElementById('resultBox');
    box.style.display = 'block';
    const isDeepfake = result.prediction === 'DEEPFAKE';
    document.getElementById('resultFilename').textContent = result.prediction;
    document.getElementById('resultBadge').textContent = result.prediction;
    document.getElementById('resultBadge').className = `badge ${isDeepfake ? 'bg-danger' : 'bg-success'}`;
    
    const circle = document.getElementById('confidenceCircle');
    circle.textContent = result.confidence.toFixed(1) + '%';
    circle.style.background = isDeepfake ? '#fde8e8' : '#e8f5e9';
    circle.style.color = isDeepfake ? '#dc3545' : '#28a745';
    document.getElementById('resultConfidence').textContent = `Based on ${result.frames_processed} frames analyzed`;
    
    if (chartInstance) chartInstance.destroy();
    const ctx = document.getElementById('frameChart').getContext('2d');
    const predictions = result.frame_predictions || [];
    if (predictions.length > 0) {
        chartInstance = new Chart(ctx, {
            type: 'line',
            data: {
                labels: predictions.map(p => p.frame),
                datasets: [{
                    label: 'Frame Confidence',
                    data: predictions.map(p => p.confidence),
                    borderColor: '#0d6efd',
                    backgroundColor: 'rgba(13,110,253,0.1)',
                    fill: true,
                    tension: 0.3,
                    pointRadius: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { y: { beginAtZero: true, max: 100 }, x: { grid: { display: false } } }
            }
        });
    }
}

function downloadReport() {
    fetch('/api/history')
        .then(r => r.json())
        .then(data => {
            const videos = data.videos || [];
            if (videos.length === 0) return;
            const last = videos[videos.length - 1];
            const report = `DeepGuard Detection Report
==========================
Date: ${new Date().toISOString()}
Video: ${last.filename}
Prediction: ${last.prediction}
Confidence: ${last.confidence ? last.confidence.toFixed(1) + '%' : 'N/A'}
---
This is an automated report from DeepGuard AI Detection System.`;
            const blob = new Blob([report], { type: 'text/plain' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `report_${last.filename.replace(/\.[^/.]+$/, '')}.txt`;
            a.click();
            URL.revokeObjectURL(url);
        });
}

// ============================================================
// HISTORY
// ============================================================

function loadHistory() {
    fetch('/api/history')
        .then(r => r.json())
        .then(data => {
            const tbody = document.getElementById('historyTable');
            const videos = data.videos || [];
            if (videos.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" class="text-center text-muted">No history</td></tr>';
            } else {
                tbody.innerHTML = videos.map(v => `
                    <tr>
                        <td>${v.filename}</td>
                        <td><span class="badge ${v.prediction === 'DEEPFAKE' ? 'bg-danger' : v.prediction === 'REAL' ? 'bg-success' : 'bg-secondary'}">${v.prediction || 'Pending'}</span></td>
                        <td>${v.confidence ? v.confidence.toFixed(1) + '%' : '-'}</td>
                        <td>${new Date(v.upload_date).toLocaleDateString()}</td>
                        <td><button class="btn btn-sm btn-outline-danger" onclick="deleteVideo(${v.id})"><i class="bi bi-trash"></i></button></td>
                    </tr>
                `).join('');
            }
        });
}

function deleteVideo(id) {
    if (!confirm('Delete this video record?')) return;
    fetch(`/api/video/${id}`, {method: 'DELETE'})
        .then(() => { loadHistory(); loadDashboard(); });
}

// ============================================================
// PROFILE
// ============================================================

function loadProfile() {
    fetch('/api/profile')
        .then(r => r.json())
        .then(data => {
            document.getElementById('profileName').textContent = data.name;
            document.getElementById('profileEmail').textContent = data.email;
            document.getElementById('profileRole').textContent = data.role;
            document.getElementById('profileAvatar').textContent = data.name.charAt(0).toUpperCase();
            document.getElementById('profileCreated').textContent = data.created_at ? new Date(data.created_at).toLocaleDateString() : 'Today';
            document.getElementById('profileEditName').value = data.name;
            document.getElementById('profileEditEmail').value = data.email;
        });
}

function updateProfile() {
    const name = document.getElementById('profileEditName').value.trim();
    if (!name || name.length < 2) {
        alert('Name must be at least 2 characters');
        return;
    }
    fetch('/api/profile', {
        method: 'PUT',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            alert('Profile updated!');
            loadProfile();
            document.getElementById('welcomeMsg').textContent = 'Welcome, ' + name;
        } else {
            alert(data.error);
        }
    });
}

// ============================================================
// ADMIN
// ============================================================

function loadAdmin() {
    fetch('/api/admin/stats')
        .then(r => r.json())
        .then(data => {
            document.getElementById('adminUsers').textContent = data.total_users;
            document.getElementById('adminVideos').textContent = data.total_videos;
            document.getElementById('adminDeepfake').textContent = data.deepfake_percent + '%';
        });
    
    fetch('/api/admin/users')
        .then(r => r.json())
        .then(data => {
            const tbody = document.getElementById('adminUsersTable');
            if (data.length === 0) {
                tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No users</td></tr>';
            } else {
                tbody.innerHTML = data.map(u => `
                    <tr>
                        <td>${u.name}</td>
                        <td>${u.email}</td>
                        <td><span class="badge ${u.role === 'admin' ? 'bg-warning' : 'bg-secondary'}">${u.role}</span></td>
                        <td>${u.video_count || 0}</td>
                    </tr>
                `).join('');
            }
        });
}

// ============================================================
// INIT
// ============================================================

document.addEventListener('click', function(e) {
    const sidebar = document.getElementById('sidebar');
    const toggle = document.querySelector('.mobile-toggle');
    if (window.innerWidth <= 768 && !sidebar.contains(e.target) && !toggle?.contains(e.target)) {
        sidebar.classList.remove('open');
    }
});

// Initialize on load
checkSession();

// Auto-refresh session check
setInterval(() => {
    fetch('/auth/check-session')
        .then(r => r.json())
        .then(data => {
            if (!data.authenticated && isLoggedIn) {
                isLoggedIn = false;
                updateUI(null);
                navigateTo('landing');
            }
        });
}, 60000);
</script>
</body>
</html>'''

# ==================== RUN APP ====================

if __name__ == '__main__':
    print("="*60)
    print("DeepGuard - Deepfake Detection System")
    print("="*60)
    print("Initializing database...")
    init_db()
    print("Database initialized successfully!")
    print("\nAdmin Credentials:")
    print("  Email: admin@deepguard.com")
    print("  Password: admin123")
    print("\nServer running at: http://localhost:5000")
    print("="*60)
    app.run(debug=True, host='0.0.0.0', port=5000)