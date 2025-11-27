# app.py
# Flask + thread manager to start/stop sniffer & generator and stream events via SSE
from flask import Flask, jsonify, Response, render_template, request, session, redirect, url_for
import threading, time, queue, signal, os, json
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime 

HONEYPOT_RUNNING = False


# adjust these if your host-only interface or VM IP differ
HOST_ONLY_IFACE = r'\\Device\\NPF_{A96BF06E-C8EC-4638-B5B5-FEE7C1361AC4}'
VM_IP = '192.168.156.3'

from sniffer import SnifferWorker
from generator import GeneratorWorker

db = mysql.connector.connect(
    host="localhost",
    user="root",       
    password="password",       
    database="web_honeypot"
)
cursor = db.cursor(dictionary=True)


app = Flask(__name__, template_folder='templates', static_folder='static')
app.secret_key = os.getenv('FLASK_SECRET', 'change_this_dev_secret')  # change for production



# helper: require login for protected endpoints
def login_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('logged_in'):
            # If request expects HTML, redirect to login page
            # else return 401 JSON for API clients
            if request.accept_mimetypes.accept_html:
                return redirect(url_for('login_page'))
            return jsonify({"error": "authentication required"}), 401
        return fn(*args, **kwargs)
    return wrapper


# shared queue for sniffer/generator -> SSE
event_queue = queue.Queue()

sniffer_worker = None
generator_worker = None
workers_lock = threading.Lock()

# ---- Authentication routes ----
@app.route('/login')
def login_page():
    # if already logged-in, redirect to main UI
    if session.get('logged_in'):
        return redirect(url_for('index'))
    return render_template('login.html')

@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    # 1. Fetch user from DB
    cursor.execute("SELECT * FROM admin WHERE username=%s", (username,))
    user = cursor.fetchone()

    # 2. Check password hash
    if user and check_password_hash(user['password'], password):
        session['logged_in'] = True
        session['user'] = username
        return jsonify({"status": "ok"})  # frontend will redirect

    # 3. Invalid credentials
    return jsonify({"error": "invalid credentials"}), 401



@app.route('/api/logout', methods=['POST'])
def api_logout():
    session.clear()
    return jsonify({"status": "logged out"})

@app.route("/register")
def register_page():
    return render_template("register.html")

@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    # 1. Validate input
    if not email or not username or not password:
        return jsonify({"status": "error", "message": "Missing fields"}), 400

    # 2. Check if user already exists
    cursor.execute("SELECT * FROM admin WHERE username=%s OR email=%s", (username, email))
    if cursor.fetchone():
        return jsonify({"status": "error", "message": "User already exists"}), 400

    # 3. Hash password
    hashed_pw = generate_password_hash(password)

    # 4. Insert into DB
    cursor.execute(
        "INSERT INTO admin (username, email, password) VALUES (%s, %s, %s)",
        (username, email, hashed_pw)
    )
    db.commit()

    # 5. Return success (frontend will handle redirect)
    return jsonify({"status": "ok"})



# ---- UI route (protected) ----
@app.route('/')
@login_required
def index():
    return render_template('index.html')

# ---- Honeypot control / status routes (protected) ----

@app.route('/api/honeypot/status', methods=['GET'])
@login_required
def status():
    # Always return the stable boolean flag
    return jsonify({"running": HONEYPOT_RUNNING})


@app.route('/api/honeypot/start', methods=['POST'])
@login_required
def start_honeypot():
    global sniffer_worker, generator_worker, HONEYPOT_RUNNING
    print("API /api/honeypot/start called")   # debug

    with workers_lock:
        # If already running, block duplicate starts
        if HONEYPOT_RUNNING:
            print("Start called but honeypot already running")
            return jsonify({"status": "already running"}), 400

        # Mark running BEFORE starting threads (prevents flicker)
        HONEYPOT_RUNNING = True

        # Start sniffer
        sniffer_worker = SnifferWorker(iface=HOST_ONLY_IFACE, out_queue=event_queue)
        sniffer_worker.start()
        print("SnifferWorker started on iface:", HOST_ONLY_IFACE)

        # Start generator (optional)
        gen_conf = request.get_json(silent=True) or {}
        gen_enable = gen_conf.get('generate', True)

        if gen_enable:
            generator_worker = GeneratorWorker(dst_ip=VM_IP, out_queue=event_queue, rate=0.9)
            generator_worker.start()
            print("GeneratorWorker started -> dst:", VM_IP)

    return jsonify({"status": "started"})


@app.route('/api/honeypot/stop', methods=['POST'])
@login_required
def stop_honeypot():
    global sniffer_worker, generator_worker, HONEYPOT_RUNNING

    with workers_lock:
        # Stop threads immediately
        if sniffer_worker:
            sniffer_worker.stop()
            sniffer_worker = None

        if generator_worker:
            generator_worker.stop()
            generator_worker = None

        # Mark as NOT running
        HONEYPOT_RUNNING = False

    return jsonify({"status": "stopped"})


# ---- SSE stream (protected) ----
def sse_format(msg):
    # msg should be a JSON string or dict
    if isinstance(msg, dict):
        s = json.dumps(msg)
    else:
        s = str(msg)
    return f"data: {s}\n\n"

@app.route('/stream')
@login_required
def stream():
    def event_stream():
        try:
            while True:
                item = event_queue.get()
                yield sse_format(item)
        except GeneratorExit:
            # client disconnected
            return
    return Response(event_stream(), mimetype='text/event-stream')

# ---- graceful shutdown ----
def shutdown_handler(sig, frame):
    print("Shutting down workers...")
    with workers_lock:
        if sniffer_worker:
            sniffer_worker.stop()
        if generator_worker:
            generator_worker.stop()
    time.sleep(0.5)
    os._exit(0)

signal.signal(signal.SIGINT, shutdown_handler)
signal.signal(signal.SIGTERM, shutdown_handler)

if __name__ == '__main__':
    # on Kali run with sudo because of scapy raw sockets
    app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)
