from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response, stream_with_context
import os
import glob
import json
import re
import subprocess
import fcntl
import tempfile
from urllib.parse import quote

# Ensure consistent environment for PM2 and other system tools
if os.getuid() == 0:
    os.environ["HOME"] = "/root"
    os.environ["PM2_HOME"] = "/root/.pm2"

# Explicitly prioritize the user's working Node/PM2 path
# Fallback to general detection if version changes
paths = [
    "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"
]

nvm_node_paths = glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin"))
if nvm_node_paths:
    nvm_node_paths.sort(reverse=True)
    # Prepend sorted NVM paths so the highest version is first
    paths = nvm_node_paths + paths

os.environ["PATH"] = ":".join(paths) + ":" + os.environ.get("PATH", "")

# Auto-Resurrect PM2 processes on startup to ensure persistence (only once across gunicorn workers)
try:
    _resurrect_lock_file = os.path.join(tempfile.gettempdir(), 'cpanel_pm2_resurrect.lock')
    _resurrect_lock_fd = open(_resurrect_lock_file, 'w')
    try:
        fcntl.flock(_resurrect_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        from process_mgr import get_pm2_cmd, PM2_HOME
        env = os.environ.copy()
        env["PM2_HOME"] = PM2_HOME
        subprocess.run([get_pm2_cmd(), 'resurrect'], capture_output=True, text=True, env=env)
    except (BlockingIOError, OSError):
        pass
    finally:
        try:
            fcntl.flock(_resurrect_lock_fd, fcntl.LOCK_UN)
            _resurrect_lock_fd.close()
        except Exception:
            pass
except Exception:
    pass

import psutil
from auth import check_system_password, change_system_password, login_required
import os_updates_mgr
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFProtect

load_dotenv()
from security_mgr import validate_input, is_safe_path, python_grep, check_dns_resolution
import logging
from logging.handlers import RotatingFileHandler

# --- Auth Logging Setup for CSF/LFD ---
auth_logger = logging.getLogger('cpanel_auth')
auth_logger.setLevel(logging.INFO)
try:
    log_handler = RotatingFileHandler('/var/log/cpanel_auth.log', maxBytes=1000000, backupCount=5)
    log_handler.setFormatter(logging.Formatter('%(asctime)s %(message)s', '%b %d %H:%M:%S'))
    auth_logger.addHandler(log_handler)
except Exception:
    # Fallback if log dir isn't writable yet during init
    pass

def log_auth_failure(username, ip):
    auth_logger.info(f"Failed login attempt for user {username} from {ip}")

app = Flask(__name__)
csrf = CSRFProtect(app)
# Persist secret key across restarts so sessions are not invalidated.
# Falls back to a random key if not in env, but logs a warning.
app.secret_key = os.environ.get('FLASK_SECRET_KEY')
if not app.secret_key:
    import logging
    logging.warning("No FLASK_SECRET_KEY set in environment. Using a random key. Sessions will invalidate on restart.")
    app.secret_key = os.urandom(24)

from flask_sock import Sock
sock = Sock(app)
app.config['MAX_CONTENT_LENGTH'] = 1000 * 1024 * 1024  # 1GB limit

from terminal_mgr import register_terminal_websocket
register_terminal_websocket(sock)

@app.template_filter('format_uptime')
def format_uptime(pm_uptime_ms):
    """Convert a PM2 pm_uptime Unix timestamp (milliseconds) to a human-readable
    elapsed duration string, e.g. '2d 14h 30m' or '45m 12s'."""
    import time
    try:
        elapsed = int(time.time() * 1000) - int(pm_uptime_ms)
        if elapsed < 0:
            return '0s'
        seconds = elapsed // 1000
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        days, hours = divmod(hours, 24)
        parts = []
        if days:    parts.append(f"{days}d")
        if hours:   parts.append(f"{hours}h")
        if minutes: parts.append(f"{minutes}m")
        if seconds or not parts: parts.append(f"{seconds}s")
        return ' '.join(parts)
    except Exception:
        return 'N/A'

# --- Auto-Updater ---
import threading
import time
from updater_mgr import get_settings, get_version_info, perform_update, restart_service, save_settings

def auto_updater_worker():
    """Background thread to check for and apply updates."""
    # Wait for the app to fully start
    time.sleep(30)
    while True:
        try:
            settings = get_settings()
            if settings.get("auto_update"):
                info = get_version_info()
                if info.get("update_available"):
                    success, msg = perform_update()
                    if success:
                        restart_service()
        except Exception as e:
            print(f"Updater error: {e}")
        
        # Check every 1 hour
        time.sleep(3600)

# --- Global Cache for Dashboard Speed ---
DASHBOARD_CACHE = {
    'traffic': [],
    'security_events': [],
    'public_ip': "Unknown",
    'cpu_model': "Unknown",
    'last_ip_update': 0,
    'last_traffic_update': 0,
    'last_security_update': 0
}

def get_cpu_model():
    try:
        if os.path.exists('/proc/cpuinfo'):
            with open('/proc/cpuinfo', 'r') as f:
                for line in f:
                    if 'model name' in line:
                        return line.split(':')[1].strip()
    except: pass
    import platform
    return platform.processor() or "Generic Processor"

def get_dashboard_traffic():
    """Heavy function to calculate traffic for all domains."""
    from nextjs_mgr import get_nextjs_apps
    from domains_mgr import get_virtual_hosts
    
    traffic_stats = []
    all_domains = set()
    try:
        for app in get_nextjs_apps(): all_domains.add(app['domain'])
        for host in get_virtual_hosts(): all_domains.add(host['domain'])
    except: pass

    for domain in all_domains:
        domain_lower = domain.lower()
        log_candidates = [
            f"/var/log/nginx/{domain_lower}_access.log",
            f"/var/log/apache2/{domain_lower}_access.log",
            f"/var/log/nginx/{domain_lower}.access.log",
            f"/var/log/apache2/{domain_lower}.access.log",
            f"/var/log/nginx/access.log",
        ]
        
        traffic_item = None
        for log_file in log_candidates:
            if os.path.exists(log_file):
                try:
                    # Run goaccess in JSON mode (Combined)
                    cmd = ['/usr/bin/goaccess', log_file, '--log-format=COMBINED', '--no-global-config', '-o', 'json']
                    res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    if res.returncode == 0:
                        data = json.loads(res.stdout)
                        gen = data.get('general', {})
                        traffic_item = {'domain': domain, 'hits': gen.get('total_requests', 0), 'bandwidth': gen.get('bandwidth', 0), 'visitors': gen.get('unique_visitors', 0)}
                        if traffic_item['hits'] > 0: break
                except: pass
        if traffic_item: traffic_stats.append(traffic_item)
    return sorted(traffic_stats, key=lambda x: x['bandwidth'], reverse=True)

def get_dashboard_security():
    """Heavy function to parse security logs with improved timestamp detection."""
    import re
    from datetime import datetime
    all_events = []
    auth_logs = [('/var/log/auth.log', 'sshd'), ('/var/log/secure', 'sshd'), ('/var/log/cpanel_auth.log', 'cpanel_auth')]
    
    for log_path, tag in auth_logs:
        if os.path.exists(log_path):
            try:
                res = subprocess.run(['tail', '-n', '50', log_path], capture_output=True, text=True, timeout=5)
                for line in res.stdout.strip().split('\n'):
                    if not line: continue
                    if (tag == 'sshd' and any(x in line for x in ['Accepted', 'Failed', 'Invalid'])) or \
                       (tag == 'cpanel_auth' and 'Failed login attempt' in line):
                        
                        # Robust Timestamp Detection
                        time_str = "Unknown"
                        # 1. Match ISO Format (2026-04-22T16:46:41...)
                        iso_match = re.search(r'^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})', line)
                        if iso_match:
                            try:
                                dt = datetime.strptime(f"{iso_match.group(1)} {iso_match.group(2)}", '%Y-%m-%d %H:%M:%S')
                                time_str = dt.strftime('%b %d %H:%M:%S')
                            except: time_str = f"{iso_match.group(1)} {iso_match.group(2)}"
                        else:
                            # 2. Match Syslog Format (Apr 21 08:29:34)
                            syslog_match = re.match(r'^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})', line)
                            if syslog_match:
                                time_str = syslog_match.group(1)
                            else:
                                # Fallback: first 3 parts
                                time_str = " ".join(line.split()[:3])

                        # Extract Message
                        m = re.search(r'sshd\[\d+\]: (.*)', line)
                        if not m and 'cpanel_auth' in tag:
                            m = re.search(r'cpanel_auth: (.*)', line)
                        msg = m.group(1) if m else line
                        
                        all_events.append({'time': time_str, 'msg': msg})
            except: pass
    return sorted(all_events, key=lambda x: x['time'], reverse=True)[:10]

def dashboard_background_worker():
    """Background worker to pre-calculate heavy dashboard stats."""
    import time
    
    # One-time fetch for things that don't change
    DASHBOARD_CACHE['cpu_model'] = get_cpu_model()
    
    while True:
        try:
            # 1. Update Public IP (every 24h)
            if time.time() - DASHBOARD_CACHE['last_ip_update'] > 86400:
                try:
                    import urllib.request
                    DASHBOARD_CACHE['public_ip'] = urllib.request.urlopen('https://ident.me', timeout=5).read().decode('utf-8').strip()
                    DASHBOARD_CACHE['last_ip_update'] = time.time()
                except: pass

            # 2. Update Traffic (every 10 min)
            if time.time() - DASHBOARD_CACHE['last_traffic_update'] > 600:
                DASHBOARD_CACHE['traffic'] = get_dashboard_traffic()
                DASHBOARD_CACHE['last_traffic_update'] = time.time()

            # 3. Update Security Events (every 2 min)
            if time.time() - DASHBOARD_CACHE['last_security_update'] > 120:
                DASHBOARD_CACHE['security_events'] = get_dashboard_security()
                DASHBOARD_CACHE['last_security_update'] = time.time()
                
        except Exception as e:
            print(f"Background worker error: {e}")
        time.sleep(30)

# Start background thread
threading.Thread(target=dashboard_background_worker, daemon=True).start()

# Existing Auto-Updater
updater_thread = threading.Thread(target=auto_updater_worker, daemon=True)
updater_thread.start()
# --------------------


@app.route('/')
def index():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('logged_in'):
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        if check_system_password(username, password):
            # Auto-Whitelist IP in CSF (Temporary Allow for 1 Hour)
            try:
                # Robust IP detection
                user_ip = request.headers.get('CF-Connecting-IP') or \
                          request.headers.get('X-Real-IP') or \
                          request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip()
                
                # Run CSF and log result for debugging
                import subprocess
                res = subprocess.run(['/usr/sbin/csf', '-ta', user_ip, '3600', f'cPanel Login: {username}'], capture_output=True, text=True)
                with open('/tmp/csf_debug.log', 'a') as f:
                    f.write(f"Login OK: User={username} | IP={user_ip} | Exit={res.returncode} | Out={res.stdout} | Err={res.stderr}\n")
            except Exception as e:
                with open('/tmp/csf_debug.log', 'a') as f:
                    f.write(f"Login Error: {str(e)}\n")

            session['logged_in'] = True
            session['username'] = username
            flash('Logged in successfully!', 'success')

            # Prevent open redirects
            next_page = request.args.get('next')
            if not next_page or not next_page.startswith('/'):
                next_page = url_for('dashboard')
            return redirect(next_page)
        else:
            # Capture real IP even if behind proxy
            user_ip = request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip()
            log_auth_failure(username, user_ip)
            flash('Invalid username or password', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    session.pop('username', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


def _handle_self_password_update():
    """Validate and apply a password change for the currently logged-in account."""
    username = session.get('username') or ''
    current_password = request.form.get('current_password') or ''
    new_password = request.form.get('new_password') or ''
    confirm_password = request.form.get('confirm_password') or ''

    if not current_password or not new_password or not confirm_password:
        flash('All password fields are required.', 'danger')
        return False

    if new_password != confirm_password:
        flash('New password and confirmation do not match.', 'danger')
        return False

    ok, msg = change_system_password(
        username,
        new_password,
        current_password=current_password,
        verify_current=True,
    )
    flash(msg, 'success' if ok else 'danger')
    return ok


@app.route('/account/password', methods=['GET', 'POST'])
@login_required
def account_password():
    if request.method == 'POST':
        _handle_self_password_update()
        return redirect(url_for('account_password'))
    return render_template('account_password.html')


@app.route('/account/change-password', methods=['POST'])
@login_required
def change_own_password():
    next_url = request.form.get('next') or ''
    if not next_url.startswith('/') or next_url.startswith('//'):
        next_url = url_for('dashboard')
    _handle_self_password_update()
    return redirect(next_url)


# --- OS Updates (APT) & Server Reboot ---

def _os_updates_stream_response(gen):
    return Response(
        stream_with_context(gen),
        mimetype='application/x-ndjson',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
        },
    )


@app.route('/server-updates')
@login_required
def server_updates():
    os_info = os_updates_mgr.get_os_info()
    cached = os_updates_mgr.load_cached_updates()
    if cached is None:
        cached = os_updates_mgr.list_upgradable_packages(run_apt_update=False)
    return render_template(
        'server_updates.html',
        os_info=os_info,
        updates_data=cached,
        autoupdate=os_updates_mgr.get_autoupdate_settings(),
        autoupdate_presets=os_updates_mgr.AUTOUPDATE_SCHEDULE_PRESETS,
    )


@app.route('/server-updates/check', methods=['POST'])
@login_required
def server_updates_check():
    return _os_updates_stream_response(os_updates_mgr.apt_update_stream_generator())


@app.route('/server-updates/upgrade', methods=['POST'])
@login_required
def server_updates_upgrade():
    payload = request.get_json(silent=True) if request.is_json else None
    if payload is None:
        mode = (request.form.get('mode') or 'all').strip().lower()
        raw_pkgs = request.form.getlist('packages')
        if len(raw_pkgs) == 1 and raw_pkgs[0].strip().startswith('['):
            try:
                raw_pkgs = json.loads(raw_pkgs[0])
            except ValueError:
                raw_pkgs = []
    else:
        mode = str(payload.get('mode') or 'all').strip().lower()
        raw_pkgs = payload.get('packages') or []
    return _os_updates_stream_response(os_updates_mgr.apt_upgrade_stream_generator(mode=mode, selected_packages=raw_pkgs))


@app.route('/api/server-updates/status')
@login_required
def server_updates_status():
    cached = os_updates_mgr.load_cached_updates()
    if cached is None:
        cached = os_updates_mgr.list_upgradable_packages(run_apt_update=False)
    return jsonify({
        'success': True,
        'summary': os_updates_mgr.get_os_updates_summary(refresh=False),
        'data': cached,
    })


@app.route('/server-updates/reboot', methods=['POST'])
@login_required
def server_updates_reboot():
    payload = request.get_json(silent=True) if request.is_json else request.form
    confirm = str((payload or {}).get('confirm') or '').strip().upper()
    if confirm != 'REBOOT':
        return jsonify({'success': False, 'message': 'Please type REBOOT to confirm server restart.'}), 400
    ok, msg = os_updates_mgr.trigger_server_reboot(delay_seconds=2)
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 409)


@app.route('/server-updates/auto-settings', methods=['POST'])
@login_required
def server_updates_auto_settings():
    ok, msg = os_updates_mgr.save_autoupdate_settings({
        'enabled': request.form.get('enabled') == '1',
        'schedule_preset': request.form.get('schedule_preset', 'daily_03'),
        'include_kernel': request.form.get('include_kernel') == '1',
        'auto_reboot': request.form.get('auto_reboot') == '1',
        'reboot_window_hour': request.form.get('reboot_window_hour', 3),
        'telegram_bot_token': request.form.get('telegram_bot_token', ''),
        'telegram_chat_id': request.form.get('telegram_chat_id', ''),
        'notify_email': request.form.get('notify_email', ''),
        'smtp_host': request.form.get('smtp_host', ''),
        'smtp_port': request.form.get('smtp_port', 587),
        'smtp_user': request.form.get('smtp_user', ''),
        'smtp_pass': request.form.get('smtp_pass', ''),
        'smtp_tls': request.form.get('smtp_tls') == '1',
    })
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('server_updates') + '#autoUpdateCard')


@app.route('/server-updates/test-notify', methods=['POST'])
@login_required
def server_updates_test_notify():
    import socket
    ok, msg = os_updates_mgr.send_update_notification(
        'Lite cPanel Test Notification',
        f'OS Auto-Update notifications are working on {socket.gethostname()}.',
    )
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)

@app.route('/dashboard')
@login_required
def dashboard():
    import platform
    import socket
    import datetime
    import sys
    
    # Instant Stats (interval=None means it returns the diff since last call)
    cpu_usage = psutil.cpu_percent(interval=None)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage('/')

    stats = {
        'cpu': cpu_usage,
        'ram_total': round(ram.total / (1024**3), 2),
        'ram_used': round(ram.used / (1024**3), 2),
        'ram_percent': ram.percent,
        'disk_total': round(disk.total / (1024**3), 2),
        'disk_used': round(disk.used / (1024**3), 2),
        'disk_percent': disk.percent,
        'user_ip': request.headers.get('CF-Connecting-IP') or \
                   request.headers.get('X-Real-IP') or \
                   request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip() or "Unknown"
    }
    
    # Fast Info
    hostname = platform.node()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip_address = s.getsockname()[0]
        s.close()
    except: ip_address = "Unknown"
        
    boot_time = datetime.datetime.fromtimestamp(psutil.boot_time())
    uptime_delta = datetime.datetime.now() - boot_time
    uptime_str = f"{uptime_delta.days}d {uptime_delta.seconds // 3600}h {(uptime_delta.seconds % 3600) // 60}m"

    # Cached Heavy Info
    public_ip = DASHBOARD_CACHE.get('public_ip', 'Unknown')
    traffic_stats = DASHBOARD_CACHE.get('traffic', [])
    ssh_logins = DASHBOARD_CACHE.get('security_events', [])

    # Listening ports (Fast)
    ports = []
    try:
        for conn in psutil.net_connections(kind='inet'):
            if conn.status == 'LISTEN': ports.append(conn.laddr.port)
        ports = sorted(list(set(ports)))
    except: pass

    os_info_data = os_updates_mgr.get_os_info()
    os_update_summary = os_updates_mgr.get_os_updates_summary(refresh=False)

    server_info = {
        'hostname': hostname,
        'ip_address': ip_address,
        'public_ip': public_ip,
        'processor': DASHBOARD_CACHE.get('cpu_model', 'Unknown'),
        'cpu_cores': psutil.cpu_count(logical=True),
        'cpu_freq': f"{psutil.cpu_freq().current:.0f} MHz" if psutil.cpu_freq() else "N/A",
        'os': os_info_data.get('pretty_name', 'Linux'),
        'kernel': platform.release(),
        'platform': f"{platform.machine()} {platform.system()}",
        'uptime': uptime_str,
        'server_time': datetime.datetime.now().strftime("%a %b %d %H:%M:%S"),
        'listening_ports': ports,
        'ssh_logins': ssh_logins,
        'last_backup': "Check Backups Page"
    }

    local_cluster_metrics = {
        'os': os_info_data.get('pretty_name', 'Linux'),
        'uptime': uptime_str,
        'ram_used_gb': stats['ram_used'],
        'ram_total_gb': stats['ram_total'],
        'ram_pct': stats['ram_percent'],
        'disk_used_gb': stats['disk_used'],
        'disk_total_gb': stats['disk_total'],
        'disk_pct': stats['disk_percent'],
        'domains': 0,
        'databases': 0,
        'pending_updates': os_update_summary.get('total_count', 0),
    }
    try:
        import domains_mgr
        import database_mgr
        local_cluster_metrics['domains'] = len(domains_mgr.get_virtual_hosts(include_docker_domains=True) or [])
        local_cluster_metrics['databases'] = len(database_mgr.get_databases() or [])
    except Exception:
        pass

    import cluster_mgr
    import s3_mgr
    cluster_local, cluster_nodes, cluster_summary = cluster_mgr.get_fleet_overview(local_metrics=local_cluster_metrics)
    s3_storages = s3_mgr.list_storages()

    return render_template(
        'dashboard.html',
        server_info=server_info,
        stats=stats,
        traffic_stats=traffic_stats,
        os_update=os_update_summary,
        cluster_local=cluster_local,
        cluster_nodes=cluster_nodes,
        cluster_summary=cluster_summary,
        s3_storages=s3_storages,
    )

@app.route('/traffic')
@login_required
def traffic_monitor():
    traffic_stats = []
    from nextjs_mgr import get_nextjs_apps
    from domains_mgr import get_virtual_hosts
    
    # Use the helper we defined or redefine here for isolation
    def get_domain_traffic_helper(domain, log_file):
        if not os.path.exists(log_file): return None
        try:
            goaccess_path = '/usr/bin/goaccess'
            if not os.path.exists(goaccess_path): goaccess_path = 'goaccess'
            
            cmd = [goaccess_path, log_file, '--log-format=COMBINED', '--no-global-config', '-o', 'json']
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                # Try VCOMMON fallback
                cmd = [goaccess_path, log_file, '--log-format=VCOMMON', '--no-global-config', '-o', 'json']
                res = subprocess.run(cmd, capture_output=True, text=True)
            
            if res.returncode == 0:
                data = json.loads(res.stdout)
                general = data.get('general', {})
                return {
                    'domain': domain,
                    'hits': general.get('total_requests', 0),
                    'bandwidth': general.get('bandwidth', 0),
                    'visitors': general.get('unique_visitors', 0)
                }
        except: pass
        return None

    all_domains = set()
    for app in get_nextjs_apps(): all_domains.add(app['domain'])
    for host in get_virtual_hosts(): all_domains.add(host['domain'])

    for domain in all_domains:
        domain_lower = domain.lower()
        log_candidates = [
            f"/var/log/nginx/{domain_lower}_access.log",
            f"/var/log/apache2/{domain_lower}_access.log",
            f"/var/log/nginx/{domain_lower}.access.log",
            f"/var/log/apache2/{domain_lower}.access.log",
            f"/var/log/nginx/access.log"
        ]
        for log_file in log_candidates:
            if os.path.exists(log_file):
                stats = get_domain_traffic_helper(domain, log_file)
                if stats and stats['hits'] > 0:
                    traffic_stats.append(stats)
                    break

    traffic_stats = sorted(traffic_stats, key=lambda x: x['bandwidth'], reverse=True)
    return render_template('traffic.html', traffic_stats=traffic_stats)

@app.route('/traffic/report/<domain>')
@login_required
def traffic_report(domain):
    start_date = request.args.get('start')
    end_date = request.args.get('end')
    
    domain_lower = domain.lower()
    log_candidates = [
        f"/var/log/nginx/{domain_lower}_access.log",
        f"/var/log/apache2/{domain_lower}_access.log",
        f"/var/log/nginx/{domain_lower}.access.log",
        f"/var/log/apache2/{domain_lower}.access.log",
        f"/var/log/nginx/{domain}_access.log",
        f"/var/log/apache2/{domain}_access.log"
    ]
    source_file = next((p for p in log_candidates if os.path.exists(p)), None)
    
    if not source_file:
        return f"Log file not found for {domain}.", 404
        
    try:
        goaccess_path = '/usr/bin/goaccess'
        if not os.path.exists(goaccess_path): goaccess_path = 'goaccess'
        
        # Prepare the GoAccess command
        def get_report(source_file, log_fmt):
            if start_date and end_date:
                import datetime
                import glob
                try:
                    s_dt = datetime.datetime.strptime(start_date, '%Y-%m-%d')
                    e_dt = datetime.datetime.strptime(end_date, '%Y-%m-%d')
                    
                    months = ["", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
                    patterns = []
                    curr = s_dt
                    while curr <= e_dt:
                        patterns.append(f"{curr.day:02d}/{months[curr.month]}/{curr.year}")
                        curr += datetime.timedelta(days=1)
                    
                    if not patterns: return None, "Invalid date range"
                    
                    # Include rotated logs (e.g. .log.1, .log.2.gz)
                    all_logs = glob.glob(f"{source_file}*")
                    log_files = []
                    
                    # Optimization 1: Intelligent File Selection
                    # Only search logs modified on or after start_date.
                    # Subtract 1 day (86400s) to be safe with timezone differences or early-morning rotations
                    start_ts = s_dt.timestamp() - 86400
                    for f in all_logs:
                        try:
                            if os.path.getmtime(f) >= start_ts:
                                log_files.append(f)
                        except OSError:
                            pass
                            
                    if not log_files:
                        return None, f"No logs modified on or after {start_date}."

                    # Optimization 2: Optimized Grep
                    # -h suppresses filename prefix, -i is case-insensitive
                    if s_dt == e_dt:
                        grep_cmd = ['zgrep', '-hi', patterns[0]] + log_files
                    else:
                        regex_pattern = "|".join(patterns)
                        grep_cmd = ['zgrep', '-hiE', regex_pattern] + log_files
                        
                    go_cmd = [goaccess_path, '-', f'--log-format={log_fmt}', '--no-global-config', '-o', 'html']
                    
                    # Optimization 3: Direct Piping (Stream instead of memory buffer)
                    p1 = subprocess.Popen(grep_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    res = subprocess.run(go_cmd, stdin=p1.stdout, capture_output=True)
                    p1.stdout.close()
                    p1.wait()
                    
                    if res.returncode != 0:
                        err_out = res.stderr.decode('utf-8', errors='ignore')
                        # If grep found nothing, goaccess fails with empty input
                        if "Parsed 0 lines" in err_out or "No input" in err_out or p1.returncode != 0:
                            return None, f"No traffic data found for the period {start_date} to {end_date}."
                            
                    return res, None
                except Exception as e:
                    return None, str(e)
            else:
                go_cmd = [goaccess_path, source_file, f'--log-format={log_fmt}', '--no-global-config', '-o', 'html']
                res = subprocess.run(go_cmd, capture_output=True)
                return res, None

        # Try COMBINED first
        res, err = get_report(source_file, 'COMBINED')
        if res and res.returncode != 0:
            # Fallback to VCOMMON
            res, err = get_report(source_file, 'VCOMMON')

        if res and res.returncode == 0:
            from flask import make_response
            response = make_response(res.stdout)
            response.headers['Content-Type'] = 'text/html'
            return response
        else:
            error_msg = err if err else (res.stderr.decode('utf-8', errors='ignore') if res else "Unknown error")
            return f"GoAccess Error: {error_msg}", 500
    except Exception as e:
        return f"System Error: {str(e)}", 500

@app.route('/api/sysinfo')
@login_required
def api_sysinfo():
    import os
    import subprocess
    from flask import jsonify
    
    load1, load5, load15 = os.getloadavg()
    
    res = subprocess.run(['ps', 'aux', '--sort=-%cpu'], capture_output=True, text=True)
    lines = res.stdout.strip().split('\n')
    
    processes = []
    # Index 1 to 11 for the top 10 bypassing the header
    for line in lines[1:11]:
        parts = line.split(None, 10)
        if len(parts) == 11:
            cmd = parts[10]
            if len(cmd) > 50: cmd = cmd[:47] + '...'
            processes.append({
                'user': parts[0],
                'pid': parts[1],
                'cpu': parts[2],
                'mem': parts[3],
                'name': cmd
            })
            
    # Global stats
    cpu_percent = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage('/')

    return jsonify({
        'cpu_percent': cpu_percent,
        'ram': {
            'used': round(mem.used / (1024**3), 2),
            'total': round(mem.total / (1024**3), 2),
            'percent': mem.percent
        },
        'disk': {
            'used': round(disk.used / (1024**3), 2),
            'total': round(disk.total / (1024**3), 2),
            'percent': disk.percent
        },
        'load': [round(load1, 2), round(load5, 2), round(load15, 2)],
        'processes': processes
    })

@app.route('/api/services')
@login_required
def api_services():
    import subprocess
    from flask import jsonify
    from modsec_mgr import get_modsec_status
    
    res = subprocess.run("systemctl list-units --type=service --all | grep -m1 -oE 'php[0-9.]+-fpm\\.service'", shell=True, capture_output=True, text=True)
    php_fpm_id = res.stdout.strip().replace('.service', '') or 'php-fpm'

    services = [
        {'id': 'apache2', 'name': 'Apache Engine'},
        {'id': 'nginx', 'name': 'Nginx Engine'},
        {'id': php_fpm_id, 'name': 'PHP-FPM'}, 
        {'id': 'mariadb', 'name': 'MySQL / MariaDB'},
        {'id': 'mongod', 'name': 'MongoDB'},
        {'id': 'redis-server', 'name': 'Redis'},
        {'id': 'mongo-express', 'name': 'Mongo Express'},
        {'id': 'redis-commander', 'name': 'Redis Commander'},
        {'id': 'csf', 'name': 'CSF Firewall'},
        {'id': 'cpanel', 'name': 'cPanel Platform'},
    ]

    from mongodb_mgr import get_mongo_express_status
    from redis_mgr import get_redis_commander_status
    for srv in services:
        sys_id = srv['id']
        if sys_id == 'mongo-express':
            me = get_mongo_express_status()
            srv['status'] = 'active' if me == 'active' else ('not_installed' if me == 'not_installed' else 'inactive')
            continue
        if sys_id == 'redis-commander':
            rc = get_redis_commander_status()
            srv['status'] = 'active' if rc == 'active' else ('not_installed' if rc == 'not_installed' else 'inactive')
            continue
        chk = subprocess.run(['systemctl', 'is-active', sys_id], capture_output=True, text=True)
        status = chk.stdout.strip()
        srv['status'] = status if status in ['active', 'inactive', 'failed'] else 'not_installed'

    try:
        from modsec_mgr import check_modsec_installed
        modsec_status = get_modsec_status()
        modsec_installed = check_modsec_installed()
        apache_active = any(s['id'] == 'apache2' and s['status'] == 'active' for s in services)
        if not modsec_installed:
            modsec_state = 'not_installed'
        elif modsec_status == 'Off':
            modsec_state = 'inactive'
        elif apache_active:
            modsec_state = 'active'
        else:
            modsec_state = 'inactive'
    except Exception:
        modsec_state = 'unknown'

    services.append({
        'id': 'modsec',
        'name': 'ModSecurity',
        'status': modsec_state
    })

    return jsonify({'services': services})

@app.route('/api/services/restart', methods=['POST'])
@login_required
def api_service_restart():
    from flask import jsonify
    import subprocess
    
    service_id = request.json.get('service_id') if request.is_json else request.form.get('service_id')
    if not service_id:
        return jsonify({'success': False, 'message': 'Missing service identification.'})

    if service_id == 'mongo-express':
        from mongodb_mgr import restart_mongo_express
        ok, msg = restart_mongo_express()
        return jsonify({'success': ok, 'message': msg})

    if service_id == 'redis-commander':
        from redis_mgr import restart_redis_commander
        ok, msg = restart_redis_commander()
        return jsonify({'success': ok, 'message': msg})

    if service_id == 'modsec':
        res = subprocess.run(['systemctl', 'restart', 'apache2'], capture_output=True, text=True)
        if res.returncode == 0:
            return jsonify({'success': True, 'message': 'ModSecurity refreshed successfully.'})
        return jsonify({'success': False, 'message': f'Operation failed: {res.stderr}'})

    if service_id == 'cpanel':
        subprocess.Popen(['bash', '-c', 'sleep 1 && systemctl restart cpanel.service'])
        return jsonify({'success': True, 'message': 'Process initiated in background...'})

    if service_id not in ['apache2', 'nginx', 'mariadb', 'mysql', 'csf', 'redis-server'] and not service_id.startswith('php'):
        return jsonify({'success': False, 'message': 'Forbidden infrastructure target.'})

    res = subprocess.run(['systemctl', 'restart', service_id], capture_output=True, text=True)
    if res.returncode == 0:
        return jsonify({'success': True, 'message': f'{service_id.title()} has been restarted successfully.'})
    else:
        return jsonify({'success': False, 'message': f'Crash/Timeout: {res.stderr}'})

from domains_mgr import get_virtual_hosts, add_virtual_host, toggle_virtual_host, get_port80_webserver, delete_virtual_host, generate_domain_ssl

@app.route('/domains', methods=['GET', 'POST'])
@login_required
def domains():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'add':
            domain = request.form.get('domain')
            
            # SECURITY: Domain regex validation
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('domains'))

            success, message = add_virtual_host(domain)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'toggle':
            domain = request.form.get('domain')
            enable_str = request.form.get('enable')
            enable = enable_str.lower() == 'true'

            success, message = toggle_virtual_host(domain, enable)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'delete':
            domain = request.form.get('domain')
            success, message = delete_virtual_host(domain)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'ssl_generate':
            domain = (request.form.get('domain') or '').strip()
            servers = request.form.get('servers', '')
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('domains'))
            try:
                success, msg = generate_domain_ssl(domain, servers)
                flash(msg, 'success' if success else 'danger')
            except Exception as e:
                flash(f"Error during SSL setup: {str(e)}", 'danger')

        elif action == 'ssl_renew':
            import subprocess
            try:
                result = subprocess.run(['certbot', 'renew', '--non-interactive'], capture_output=True, text=True)
                if result.returncode == 0:
                    flash("Certificates renewed successfully. " + result.stdout, 'success')
                else:
                    flash(f"Renewal issue: {result.stderr}", 'danger')
            except Exception as e:
                flash(f"Error during renewal: {str(e)}", 'danger')

        return redirect(url_for('domains'))

    vhosts = get_virtual_hosts()
    return render_template('domains.html', vhosts=vhosts)

from nextjs_mgr import get_nextjs_apps, add_nextjs_app, toggle_nextjs_app, delete_nextjs_app

@app.route('/nextjs', methods=['GET', 'POST'])
@login_required
def nextjs():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'add':
            domain = request.form.get('domain')
            port = request.form.get('port')
            
            # SECURITY: Domain regex validation
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('nextjs'))

            if not port or not port.isdigit():
                flash("Invalid port number.", "danger")
                return redirect(url_for('nextjs'))

            success, message = add_nextjs_app(domain, port)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'toggle':
            domain = request.form.get('domain')
            enable_str = request.form.get('enable')
            enable = enable_str.lower() == 'true'

            success, message = toggle_nextjs_app(domain, enable)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'delete':
            domain = request.form.get('domain')
            success, message = delete_nextjs_app(domain)
            if success:
                flash(message, 'success')
            else:
                flash(message, 'danger')

        elif action == 'ssl_generate':
            domain = (request.form.get('domain') or '').strip()
            servers = request.form.get('servers', '')
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('nextjs'))
            try:
                success, msg = generate_domain_ssl(domain, servers)
                flash(msg, 'success' if success else 'danger')
            except Exception as e:
                flash(f"Error during SSL setup: {str(e)}", 'danger')

        elif action == 'ssl_renew':
            import subprocess
            try:
                result = subprocess.run(['certbot', 'renew', '--non-interactive'], capture_output=True, text=True)
                if result.returncode == 0:
                    flash("Certificates renewed successfully. " + result.stdout, 'success')
                else:
                    flash(f"Renewal issue: {result.stderr}", 'danger')
            except Exception as e:
                flash(f"Error during renewal: {str(e)}", 'danger')

        return redirect(url_for('nextjs'))

    nextjs_apps = get_nextjs_apps()
    return render_template('nextjs.html', nextjs_apps=nextjs_apps)

from docker_mgr import (is_docker_installed, list_containers, manage_container, run_container,
                       get_docker_apps, add_docker_app, toggle_docker_app, delete_docker_app, run_docker_compose)

@app.route('/docker', methods=['GET', 'POST'])
@login_required
def docker_route():
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action in ['start', 'stop', 'restart', 'rm']:
            container_id = request.form.get('container_id')
            success, msg = manage_container(action, container_id)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'run':
            image = request.form.get('image')
            name = request.form.get('name')
            port_mapping = request.form.get('port_mapping')
            env_vars = request.form.get('env_vars')
            success, msg = run_container(image, name, port_mapping, env_vars)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'proxy_add':
            domain = request.form.get('domain')
            port = request.form.get('port')
            
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('docker_route'))
                
            if not port or not port.isdigit():
                flash("Invalid port number.", "danger")
                return redirect(url_for('docker_route'))
                
            success, msg = add_docker_app(domain, port)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'proxy_toggle':
            domain = request.form.get('domain')
            enable_str = request.form.get('enable')
            enable = enable_str.lower() == 'true'
            success, msg = toggle_docker_app(domain, enable)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'proxy_delete':
            domain = request.form.get('domain')
            success, msg = delete_docker_app(domain)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'proxy_compose_up':
            domain = request.form.get('domain')
            success, msg = run_docker_compose(domain)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'ssl_generate':
            domain = (request.form.get('domain') or '').strip()
            servers = request.form.get('servers', '')
            v, e = validate_input(domain, 'domain')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('docker_route'))
            try:
                success, msg = generate_domain_ssl(domain, servers)
                flash(msg, 'success' if success else 'danger')
            except Exception as e:
                flash(f"Error during SSL setup: {str(e)}", 'danger')
                
        elif action == 'ssl_renew':
            import subprocess
            try:
                result = subprocess.run(['certbot', 'renew', '--non-interactive'], capture_output=True, text=True)
                if result.returncode == 0:
                    flash("Certificates renewed successfully. " + result.stdout, 'success')
                else:
                    flash(f"Renewal issue: {result.stderr}", 'danger')
            except Exception as e:
                flash(f"Error during renewal: {str(e)}", 'danger')

        return redirect(url_for('docker_route'))

    containers = list_containers()
    docker_apps = get_docker_apps()
    return render_template('docker.html', containers=containers, docker_apps=docker_apps)

@app.route('/terminal')
@login_required
def terminal():
    return render_template('terminal.html')

from cron_mgr import get_cron_jobs, add_cron_job, delete_cron_job, enable_ssl_renewal

@app.route('/cron', methods=['GET', 'POST'])
@login_required
def cron():
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'add':
            schedule = request.form.get('schedule', '')
            command = request.form.get('command', '')
            success, msg = add_cron_job(schedule, command)
            flash(msg, "success" if success else "danger")
            
        elif action == 'delete':
            index = request.form.get('index')
            success, msg = delete_cron_job(index)
            flash(msg, "success" if success else "danger")
            
        elif action == 'setup_ssl':
            success, msg = enable_ssl_renewal()
            flash(msg, "success" if success else "warning")
            
        return redirect(url_for('cron'))

    cron_jobs = get_cron_jobs()
    return render_template('cron.html', cron_jobs=cron_jobs)

import uuid as _uuid_mod
from flask import send_file as _flask_send_file
from backup_mgr import (
    get_backup_settings,
    save_backup_settings,
    trigger_manual_backup,
    get_local_backups,
    delete_local_backup,
    get_backup_schedule_presets,
    ALLOWED_BACKUP_CRONS,
    get_backup_log,
    get_local_backup_filepath,
    list_s3_backups,
    list_ftp_backups,
    start_restore_job,
    get_restore_job_status,
)

@app.route('/backups', methods=['GET', 'POST'])
@login_required
def backups():
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'save_settings':
            raw_s3_ret = (request.form.get('s3_retention_days') or '').strip()
            s3_retention_days = ''
            if raw_s3_ret:
                try:
                    s3_retention_days = max(0, int(raw_s3_ret))
                except ValueError:
                    s3_retention_days = ''

            try:
                retention_days = max(1, int(request.form.get('retention_days') or 7))
            except ValueError:
                retention_days = 7

            ftp_proto = (request.form.get('ftp_protocol') or 'ftp').strip().lower()
            if ftp_proto not in ('ftp', 'ftps', 'sftp'):
                ftp_proto = 'ftp'

            settings = {
                'backup_mysql': request.form.get('backup_mysql') == 'yes',
                'backup_files': request.form.get('backup_files') == 'yes',
                'local_enabled': request.form.get('local_enabled') == 'yes',
                'ftp_enabled': request.form.get('ftp_enabled') == 'yes',
                'ftp_protocol': ftp_proto,
                'ftp_host': request.form.get('ftp_host', '').strip(),
                'ftp_port': request.form.get('ftp_port', '22' if ftp_proto == 'sftp' else '21').strip(),
                'ftp_user': request.form.get('ftp_user', '').strip(),
                'ftp_pass': request.form.get('ftp_pass', ''),
                'ftp_path': request.form.get('ftp_path', '/').strip(),
                's3_enabled': request.form.get('s3_enabled') == 'yes',
                's3_endpoint': request.form.get('s3_endpoint', '').strip(),
                's3_access_key': request.form.get('s3_access_key', '').strip(),
                's3_secret_key': request.form.get('s3_secret_key', ''),
                's3_bucket': request.form.get('s3_bucket', '').strip(),
                's3_region': request.form.get('s3_region', '').strip(),
                's3_path': request.form.get('s3_path', '').strip().strip('/'),
                's3_retention_days': s3_retention_days,
                'retention_days': retention_days,
                'schedule': request.form.get('schedule', '').strip()
            }
            success, msg = save_backup_settings(settings)
            flash(msg, "success" if success else "danger")
            
        elif action == 'trigger_backup':
            success, msg = trigger_manual_backup()
            flash(msg, "success" if success else "danger")
            
        elif action == 'delete_backup':
            filename = request.form.get('filename')
            success, msg = delete_local_backup(filename)
            flash(msg, "success" if success else "danger")
            return redirect(url_for('backups', tab='local'))
            
        return redirect(url_for('backups'))

    settings = get_backup_settings()
    local_backups = get_local_backups()
    schedule_presets = get_backup_schedule_presets()
    is_legacy_schedule = bool(settings.get('schedule')) and settings.get('schedule') not in ALLOWED_BACKUP_CRONS
    active_tab = (request.args.get('tab') or 'settings').strip()
    if active_tab not in ('settings', 'local', 'ftp', 's3'):
        active_tab = 'settings'
    return render_template(
        'backups.html',
        settings=settings,
        local_backups=local_backups,
        schedule_presets=schedule_presets,
        is_legacy_schedule=is_legacy_schedule,
        active_tab=active_tab,
    )


@app.route('/backups/restore', methods=['POST'])
@login_required
def backups_restore():
    """Starts a background restore job from a local backup, S3 object, FTP/SFTP file, or uploaded file."""
    wants_json = (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or 'application/json' in (request.headers.get('Accept') or '')
    )

    source_type = (request.form.get('source_type') or 'local').strip()
    backup_type = (request.form.get('backup_type') or '').strip()
    target_name = (request.form.get('target_name') or '').strip()
    clean_replace = request.form.get('clean_replace') in ('yes', '1', 'true', 'on')
    create_missing = request.form.get('create_missing', 'yes') in ('yes', '1', 'true', 'on')
    create_safety_backup = request.form.get('create_safety_backup') in ('yes', '1', 'true', 'on')

    staged_upload = None
    cleanup_source = False
    if source_type == 'upload':
        upload_file = request.files.get('backup_file')
        if not upload_file or not upload_file.filename:
            msg = "Please select a backup file (.sql, .sql.gz, or .tar.gz) to upload."
            if wants_json:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('backups'))

        lower_name = upload_file.filename.lower()
        if lower_name.endswith('.tar.gz'):
            ext = '.tar.gz'
        elif lower_name.endswith('.sql.gz'):
            ext = '.sql.gz'
        elif lower_name.endswith('.sql'):
            ext = '.sql'
        else:
            msg = "Unsupported backup file extension. Allowed: .sql, .sql.gz, .tar.gz"
            if wants_json:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('backups'))

        os.makedirs('/tmp/lite_cpanel_restore', exist_ok=True)
        staged_upload = os.path.join('/tmp/lite_cpanel_restore', f"upload_{_uuid_mod.uuid4().hex}{ext}")
        upload_file.save(staged_upload)
        source_identifier = staged_upload
        cleanup_source = True
    else:
        source_identifier = (request.form.get('source_identifier') or '').strip()

    ok, job_id, msg = start_restore_job(
        source_type=source_type,
        backup_type=backup_type,
        target_name=target_name,
        source_identifier=source_identifier,
        clean_replace=clean_replace,
        create_missing=create_missing,
        create_safety_backup=create_safety_backup,
        cleanup_source=cleanup_source,
    )
    if not ok and staged_upload and os.path.exists(staged_upload):
        try:
            os.remove(staged_upload)
        except OSError:
            pass

    if wants_json:
        return jsonify({'success': ok, 'job_id': job_id, 'message': msg}), (200 if ok else 400)

    flash(msg, 'info' if ok else 'danger')
    return redirect(url_for('backups'))


@app.route('/backups/restore-status/<job_id>')
@login_required
def backups_restore_status(job_id):
    """Returns JSON status of a running or finished backup restore job."""
    job = get_restore_job_status(job_id)
    if not job:
        return jsonify({'status': 'not_found', 'message': 'Restore job not found.'}), 404
    return jsonify(job)


@app.route('/backups/download')
@login_required
def backups_download():
    """Downloads a local backup archive or SQL dump safely."""
    filename = request.args.get('filename', '')
    filepath = get_local_backup_filepath(filename)
    if not filepath:
        flash("Backup file not found or invalid path.", "danger")
        return redirect(url_for('backups'))
    return _flask_send_file(filepath, as_attachment=True, download_name=os.path.basename(filepath))


@app.route('/backups/s3-list')
@login_required
def backups_s3_list():
    """Lists restorable backups from the configured S3 / DigitalOcean Spaces bucket."""
    ok, msg, items = list_s3_backups()
    return jsonify({'success': ok, 'message': msg, 'items': items}), (200 if ok else 400)


@app.route('/backups/ftp-list')
@login_required
def backups_ftp_list():
    """Lists restorable backups from the configured Remote FTP / FTPS / SFTP server."""
    ok, msg, items = list_ftp_backups()
    return jsonify({'success': ok, 'message': msg, 'items': items}), (200 if ok else 400)


@app.route('/backups/log')
@login_required
def backups_log():
    """Returns the recent tail of /var/log/lite-cpanel-backup.log."""
    return jsonify({'log': get_backup_log()})

@app.route('/domains/logs/<domain>')
@login_required
def domain_logs(domain):
    """Page view: discover all log files for the given domain."""
    available_logs = {}

    # Domain-specific Apache log files
    for suffix, label in [('_error.log', 'Apache Error'), ('_access.log', 'Apache Access'),
                          ('_ssl_error.log', 'Apache SSL Error'), ('_ssl_access.log', 'Apache SSL Access')]:
        path = f'/var/log/apache2/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path

    # Global Apache fallback — traffic from vhosts without dedicated log lines lands here
    for path, label in [('/var/log/apache2/error.log',  'Apache Error (Global)'),
                        ('/var/log/apache2/access.log', 'Apache Access (Global)')]:
        if os.path.exists(path):
            available_logs[label] = f'__apache_filter__:{path}'

    # Domain-specific Nginx log files
    for suffix, label in [('_error.log', 'Nginx Error'), ('_access.log', 'Nginx Access')]:
        path = f'/var/log/nginx/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path

    # Global Nginx fallback — always include, filtered by domain
    for path, label in [('/var/log/nginx/error.log',  'Nginx Error (Global, filtered)'),
                        ('/var/log/nginx/access.log', 'Nginx Access (Global, filtered)')]:
        if os.path.exists(path):
            available_logs[label] = f'__nginx_filter__:{path}'

    return render_template('domain_logs.html', domain=domain, available_logs=available_logs)


@app.route('/domains/logs/<domain>/fetch')
@login_required
def domain_logs_fetch(domain):
    """JSON API: return the last N lines of a given log file for this domain."""
    from flask import jsonify
    import subprocess

    log_key  = request.args.get('log', '')
    lines    = request.args.get('lines', '100')

    # Rebuild available_logs the same way as domain_logs() to validate the path
    available_logs = {}
    for suffix, label in [('_error.log', 'Apache Error'), ('_access.log', 'Apache Access'),
                          ('_ssl_error.log', 'Apache SSL Error'), ('_ssl_access.log', 'Apache SSL Access')]:
        path = f'/var/log/apache2/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path
    for path, label in [('/var/log/apache2/error.log',  'Apache Error (Global)'),
                        ('/var/log/apache2/access.log', 'Apache Access (Global)')]:
        if os.path.exists(path):
            available_logs[label] = f'__apache_filter__:{path}'
    for suffix, label in [('_error.log', 'Nginx Error'), ('_access.log', 'Nginx Access')]:
        path = f'/var/log/nginx/{domain}{suffix}'
        if os.path.exists(path):
            available_logs[label] = path
    for path, label in [('/var/log/nginx/error.log',  'Nginx Error (Global, filtered)'),
                        ('/var/log/nginx/access.log', 'Nginx Access (Global, filtered)')]:
        if os.path.exists(path):
            available_logs[label] = f'__nginx_filter__:{path}'

    if log_key not in available_logs:
        return jsonify({'error': 'Invalid log file selected.'}), 400

    try:
        lines_int = max(1, min(int(lines), 5000))
    except ValueError:
        lines_int = 100

    path = available_logs.get(log_key)
    if not path:
         return jsonify({'error': 'Invalid log file.'}), 400

    # Standardize the path by removing our internal filter markers
    real_path = path.split(':', 1)[1] if ':' in path else path
    
    # SECURITY: Check if the path is in the provide allowlist
    if not is_safe_path(real_path):
        return jsonify({'error': 'Access denied: Path is not in the allowed log directory list.'}), 403

    try:
        # Use our secure Python-native grep replacement
        content = python_grep(real_path, domain, lines_int)
        
        if not content or not content.strip():
            content = '(Log is empty or has no matching entries yet.)'
            
        return jsonify({'content': content, 'path': real_path})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

from database_mgr import (get_databases, get_database_details, create_database,
                           delete_database, setup_phpmyadmin_signon,
                           change_user_password, update_user_host,
                           attach_user_to_db, set_user_permissions,
                           detach_user_from_db, get_all_mysql_users,
                           delete_mysql_user, get_all_users_details,
                           SYSTEM_USERS)

@app.route('/databases', methods=['GET', 'POST'])
@login_required
def databases():
    if request.method == 'POST':
        action = request.form.get('action')
        target_user = (request.form.get('db_user') or '').strip().lower()
        if target_user and target_user in [s.lower() for s in SYSTEM_USERS]:
            flash("Protected system accounts (mysql, mariadb.sys, admin, root) cannot be modified or deleted.", "danger")
            return redirect(url_for('databases'))

        if action == 'create':
            db_name = request.form.get('db_name')
            db_user = request.form.get('db_user')
            db_pass = request.form.get('db_pass')
            
            # SECURITY: Explicit regex validation
            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases'))

            success, message = create_database(db_name, db_user, db_pass)
            flash(message, 'success' if success else 'danger')

        elif action == 'delete':
            db_name = request.form.get('db_name')
            # SECURITY: Regex validation
            v, e = validate_input(db_name, 'db_name')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases'))
            success, message = delete_database(db_name)
            flash(message, 'success' if success else 'danger')

        elif action == 'change_password':
            db_user = (request.form.get('db_user') or '').strip()
            host    = (request.form.get('host') or 'localhost').strip()
            new_pw  = request.form.get('new_password')
            # SECURITY: Regex validation
            v, e = validate_input(db_user, 'username')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases'))

            if not host or not re.match(r'^[a-zA-Z0-9_\.\-:%]+$', host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases'))

            if not new_pw:
                flash("New password cannot be empty.", "danger")
                return redirect(url_for('databases'))

            success, message = change_user_password(db_user, host, new_pw)
            flash(message, 'success' if success else 'danger')

        elif action == 'update_host':
            db_name  = request.form.get('db_name')
            db_user  = request.form.get('db_user')
            old_host = request.form.get('old_host')
            new_host = request.form.get('new_host')
            # SECURITY: Regex validation
            v, e = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v or not v2:
                flash(f"Validation failed: {e or e2}", "danger")
                return redirect(url_for('databases'))
            success, message = update_user_host(db_name, db_user, old_host, new_host)
            flash(message, 'success' if success else 'danger')

        elif action == 'attach_user':
            db_name    = (request.form.get('db_name') or '').strip()
            db_user    = (request.form.get('db_user') or '').strip()
            db_pass    = request.form.get('db_pass')
            host       = (request.form.get('host') or 'localhost').strip()
            permission = (request.form.get('permission') or 'readonly').strip()

            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases'))

            if not host or not re.match(r'^[a-zA-Z0-9_\.\-:%]+$', host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases'))

            if permission not in ('readonly', 'readwrite'):
                flash("Invalid permission selected. Must be Read Only or Read & Write.", "danger")
                return redirect(url_for('databases'))

            success, message = attach_user_to_db(db_name, db_user, host, db_pass or None, permission)
            flash(message, 'success' if success else 'danger')

        elif action == 'set_permissions':
            db_name    = (request.form.get('db_name') or '').strip()
            db_user    = (request.form.get('db_user') or '').strip()
            host       = (request.form.get('host') or '').strip()
            permission = (request.form.get('permission') or 'readonly').strip()

            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases'))

            if not host or not re.match(r'^[a-zA-Z0-9_\.\-:%]+$', host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases'))

            if permission not in ('readonly', 'readwrite'):
                flash("Invalid permission selected. Must be Read Only or Read & Write.", "danger")
                return redirect(url_for('databases'))

            success, message = set_user_permissions(db_name, db_user, host, permission)
            flash(message, 'success' if success else 'danger')

        elif action == 'detach_user':
            db_name     = (request.form.get('db_name') or '').strip()
            db_user     = (request.form.get('db_user') or '').strip()
            host        = (request.form.get('host') or '').strip()
            delete_user = (request.form.get('delete_user') == '1')

            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('databases'))

            if not host or not re.match(r'^[a-zA-Z0-9_\.\-:%]+$', host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases'))

            success, message = detach_user_from_db(db_name, db_user, host, delete_user=delete_user)
            flash(message, 'success' if success else 'danger')

        elif action == 'delete_user':
            db_user = (request.form.get('db_user') or '').strip()
            host    = (request.form.get('host') or '').strip()

            v, e = validate_input(db_user, 'username')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('databases'))

            if not host or not re.match(r'^[a-zA-Z0-9_\.\-:%]+$', host):
                flash("Invalid host specification.", "danger")
                return redirect(url_for('databases'))

            success, message = delete_mysql_user(db_user, host)
            flash(message, 'success' if success else 'danger')

        return redirect(url_for('databases'))

    db_details = get_database_details()
    existing_users = get_all_mysql_users()
    all_users = get_all_users_details()
    all_dbs = [db['name'] for db in db_details]
    return render_template('databases.html', db_details=db_details, existing_users=existing_users, all_users=all_users, all_dbs=all_dbs)

from mongodb_mgr import (check_mongodb_installed, install_mongodb, get_databases as get_mongo_dbs,
                         create_database as create_mongo_db, delete_database as delete_mongo_db,
                         change_user_password as change_mongo_pass,
                         check_mongo_express_installed, install_mongo_express,
                         get_mongo_express_status, restart_mongo_express,
                         get_mongo_express_credentials)

@app.route('/mongodb', methods=['GET', 'POST'])
@login_required
def mongodb_route():
    is_installed = check_mongodb_installed()
    
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'install':
            success, msg = install_mongodb()
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('mongodb_route'))
        
        if action == 'install_express':
            success, msg = install_mongo_express()
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('mongodb_route'))
        
        if action == 'restart_express':
            success, msg = restart_mongo_express()
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('mongodb_route'))
            
        if not is_installed:
            flash("MongoDB is not installed.", "danger")
            return redirect(url_for('mongodb_route'))
            
        if action == 'create':
            db_name = request.form.get('db_name')
            db_user = request.form.get('db_user')
            db_pass = request.form.get('db_pass')
            
            # Use same validation as mysql
            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('mongodb_route'))
                
            success, message = create_mongo_db(db_name, db_user, db_pass)
            flash(message, 'success' if success else 'danger')
            
        elif action == 'delete':
            db_name = request.form.get('db_name')
            v, e = validate_input(db_name, 'db_name')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('mongodb_route'))
            success, message = delete_mongo_db(db_name)
            flash(message, 'success' if success else 'danger')
            
        elif action == 'change_password':
            db_name = request.form.get('db_name')
            db_user = request.form.get('db_user')
            new_pass = request.form.get('new_password')
            
            v1, e1 = validate_input(db_name, 'db_name')
            v2, e2 = validate_input(db_user, 'username')
            if not v1 or not v2:
                flash(f"Validation failed: {e1 or e2}", "danger")
                return redirect(url_for('mongodb_route'))
                
            success, message = change_mongo_pass(db_name, db_user, new_pass)
            flash(message, 'success' if success else 'danger')
            
        return redirect(url_for('mongodb_route'))
        
    db_details = get_mongo_dbs() if is_installed else []
    me_status = get_mongo_express_status() if is_installed else 'not_installed'
    me_creds = get_mongo_express_credentials() if me_status == 'active' else {}
    return render_template('mongodb.html', is_installed=is_installed, db_details=db_details,
                           me_status=me_status, me_creds=me_creds)
from redis_mgr import (check_redis_installed, install_redis, get_redis_status,
                       get_redis_info, set_redis_password, flush_redis_db,
                       check_redis_commander_installed, install_redis_commander,
                       get_redis_commander_status, restart_redis_commander,
                       get_redis_commander_credentials)

@app.route('/redis', methods=['GET', 'POST'])
@login_required
def redis_route():
    is_installed = check_redis_installed()
    
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'install':
            success, msg = install_redis()
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('redis_route'))
            
        if action == 'install_commander':
            success, msg = install_redis_commander()
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('redis_route'))
            
        if action == 'restart_commander':
            success, msg = restart_redis_commander()
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('redis_route'))
            
        if not is_installed:
            flash("Redis is not installed.", "danger")
            return redirect(url_for('redis_route'))
            
        if action == 'set_password':
            new_pass = request.form.get('new_password')
            success, msg = set_redis_password(new_pass)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'flush':
            success, msg = flush_redis_db()
            flash(msg, 'success' if success else 'danger')
            
        return redirect(url_for('redis_route'))
        
    status = get_redis_status() if is_installed else 'not_installed'
    info = get_redis_info() if status == 'active' else None
    
    rc_status = get_redis_commander_status()
    rc_creds = get_redis_commander_credentials() if rc_status == 'active' else {}
    
    return render_template('redis.html', is_installed=is_installed, status=status, info=info, rc_status=rc_status, rc_creds=rc_creds)


@app.route('/phpmyadmin-login')
@login_required
def phpmyadmin_login():
    """Simple redirect to phpMyAdmin without auto-login."""
    host = request.host.split(':')[0]
    return redirect(f"http://{host}/phpmyadmin/")


from nextjs_mgr import get_nextjs_apps
from process_mgr import (is_pm2_installed, list_processes, 
                         manage_process, start_nextjs_app, get_process_logs, run_npm_command, install_pm2, setup_pm2_startup)

@app.route('/processes', methods=['GET', 'POST'])
@login_required
def process_manager():
    pm2_ready = is_pm2_installed()
    configured_apps = get_nextjs_apps()
    
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'install_pm2':
            success, msg = install_pm2()
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'setup_startup':
            success, msg = setup_pm2_startup()
            flash(msg, 'success' if success else 'danger')

        elif action == 'add_app':
            name = request.form.get('name')
            path = request.form.get('path')
            port = request.form.get('port') or None
            success, msg = start_nextjs_app(path, name, port)
            flash(msg, 'success' if success else 'danger')
            
        elif action in ['stop', 'restart', 'delete', 'start']:
            name = request.form.get('name')
            success, msg = manage_process(action, name)
            flash(msg, 'success' if success else 'danger')
            
        elif action == 'npm_install':
            path = request.form.get('path')
            success, msg = run_npm_command(path, 'install')
            flash(msg, 'success' if success else 'danger')

        elif action == 'npm_build':
            path = request.form.get('path')
            success, msg = run_npm_command(path, 'run build')
            flash(msg, 'success' if success else 'danger')

        return redirect(url_for('process_manager'))

    processes = list_processes()
    return render_template('processes.html', pm2_ready=pm2_ready, processes=processes, configured_apps=configured_apps)

@app.route('/api/processes/logs/<name>')
@login_required
def api_process_logs(name):
    from flask import jsonify
    logs = get_process_logs(name)
    return jsonify({'logs': logs})

from ftp_mgr import (check_pureftpd_installed, create_ftp_user, delete_ftp_user, 
                     change_ftp_password, get_ftp_users)

@app.route('/ftp', methods=['GET', 'POST'])
@login_required
def ftp():
    ftp_installed = check_pureftpd_installed()

    if request.method == 'POST' and ftp_installed:
        action = request.form.get('action')

        if action == 'create':
            username = request.form.get('username')
            password = request.form.get('password')
            raw_directory = request.form.get('directory')

            # SECURITY: Username regex validation
            v, e = validate_input(username, 'username')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('ftp'))

            # Secure path resolution to prevent traversal
            base_dir = '/var/www'
            # If they didn't include the base, add it
            if not raw_directory.startswith('/var/www/'):
                raw_directory = os.path.join(base_dir, raw_directory.lstrip('/'))

            # Resolve the absolute path, removing any ../ or ./
            absolute_dir = os.path.abspath(raw_directory)

            # Ensure the final resolved path is still strictly within /var/www/
            if not absolute_dir.startswith(base_dir + '/'):
                flash("Invalid directory path. Must be within /var/www/", "danger")
                return redirect(url_for('ftp'))

            success, message = create_ftp_user(username, password, absolute_dir)
            flash(message, 'success' if success else 'danger')

        elif action == 'delete':
            username = request.form.get('username')
            # SECURITY: Username regex validation
            v, e = validate_input(username, 'username')
            if not v:
                flash(f"Validation failed: {e}", "danger")
                return redirect(url_for('ftp'))
            success, message = delete_ftp_user(username)
            flash(message, 'success' if success else 'danger')

        elif action == 'password':
            username = request.form.get('username')
            new_password = request.form.get('new_password')
            success, message = change_ftp_password(username, new_password)
            flash(message, 'success' if success else 'danger')

        elif action == 'toggle_sftp':
            from ftp_mgr import toggle_sftp
            enable = request.form.get('enable') == 'true'
            success, message = toggle_sftp(enable)
            flash(message, 'success' if success else 'danger')

        elif action == 'toggle_user_status':
            from ftp_mgr import toggle_ftp_user_status
            username = request.form.get('username')
            enable = request.form.get('enable') == 'true'
            success, message = toggle_ftp_user_status(username, enable)
            flash(message, 'success' if success else 'danger')

        return redirect(url_for('ftp'))

    from ftp_mgr import get_sftp_status
    sftp_enabled = get_sftp_status()
    users = get_ftp_users() if ftp_installed else None
    domains = get_virtual_hosts(include_docker_domains=True)
    return render_template('ftp.html', ftp_installed=ftp_installed, users=users, sftp_enabled=sftp_enabled, domains=domains)

from csf_mgr import (check_csf_installed, get_csf_status, csf_action, csf_ip_action, csf_temp_ip_action,
                           get_csf_file, save_csf_file, get_csf_temp_entries,
                           get_open_ports, get_csf_conf_settings, save_csf_conf_key)
from modsec_mgr import (check_modsec_installed, get_modsec_status, set_modsec_status,
                        get_modsec_profiles, get_domains_modsec_status, toggle_domain_modsec,
                        get_modsec_config, save_modsec_config, get_modsec_audit_log,
                        activate_modsec_profile, test_modsec_config, webserver_action)

@app.route('/firewall', methods=['GET', 'POST'])
@login_required
def firewall():
    csf_installed = check_csf_installed()

    if request.method == 'POST':
        action = request.form.get('action')

        if action in ['start', 'stop', 'restart']:
            success, message = csf_action(action)
            flash(message, 'success' if success else 'danger')

        elif action in ['allow_ip', 'deny_ip', 'unallow_ip', 'undeny_ip']:
            ip = request.form.get('ip')
            comment = request.form.get('comment', '')
            action_type = action.split('_')[0]
            success, message = csf_ip_action(action_type, ip, comment)
            flash(message, 'success' if success else 'danger')

        elif action == 'temp_ip':
            ip = request.form.get('ip')
            type_ = request.form.get('type')
            ttl = request.form.get('ttl')
            ports = request.form.get('ports', '')
            direction = request.form.get('direction', '')
            comment = request.form.get('comment', '')
            
            success, message = csf_temp_ip_action(type_, ip, ttl, ports, direction, comment)
            flash(message, 'success' if success else 'danger')

        elif action == 'save_csf_file':
            file_type = request.form.get('file_type')
            content = request.form.get('content')
            success, message = save_csf_file(file_type, content)
            flash(message, 'success' if success else 'danger')

        elif action == 'save_csf_conf_key':
            key   = request.form.get('conf_key')
            value = request.form.get('conf_value')
            success, message = save_csf_conf_key(key, value)
            flash(message, 'success' if success else 'danger')

        elif action == 'remove_rule':
            file_type = request.form.get('file_type')
            rule_raw = request.form.get('rule_raw')
            from csf_mgr import remove_from_csf_file
            success, message = remove_from_csf_file(file_type, rule_raw)
            flash(message, 'success' if success else 'danger')

        return redirect(url_for('firewall'))

    from csf_mgr import get_parsed_csf_file
    context = {
        'csf_installed':    csf_installed,
        'csf_status':       get_csf_status() if csf_installed else None,
        'csf_allow_file':   get_csf_file('allow')  if csf_installed else "",
        'csf_deny_file':    get_csf_file('deny')   if csf_installed else "",
        'csf_ignore_file':  get_csf_file('ignore') if csf_installed else "",
        'csf_pignore_file': get_csf_file('pignore') if csf_installed else "",
        'csf_regex_file':   get_csf_file('regex') if csf_installed else "",
        'csf_config_file':  get_csf_file('config') if csf_installed else "",
        'parsed_allow':     get_parsed_csf_file('allow') if csf_installed else [],
        'parsed_deny':      get_parsed_csf_file('deny') if csf_installed else [],
        'csf_temp':         get_csf_temp_entries() if csf_installed else [],
        'csf_ports':        get_open_ports()        if csf_installed else {},
        'csf_conf_settings': get_csf_conf_settings() if csf_installed else [],
    }
    return render_template('firewall.html', **context)


@app.route('/modsecurity', methods=['GET', 'POST'])
@login_required
def modsecurity():
    modsec_installed = check_modsec_installed()

    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'install_modsec':
            from modsec_mgr import install_modsecurity_generator
            from flask import Response, stream_with_context
            return Response(stream_with_context(install_modsecurity_generator()), mimetype='application/x-ndjson')

        if action == 'set_modsec_status':
            status = request.form.get('status')
            success, message = set_modsec_status(status)
            flash(message, 'success' if success else 'danger')
        
        elif action == 'toggle_domain':
            domain = request.form.get('domain')
            enabled = request.form.get('enabled') == 'true'
            success, message = toggle_domain_modsec(domain, enabled)
            flash(message, 'success' if success else 'danger')
            
        elif action == 'save_config':
            file_type = request.form.get('file_type')
            content = request.form.get('content')
            success, message = save_modsec_config(file_type, content)
            flash(message, 'success' if success else 'danger')
        
        elif action == 'activate_profile':
            profile_id = request.form.get('profile_id')
            success, message = activate_modsec_profile(profile_id)
            flash(message, 'success' if success else 'danger')

        elif action == 'test_config':
            success, message = test_modsec_config()
            flash(message, 'success' if success else 'danger')

        elif action in ['reload', 'restart']:
            success, message = webserver_action(action)
            flash(message, 'success' if success else 'danger')

        return redirect(url_for('modsecurity'))

    domain_filter = request.args.get('domain')

    context = {
        'modsec_installed': modsec_installed,
        'modsec_status':    get_modsec_status()     if modsec_installed else None,
        'modsec_log':       get_modsec_audit_log(domain_filter) if modsec_installed else "",
        'modsec_profiles':  get_modsec_profiles()   if modsec_installed else [],
        'domain_modsec':    get_domains_modsec_status() if modsec_installed else [],
        'main_config':      get_modsec_config('main')   if modsec_installed else "",
        'custom_rules':     get_modsec_config('custom') if modsec_installed else "",
        'disabled_rules':   get_modsec_config('disabled') if modsec_installed else "",
        'current_filter':   domain_filter
    }
    return render_template('modsecurity.html', **context)

from settings_mgr import get_system_logs, get_editable_configs, read_config_file, save_config_file

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'save_config':
            filepath = request.form.get('filepath')
            content = request.form.get('content')
            success, message = save_config_file(filepath, content)
            flash(message, 'success' if success else 'danger')

        elif action == 'update_settings':
            auto_up = request.form.get('auto_update') == 'on'
            s = get_settings()
            s['auto_update'] = auto_up
            save_settings(s)
            flash("Updater settings saved.", "success")

        elif action == 'check_update':
            info = get_version_info()
            if info.get('update_available'):
                flash(f"Update available: {info['remote']}. Click 'Update Now' to apply.", "info")
            else:
                flash("System is up to date.", "success")

        elif action == 'apply_update':
            success, msg = perform_update()
            if success:
                flash("Update applied! Restarting Lite cPanel...", "success")
                restart_service()
            else:
                flash(msg, "danger")

        elif action == 'update_hostname':
            new_hostname = request.form.get('hostname')
            from settings_mgr import set_server_hostname
            success, msg = set_server_hostname(new_hostname)
            flash(msg, "success" if success else "danger")

        elif action == 'generate_hostname_ssl':
            hostname = request.form.get('hostname')
            from settings_mgr import generate_hostname_ssl
            success, msg = generate_hostname_ssl(hostname)
            flash(msg, "success" if success else "danger")

        elif action == 'enable_panel_ssl':
            hostname = request.form.get('hostname')
            from settings_mgr import enable_panel_ssl
            success, msg = enable_panel_ssl(hostname)
            flash(msg, "success" if success else "danger")

        return redirect(url_for('settings'))

    logs = get_system_logs()
    configs = get_editable_configs()
    
    import socket    
    # Version info
    ver_info = get_version_info()
    updater_settings = get_settings()
    current_hostname = socket.gethostname()

    return render_template('settings.html', 
                           logs=logs, 
                           configs=configs, 
                           ver_info=ver_info, 
                           updater_settings=updater_settings,
                           current_hostname=current_hostname)

@app.route('/settings/edit-config')
@login_required
def edit_config():
    filepath = request.args.get('filepath')
    if not filepath:
        flash("No file specified.", "danger")
        return redirect(url_for('settings'))

    success, content = read_config_file(filepath)
    if not success:
        flash(content, "danger")
        return redirect(url_for('settings'))
    return render_template('edit_config.html', filepath=filepath, content=content,
                           back_url=url_for('settings'), back_label='Back to Settings')

@app.route('/domains/edit-vhost')
@login_required
def edit_vhost():
    """Dedicated editor for Apache/Nginx vhost config files, accessed from the Domains page."""
    import subprocess
    filepath = request.args.get('filepath', '')
    if not filepath:
        flash("No file specified.", "danger")
        return redirect(url_for('domains'))

    source = request.args.get('source', 'domains')
    back_url = url_for('nextjs') if source == 'nextjs' else url_for('domains')
    back_label = 'Back to Next.js Apps' if source == 'nextjs' else 'Back to Domains'

    # SECURITY: Only allow files inside the vhost directories — hard security boundary
    if not is_safe_path(filepath):
        flash("Access denied: that file is not in an allowed directory.", "danger")
        return redirect(back_url)

    import os
    if not os.path.exists(filepath):
        flash(f"File not found: {filepath}", "danger")
        return redirect(back_url)

    if request.method == 'POST' if False else False:
        pass  # see edit_vhost_save below

    try:
        with open(filepath, 'r') as f:
            content = f.read()
    except Exception as e:
        flash(str(e), "danger")
        return redirect(back_url)

    return render_template('edit_config.html', filepath=filepath, content=content,
                           back_url=back_url, back_label=back_label,
                           save_url=url_for('save_vhost', source=source))

@app.route('/domains/save-vhost', methods=['POST'])
@login_required
def save_vhost():
    """Save handler for vhost files edited from the Domains page."""
    import subprocess
    filepath = request.form.get('filepath', '')
    content  = request.form.get('content', '')

    source = request.args.get('source', 'domains')
    back_url = url_for('nextjs') if source == 'nextjs' else url_for('domains')

    # SECURITY: Only allow files inside the vhost directories — hard security boundary
    if not is_safe_path(filepath):
        flash("Access denied: cannot save to that directory.", "danger")
        return redirect(back_url)

    try:
        with open(filepath, 'w') as f:
            f.write(content)
        # Reload relevant server
        if 'apache2' in filepath:
            subprocess.run(['systemctl', 'reload', 'apache2'], capture_output=True)
        elif 'nginx' in filepath:
            subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True)
        flash("Virtual host config saved and service reloaded.", "success")
    except Exception as e:
        flash(str(e), "danger")

    return redirect(back_url)

from wordpress_mgr import get_installed_wordpress

@app.route('/wordpress', methods=['GET', 'POST'])
@login_required
def wordpress():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'install_wp':
            domain = request.form.get('domain')
            target_path = request.form.get('target_path', '').strip()
            
            # SECURITY: Strict input validation
            v, e = validate_input(domain, 'domain')
            if not v:
                 return Response(json.dumps({"progress": 100, "message": f"Validation failed: {e}", "error": True}) + "\n", mimetype='application/x-ndjson')

            from wordpress_mgr import install_wordpress_generator
            from flask import Response, stream_with_context
            return Response(stream_with_context(install_wordpress_generator(domain, target_path)), mimetype='application/x-ndjson')
        elif action == 'delete_wp':
            path = request.form.get('path')
            
            # SECURITY: Path boundary check
            if not is_safe_path(path):
                flash("Access denied: Invalid deletion path.", "danger")
                return redirect(url_for('wordpress'))

            from wordpress_mgr import delete_wordpress
            success, msg = delete_wordpress(path)
            flash(msg, 'success' if success else 'danger')
            return redirect(url_for('wordpress'))

    from domains_mgr import get_virtual_hosts
    domains = get_virtual_hosts()
    wp_installs = get_installed_wordpress(domains)
    return render_template('wordpress.html', domains=domains, wp_installs=wp_installs)

# --- File Manager ---
import datetime as _dt

@app.template_filter('datetimeformat')
def _datetimeformat(ts):
    try:
        return _dt.datetime.fromtimestamp(int(ts)).strftime('%Y-%m-%d %H:%M')
    except Exception:
        return ''

from filemanager_mgr import (
    list_dir, list_subdirs, read_file, write_file, create_folder, rename_entry,
    delete_entry, delete_entries, save_upload, compress_entries, decompress_entry,
    copy_entries, move_entries, is_archive
)

@app.route('/filemanager', methods=['GET', 'POST'], strict_slashes=False)
@login_required
def filemanager_route():
    path = request.args.get('path', '/var/www/html')

    if request.method == 'POST':
        action = request.form.get('action')
        redirect_path = request.form.get('redirect_path') or path

        if action == 'mkdir':
            ok, msg = create_folder(request.form.get('path', path), request.form.get('name', ''))
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(request.form.get("path", path))}')

        elif action == 'upload':
            upload_path = request.form.get('path', path)
            files = request.files.getlist('file')
            for f in files:
                ok, msg = save_upload(upload_path, f)
                flash(msg, 'success' if ok else 'danger')
            
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                from flask import jsonify
                return jsonify({'success': True, 'redirect': url_for('filemanager_route') + f'?path={quote(upload_path)}'})
                
            return redirect(url_for('filemanager_route') + f'?path={quote(upload_path)}')

        elif action == 'compress':
            target_dir = request.form.get('path', path)
            names = request.form.getlist('names')
            archive_name = request.form.get('archive_name', 'archive')
            fmt = request.form.get('fmt', 'zip')
            ok, msg = compress_entries(target_dir, names, archive_name, fmt)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(target_dir)}')

        elif action == 'copy':
            source_dir = request.form.get('source_dir') or path
            names = request.form.getlist('names')
            dest_dir = request.form.get('dest_dir', '')
            overwrite = request.form.get('overwrite') == '1'
            ok, msg = copy_entries(source_dir, names, dest_dir, overwrite=overwrite)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(redirect_path)}')

        elif action == 'move':
            source_dir = request.form.get('source_dir') or path
            names = request.form.getlist('names')
            dest_dir = request.form.get('dest_dir', '')
            overwrite = request.form.get('overwrite') == '1'
            ok, msg = move_entries(source_dir, names, dest_dir, overwrite=overwrite)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(redirect_path)}')

        elif action == 'extract':
            ok, msg = decompress_entry(request.form.get('path', ''), os.path.dirname(request.form.get('path', '')))
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(redirect_path)}')

        elif action == 'rename':
            ok, msg = rename_entry(request.form.get('path', ''), request.form.get('new_name', ''))
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(redirect_path)}')

        elif action == 'delete':
            ok, msg = delete_entry(request.form.get('path', ''))
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(redirect_path)}')

        elif action == 'bulk_delete':
            target_dir = request.form.get('path', path)
            names = request.form.getlist('names')
            ok, msg = delete_entries(target_dir, names)
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(target_dir)}')

        elif action == 'save':
            ok, msg = write_file(request.form.get('path', ''), request.form.get('content', ''))
            flash(msg, 'success' if ok else 'danger')
            return redirect(url_for('filemanager_route') + f'?path={quote(redirect_path)}')

    data, err = list_dir(path)
    if err:
        flash(err, 'danger')
        data = {'path': '/var/www/html', 'entries': [], 'parent': '/'}

    for e in data['entries']:
        e['is_archive'] = not e['is_dir'] and is_archive(e['name'])

    return render_template('filemanager.html',
                           current_path=data['path'],
                           parent_path=data['parent'],
                           entries=data['entries'])

@app.route('/filemanager/read')
@login_required
def filemanager_read():
    from flask import jsonify
    path = request.args.get('path', '')
    content, err = read_file(path)
    if err:
        return jsonify({'error': err})
    return jsonify({'content': content})

@app.route('/filemanager/dirs')
@login_required
def filemanager_dirs():
    from flask import jsonify
    path = request.args.get('path') or '/'
    data, err = list_subdirs(path)
    if err:
        return jsonify({'error': err}), 400
    return jsonify(data)

@app.route('/filemanager/download')
@login_required
def filemanager_download():
    from flask import send_file
    import os
    from filemanager_mgr import _safe_path
    path = request.args.get('path', '')
    safe = _safe_path(path)
    if not safe or not os.path.isfile(safe):
        flash('File not found.', 'danger')
        return redirect(url_for('filemanager_route'))
    return send_file(safe, as_attachment=True)

# ==============================================================================
# GIT CI/CD & CONTINUOUS DEPLOYMENT ROUTES
# ==============================================================================
from cicd_mgr import (
    get_cicd_repos, get_cicd_repo, save_cicd_repo, delete_cicd_repo,
    generate_deploy_key, run_deployment_pipeline, get_deploy_logs,
    verify_webhook_signature, get_available_targets
)
import secrets
import threading
from datetime import datetime

@app.route('/cicd', methods=['GET', 'POST'])
@login_required
def cicd_route():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'add':
            name = request.form.get('name', '').strip()
            app_type = request.form.get('app_type', 'domain')
            target_dir = request.form.get('target_dir', '').strip()
            repo_url = request.form.get('repo_url', '').strip()
            branch = request.form.get('branch', 'main').strip() or 'main'
            auth_type = request.form.get('auth_type', 'public')
            auth_token = request.form.get('auth_token', '').strip()
            auto_deploy = request.form.get('auto_deploy') == 'true'
            initial_deploy = request.form.get('initial_deploy') == 'true'
            build_cmd = request.form.get('build_cmd', '').strip()
            pm2_name = request.form.get('pm2_name', '').strip() or name
            post_deploy_cmd = request.form.get('post_deploy_cmd', '').strip()

            if not name or not target_dir or not repo_url:
                flash("Project name, target directory, and repository URL are required.", "danger")
                return redirect(url_for('cicd_route'))

            # Generate unique identifiers
            repo_id = re.sub(r'[^a-zA-Z0-9_-]', '_', name).lower()
            existing_repos = get_cicd_repos()
            if repo_id in existing_repos:
                repo_id = f"{repo_id}_{secrets.token_hex(3)}"

            webhook_token = secrets.token_urlsafe(24)
            webhook_secret = request.form.get('webhook_secret', '').strip() or secrets.token_hex(20)

            deploy_key_path = None
            public_key = None
            if auth_type == 'ssh':
                deploy_key_path, public_key = generate_deploy_key(repo_id)

            repo_config = {
                'repo_id': repo_id,
                'name': name,
                'app_type': app_type,
                'target_dir': os.path.abspath(target_dir),
                'repo_url': repo_url,
                'branch': branch,
                'auth_type': auth_type,
                'deploy_key_path': deploy_key_path,
                'public_key': public_key,
                'auth_token': auth_token,
                'webhook_token': webhook_token,
                'webhook_secret': webhook_secret,
                'auto_deploy': auto_deploy,
                'build_cmd': build_cmd,
                'pm2_name': pm2_name,
                'post_deploy_cmd': post_deploy_cmd,
                'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'last_status': 'idle',
                'last_deployed_at': None,
                'last_duration': None,
                'last_trigger': None,
                'last_commit': {}
            }

            ok, msg = save_cicd_repo(repo_config)
            if ok:
                flash(f"Repository '{name}' connected successfully!", "success")
                if initial_deploy:
                    threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Initial Deploy'), daemon=True).start()
                    flash("Initial deployment triggered in the background. Check logs for progress.", "info")
            else:
                flash(f"Failed to save repository: {msg}", "danger")

            return redirect(url_for('cicd_route'))

        elif action == 'update_secret':
            repo_id = request.form.get('repo_id')
            new_secret = request.form.get('webhook_secret', '').strip()
            repo = get_cicd_repo(repo_id)
            if not repo:
                flash("Repository not found.", "danger")
                return redirect(url_for('cicd_route'))
            repo['webhook_secret'] = new_secret
            save_cicd_repo(repo)
            flash("Webhook secret updated successfully!", "success")
            return redirect(url_for('cicd_route'))

        elif action == 'update_settings':
            repo_id = request.form.get('repo_id')
            repo = get_cicd_repo(repo_id)
            if not repo:
                flash("Repository not found.", "danger")
                return redirect(url_for('cicd_route'))

            new_url = request.form.get('repo_url', '').strip()
            new_branch = request.form.get('branch', '').strip()
            auth_type = request.form.get('auth_type', 'public')
            auth_token = request.form.get('auth_token', '').strip()
            webhook_secret = request.form.get('webhook_secret', '').strip()

            if new_url:
                repo['repo_url'] = new_url
            if new_branch:
                repo['branch'] = new_branch
            repo['auth_type'] = auth_type
            if auth_type == 'token':
                if auth_token:
                    repo['auth_token'] = auth_token
            elif auth_type == 'ssh':
                if not repo.get('deploy_key_path') or not repo.get('public_key'):
                    key_path, pub_key = generate_deploy_key(repo_id)
                    repo['deploy_key_path'] = key_path
                    repo['public_key'] = pub_key

            repo['webhook_secret'] = webhook_secret
            repo['post_deploy_cmd'] = request.form.get('post_deploy_cmd', '').strip()
            save_cicd_repo(repo)
            flash(f"Settings and credentials for '{repo.get('name')}' updated successfully!", "success")
            return redirect(url_for('cicd_route'))

        elif action == 'deploy':
            repo_id = request.form.get('repo_id')
            repo = get_cicd_repo(repo_id)
            if not repo:
                flash("Repository not found.", "danger")
                return redirect(url_for('cicd_route'))

            threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Dashboard Manual'), daemon=True).start()
            flash(f"Deployment started for {repo.get('name')}! You can monitor live logs.", "success")
            return redirect(url_for('cicd_route'))

        elif action == 'delete':
            repo_id = request.form.get('repo_id')
            ok, msg = delete_cicd_repo(repo_id)
            if ok:
                flash(msg, "success")
            else:
                flash(msg, "danger")
            return redirect(url_for('cicd_route'))

    # GET request
    repos = get_cicd_repos()
    available_targets = get_available_targets()

    auto_deploy_count = sum(1 for r in repos.values() if r.get('auto_deploy'))
    success_count = sum(1 for r in repos.values() if r.get('last_status') == 'success')
    ssh_keys_count = sum(1 for r in repos.values() if r.get('auth_type') == 'ssh')

    # Construct webhook base URL
    webhook_base_url = f"{request.scheme}://{request.host}/api/webhook/"

    return render_template(
        'cicd.html',
        repos=repos,
        available_targets=available_targets,
        auto_deploy_count=auto_deploy_count,
        success_count=success_count,
        ssh_keys_count=ssh_keys_count,
        webhook_base_url=webhook_base_url
    )

@app.route('/cicd/logs/<repo_id>')
@login_required
def cicd_logs_api(repo_id):
    from flask import jsonify
    repo = get_cicd_repo(repo_id)
    if not repo:
        return jsonify({'status': 'unknown', 'logs': 'Repository not found.'}), 404
    logs = get_deploy_logs(repo_id)
    return jsonify({
        'status': repo.get('last_status', 'idle'),
        'logs': logs
    })

@app.route('/cicd/quick-pull', methods=['POST'])
@login_required
def cicd_quick_pull():
    domain = request.form.get('domain', '').strip()
    repos = get_cicd_repos()
    # Find matching repo for this domain
    target_repo = None
    for r in repos.values():
        if r.get('name') == domain or r.get('target_dir', '').endswith(domain):
            target_repo = r
            break

    if target_repo:
        repo_id = target_repo.get('repo_id')
        threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Quick Pull'), daemon=True).start()
        flash(f"Deployment triggered for {target_repo.get('name')}! Check Git CI/CD logs.", "success")
    else:
        flash(f"No Git repository linked to '{domain}' yet. Visit Git CI/CD to connect your repository.", "warning")

    return redirect(request.referrer or url_for('cicd_route'))

@app.route('/api/webhook/<token>', methods=['POST'])
@csrf.exempt
def git_webhook_api(token):
    from flask import jsonify
    repos = get_cicd_repos()
    repo = None
    for r in repos.values():
        if r.get('webhook_token') == token:
            repo = r
            break

    if not repo:
        return jsonify({'error': 'Webhook target not found'}), 404

    if not repo.get('auto_deploy', True):
        return jsonify({'message': 'Auto-deploy disabled for this repository'}), 200

    # 1. Verify Signature
    is_valid, reason = verify_webhook_signature(repo, request)
    if not is_valid:
        return jsonify({'error': f"Signature verification failed: {reason}"}), 403

    # 2. Check Ping events (GitHub ping handshake)
    if request.headers.get('X-GitHub-Event') == 'ping':
        return jsonify({'message': 'Pong! Webhook connected successfully.'}), 200

    # 3. Parse Push ref (branch check)
    payload = request.get_json(silent=True) or {}
    ref = payload.get('ref', '')
    tracked_branch = repo.get('branch', 'main')

    if ref:
        expected_ref = f"refs/heads/{tracked_branch}"
        if ref != expected_ref:
            return jsonify({
                'message': f"Ignored: Push was to '{ref}', repository is tracking '{expected_ref}'."
            }), 200

    # 4. Trigger deployment asynchronously in background
    repo_id = repo.get('repo_id')
    threading.Thread(target=run_deployment_pipeline, args=(repo_id, 'Webhook (Git Push)'), daemon=True).start()

    return jsonify({
        'status': 'queued',
        'message': f"Deployment queued for {repo.get('name')}"
    }), 200


# ==========================================
# CLUSTER MANAGEMENT
# ==========================================
@app.route('/cluster', methods=['GET', 'POST'])
@login_required
def cluster():
    import cluster_mgr
    import s3_mgr

    if request.method == 'POST':
        action = (request.form.get('action') or '').strip()
        if action == 'add_node':
            auth_type = (request.form.get('auth_type') or 'migration_key').strip()
            secret = request.form.get('ssh_password', '') if auth_type == 'password' else (
                request.form.get('custom_key', '') if auth_type == 'custom_key' else ''
            )
            ok, msg = cluster_mgr.add_node(
                name=request.form.get('name'),
                host=request.form.get('host'),
                ssh_port=request.form.get('ssh_port', 22),
                ssh_user=request.form.get('ssh_user', 'root'),
                panel_port=request.form.get('panel_port', 2083),
                auth_type=auth_type,
                secret=secret,
                tags=request.form.get('tags', ''),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'edit_node':
            auth_type = (request.form.get('auth_type') or 'migration_key').strip()
            secret = request.form.get('ssh_password', '') if auth_type == 'password' else (
                request.form.get('custom_key', '') if auth_type == 'custom_key' else ''
            )
            ok, msg = cluster_mgr.update_node(
                node_id=request.form.get('node_id'),
                name=request.form.get('name'),
                host=request.form.get('host'),
                ssh_port=request.form.get('ssh_port', 22),
                ssh_user=request.form.get('ssh_user', 'root'),
                panel_port=request.form.get('panel_port', 2083),
                auth_type=auth_type,
                secret=secret,
                tags=request.form.get('tags', ''),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'delete_node':
            ok, msg = cluster_mgr.delete_node(request.form.get('node_id'))
            flash(msg, 'success' if ok else 'danger')
        elif action == 'add_s3':
            ok, msg = s3_mgr.add_storage(
                name=request.form.get('name'),
                provider=request.form.get('provider', 'custom'),
                endpoint_url=request.form.get('endpoint_url', ''),
                region=request.form.get('region', ''),
                bucket=request.form.get('bucket', ''),
                base_prefix=request.form.get('base_prefix', ''),
                access_key=request.form.get('access_key', ''),
                secret_key=request.form.get('secret_key', ''),
                tags=request.form.get('tags', ''),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'edit_s3':
            ok, msg = s3_mgr.update_storage(
                storage_id=request.form.get('storage_id'),
                name=request.form.get('name'),
                provider=request.form.get('provider', 'custom'),
                endpoint_url=request.form.get('endpoint_url', ''),
                region=request.form.get('region', ''),
                bucket=request.form.get('bucket', ''),
                base_prefix=request.form.get('base_prefix', ''),
                access_key=request.form.get('access_key', ''),
                secret_key=request.form.get('secret_key', ''),
                tags=request.form.get('tags', ''),
            )
            flash(msg, 'success' if ok else 'danger')
        elif action == 'delete_s3':
            ok, msg = s3_mgr.delete_storage(request.form.get('storage_id'))
            flash(msg, 'success' if ok else 'danger')
        return redirect(url_for('cluster'))

    local_metrics, nodes, fleet_summary = cluster_mgr.get_fleet_overview()
    s3_storages = s3_mgr.list_storages()
    _, pubkey_path = cluster_mgr.get_migration_pubkey_info()
    pubkey_text = ''
    if os.path.isfile(pubkey_path):
        try:
            with open(pubkey_path, 'r', encoding='utf-8') as f:
                pubkey_text = f.read().strip()
        except OSError:
            pass

    return render_template(
        'cluster.html',
        local_metrics=local_metrics,
        nodes=nodes,
        s3_storages=s3_storages,
        s3_providers=s3_mgr.S3_PROVIDERS,
        pubkey_text=pubkey_text,
        fleet_summary=fleet_summary,
    )


@app.route('/api/cluster/s3/check', methods=['POST'])
@login_required
def api_cluster_s3_check():
    import s3_mgr
    payload = request.get_json(silent=True) if request.is_json else request.form
    storage_id = (payload or {}).get('storage_id')
    ok, err, stats = s3_mgr.check_storage_health(storage_id)
    return jsonify({'success': ok, 'error': err, 'stats': stats}), (200 if ok else 400)


@app.route('/cluster/s3/<storage_id>')
@login_required
def cluster_s3_browser(storage_id):
    import s3_mgr
    storage = s3_mgr.get_storage_public(storage_id)
    if not storage:
        flash('Object storage profile not found.', 'danger')
        return redirect(url_for('cluster'))
    req_bucket = (request.args.get('bucket') or storage.get('bucket') or '').strip()
    req_prefix = (request.args.get('prefix') or storage.get('base_prefix') or '').strip().strip('/')
    return render_template(
        'cluster_s3.html',
        storage=storage,
        initial_bucket=req_bucket,
        initial_prefix=(req_prefix + '/') if req_prefix else '',
    )


@app.route('/cluster/terminal/<node_id>')
@login_required
def cluster_node_terminal(node_id):
    import cluster_mgr
    node = next((n for n in cluster_mgr.list_nodes() if n['id'] == str(node_id).strip()), None)
    if not node:
        flash('Cluster node not found.', 'danger')
        return redirect(url_for('cluster'))
    return render_template(
        'terminal.html',
        ws_path=f"/cluster/terminal/ws/{node['id']}",
        terminal_title=f"{node['name']} ({node['ssh_user']}@{node['host']}:{node['ssh_port']})",
        terminal_note=f"Connected over SSH to remote node '{node['name']}'. Commands run directly on the remote host.",
        back_url=url_for('cluster'),
    )


@app.route('/api/cluster/s3/<storage_id>/list')
@login_required
def api_cluster_s3_list(storage_id):
    import s3_mgr
    bucket = request.args.get('bucket', '')
    prefix = request.args.get('prefix', '')
    search = request.args.get('search', '')
    token = request.args.get('token', '')
    ok, msg, data = s3_mgr.list_objects(storage_id, bucket=bucket, prefix=prefix, search=search, continuation_token=token)
    return jsonify({'success': ok, 'message': msg, 'data': data}), (200 if ok else 400)


@app.route('/api/cluster/s3/<storage_id>/upload', methods=['POST'])
@login_required
def api_cluster_s3_upload(storage_id):
    import s3_mgr
    bucket = request.form.get('bucket', '')
    prefix = request.form.get('prefix', '')
    files = request.files.getlist('files')
    if not files:
        f = request.files.get('file')
        if f:
            files = [f]
    if not files:
        return jsonify({'success': False, 'message': 'No files selected for upload.'}), 400

    uploaded = 0
    errors = []
    for f in files:
        if not f or not f.filename:
            continue
        ok, msg = s3_mgr.upload_fileobj(storage_id, bucket, prefix, f.filename, f.stream)
        if ok:
            uploaded += 1
        else:
            errors.append(msg)
    if errors and not uploaded:
        return jsonify({'success': False, 'message': errors[0]}), 400
    msg = f"Uploaded {uploaded} file(s)." + (f" Warnings: {'; '.join(errors)}" if errors else '')
    return jsonify({'success': True, 'message': msg})


@app.route('/api/cluster/s3/<storage_id>/folder', methods=['POST'])
@login_required
def api_cluster_s3_folder(storage_id):
    import s3_mgr
    data = request.get_json(silent=True) or request.form
    ok, msg = s3_mgr.create_folder(storage_id, data.get('bucket', ''), data.get('prefix', ''))
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@app.route('/api/cluster/s3/<storage_id>/text', methods=['GET', 'POST'])
@login_required
def api_cluster_s3_text(storage_id):
    import s3_mgr
    if request.method == 'GET':
        bucket = request.args.get('bucket', '')
        key = request.args.get('key', '')
        ok, msg, content = s3_mgr.read_text_object(storage_id, bucket, key)
        return jsonify({'success': ok, 'message': msg, 'content': content}), (200 if ok else 400)
    data = request.get_json(silent=True) or request.form
    ok, msg = s3_mgr.write_text_object(storage_id, data.get('bucket', ''), data.get('key', ''), data.get('content', ''))
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@app.route('/cluster/s3/<storage_id>/download')
@login_required
def cluster_s3_download(storage_id):
    import s3_mgr
    bucket = request.args.get('bucket', '')
    key = request.args.get('key', '')
    try:
        body, ctype, clen, filename = s3_mgr.open_object_stream(storage_id, bucket, key)
    except Exception as exc:
        flash(f'Download failed: {exc}', 'danger')
        return redirect(url_for('cluster_s3_browser', storage_id=storage_id, bucket=bucket))

    def _gen():
        try:
            for chunk in body.iter_chunks(chunk_size=256 * 1024):
                yield chunk
        finally:
            body.close()

    headers = {'Content-Disposition': f'attachment; filename="{filename}"'}
    if clen is not None:
        headers['Content-Length'] = str(clen)
    return Response(stream_with_context(_gen()), mimetype=ctype, headers=headers)


@app.route('/api/cluster/s3/<storage_id>/presign', methods=['POST'])
@login_required
def api_cluster_s3_presign(storage_id):
    import s3_mgr
    data = request.get_json(silent=True) or request.form
    ok, msg, url = s3_mgr.generate_presigned_url(
        storage_id,
        data.get('bucket', ''),
        data.get('key', ''),
        expires_in=data.get('expires_in', 3600),
    )
    return jsonify({'success': ok, 'message': msg, 'url': url}), (200 if ok else 400)


@app.route('/api/cluster/s3/<storage_id>/rename', methods=['POST'])
@login_required
def api_cluster_s3_rename(storage_id):
    import s3_mgr
    data = request.get_json(silent=True) or request.form
    move = str(data.get('move', 'true')).strip().lower() in ('1', 'true', 'yes')
    ok, msg = s3_mgr.copy_or_move_object(storage_id, data.get('bucket', ''), data.get('src_key', ''), data.get('dst_key', ''), move=move)
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@app.route('/api/cluster/s3/<storage_id>/delete', methods=['POST'])
@login_required
def api_cluster_s3_delete(storage_id):
    import s3_mgr
    data = request.get_json(silent=True) or {}
    ok, msg = s3_mgr.delete_objects(
        storage_id,
        data.get('bucket', ''),
        keys=data.get('keys') or [],
        prefixes=data.get('prefixes') or [],
    )
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@app.route('/api/cluster/s3/<storage_id>/acl', methods=['POST'])
@login_required
def api_cluster_s3_acl(storage_id):
    import s3_mgr
    data = request.get_json(silent=True) or request.form
    ok, msg = s3_mgr.set_object_acl(storage_id, data.get('bucket', ''), data.get('key', ''), data.get('acl', 'private'))
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@app.route('/api/cluster/s3/<storage_id>/bucket', methods=['POST'])
@login_required
def api_cluster_s3_create_bucket(storage_id):
    import s3_mgr
    data = request.get_json(silent=True) or request.form
    ok, msg = s3_mgr.create_bucket(storage_id, data.get('bucket', ''))
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@app.route('/api/cluster/s3/<storage_id>/server-sync', methods=['POST'])
@login_required
def api_cluster_s3_server_sync(storage_id):
    import s3_mgr
    data = request.get_json(silent=True) or request.form
    ok, msg = s3_mgr.sync_server_and_s3(
        storage_id,
        data.get('bucket', ''),
        data.get('direction', 'push'),
        data.get('server_path', ''),
        data.get('s3_target', ''),
    )
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


@app.route('/api/cluster/check', methods=['POST'])
@login_required
def api_cluster_check():
    import cluster_mgr
    node_id = (request.json or {}).get('node_id') if request.is_json else request.form.get('node_id')
    ok, err, metrics = cluster_mgr.check_node_health(node_id)
    return jsonify({'success': ok, 'error': err, 'metrics': metrics}), (200 if ok else 502)


@app.route('/api/cluster/updates', methods=['POST'])
@login_required
def api_cluster_updates():
    import cluster_mgr
    payload = request.get_json(silent=True) if request.is_json else request.form
    node_id = (payload or {}).get('node_id')
    refresh = str((payload or {}).get('refresh', '')).strip().lower() in ('1', 'true', 'yes')
    ok, err, data = cluster_mgr.get_node_apt_updates(node_id, refresh_apt=refresh)
    return jsonify({'success': ok, 'error': err, 'data': data}), (200 if ok else 502)


@app.route('/api/cluster/action', methods=['POST'])
@login_required
def api_cluster_action():
    import cluster_mgr
    payload = request.get_json(silent=True) if request.is_json else request.form
    node_id = (payload or {}).get('node_id')
    action = (payload or {}).get('action')
    ok, msg = cluster_mgr.run_node_action(node_id, action)
    return jsonify({'success': ok, 'message': msg}), (200 if ok else 400)


# ==========================================
# SERVER-TO-SERVER MIGRATION
# ==========================================
def _mig_parse_bool(val, default=False):
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ('1', 'true', 'yes', 'on')


def _mig_extract_options(src):
    return {
        'conflict_mode': 'overwrite' if src.get('conflict_mode') == 'overwrite' else 'skip',
        'rewrite_ip': _mig_parse_bool(src.get('rewrite_ip'), True),
        'new_ip': (src.get('new_ip') or '').strip(),
        'transfer_files': _mig_parse_bool(src.get('transfer_files'), True),
        'exclude_node_modules': _mig_parse_bool(src.get('exclude_node_modules'), False),
        'transfer_mysql': _mig_parse_bool(src.get('transfer_mysql'), True),
        'transfer_mongodb': _mig_parse_bool(src.get('transfer_mongodb'), True),
        'transfer_ssl': _mig_parse_bool(src.get('transfer_ssl'), True),
        'transfer_ftp': _mig_parse_bool(src.get('transfer_ftp'), True),
        'transfer_cron': _mig_parse_bool(src.get('transfer_cron'), True),
        'transfer_cicd': _mig_parse_bool(src.get('transfer_cicd'), True),
        'include_backup_config': _mig_parse_bool(src.get('include_backup_config'), False),
        'include_csf': _mig_parse_bool(src.get('include_csf'), False),
    }


@app.route('/migration', methods=['GET'])
@login_required
def migration():
    import migration_mgr
    ok, pub_key, _ = migration_mgr.get_or_create_migration_ssh_key()
    local_inv = migration_mgr.get_local_inventory()
    bundles = migration_mgr.list_migration_bundles()
    return render_template(
        'migration.html',
        migration_pubkey=pub_key if ok else '',
        local_inv=local_inv,
        bundles=bundles,
    )


@app.route('/migration/ssh-key', methods=['POST'])
@login_required
def migration_ssh_key():
    import migration_mgr
    data = request.get_json(silent=True) or request.form
    regen = _mig_parse_bool(data.get('regenerate'), False)
    ok, pub_key, msg = migration_mgr.get_or_create_migration_ssh_key(regenerate=regen)
    return jsonify({'success': ok, 'public_key': pub_key, 'message': msg}), (200 if ok else 500)


@app.route('/migration/scan', methods=['POST'])
@login_required
def migration_scan():
    import migration_mgr
    data = request.get_json(silent=True) or request.form
    ok, scan_data, msg = migration_mgr.scan_remote_server(
        host=data.get('host', ''),
        port=data.get('port', 22),
        ssh_user=data.get('ssh_user', 'root'),
        auth_mode=data.get('auth_mode', 'password'),
        password=data.get('password', ''),
        private_key=data.get('private_key', ''),
        reset_host_key=_mig_parse_bool(data.get('reset_host_key'), False),
    )
    if not ok:
        return jsonify({'success': False, 'message': msg}), 400
    return jsonify({'success': True, 'message': msg, 'data': scan_data})


@app.route('/migration/start', methods=['POST'])
@login_required
def migration_start():
    import migration_mgr
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'success': False, 'message': 'Invalid JSON payload.'}), 400

    ssh_params = {
        'host': data.get('host', ''),
        'port': data.get('port', 22),
        'ssh_user': data.get('ssh_user', 'root'),
        'auth_mode': data.get('auth_mode', 'password'),
        'password': data.get('password', ''),
        'private_key': data.get('private_key', ''),
    }
    selection = {
        'domains': data.get('domains') or [],
        'databases': data.get('databases') or [],
        'mongodb': data.get('mongodb') or [],
    }
    options = _mig_extract_options(data.get('options') or {})
    reset_host_key = _mig_parse_bool(data.get('reset_host_key'), False)

    ok, job_id, msg = migration_mgr.start_ssh_migration_job(
        ssh_params, selection, options, reset_host_key=reset_host_key
    )
    if not ok:
        return jsonify({'success': False, 'message': msg}), 400
    return jsonify({'success': True, 'job_id': job_id, 'message': msg})


@app.route('/migration/export-bundle', methods=['POST'])
@login_required
def migration_export_bundle():
    import migration_mgr
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'success': False, 'message': 'Invalid JSON payload.'}), 400
    selection = {
        'domains': data.get('domains') or [],
        'databases': data.get('databases') or [],
        'mongodb': data.get('mongodb') or [],
    }
    options = _mig_extract_options(data.get('options') or {})
    ok, job_id, msg = migration_mgr.start_bundle_export_job(selection, options)
    if not ok:
        return jsonify({'success': False, 'message': msg}), 400
    return jsonify({'success': True, 'job_id': job_id, 'message': msg})


@app.route('/migration/inspect-bundle', methods=['POST'])
@login_required
def migration_inspect_bundle():
    import migration_mgr
    from werkzeug.utils import secure_filename

    filename = (request.form.get('filename') or '').strip()
    if filename:
        bundle_path = migration_mgr.resolve_bundle_path(filename)
        if not bundle_path or not os.path.isfile(bundle_path):
            return jsonify({'success': False, 'message': 'Selected migration bundle not found.'}), 404
        ok, info, msg = migration_mgr.inspect_bundle_manifest(bundle_path)
        return jsonify({'success': ok, 'data': info, 'message': msg}), (200 if ok else 400)

    upload = request.files.get('bundle_file')
    if not upload or not upload.filename:
        return jsonify({'success': False, 'message': 'Please select a bundle or upload a .tar.gz file.'}), 400
    safe_name = secure_filename(upload.filename)
    if not (safe_name.endswith('.tar.gz') or safe_name.endswith('.tgz')):
        return jsonify({'success': False, 'message': 'Only .tar.gz or .tgz migration archives are supported.'}), 400

    staging_dir = os.path.join(migration_mgr.MIGRATION_DATA_DIR, 'tmp_uploads')
    os.makedirs(staging_dir, mode=0o700, exist_ok=True)
    tmp_path = os.path.join(staging_dir, f"inspect_{_uuid_mod.uuid4().hex[:8]}_{safe_name}")
    try:
        upload.save(tmp_path)
        ok, info, msg = migration_mgr.inspect_bundle_manifest(tmp_path)
        return jsonify({'success': ok, 'data': info, 'message': msg}), (200 if ok else 400)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


@app.route('/migration/import-bundle', methods=['POST'])
@login_required
def migration_import_bundle():
    import migration_mgr
    from werkzeug.utils import secure_filename

    source_type = (request.form.get('source_type') or 'local').strip()
    options = _mig_extract_options(request.form)

    if source_type == 'upload':
        upload = request.files.get('bundle_file')
        if not upload or not upload.filename:
            return jsonify({'success': False, 'message': 'Please select a .tar.gz migration bundle to upload.'}), 400
        safe_name = secure_filename(upload.filename)
        if not (safe_name.endswith('.tar.gz') or safe_name.endswith('.tgz')):
            return jsonify({'success': False, 'message': 'Only .tar.gz or .tgz migration archives are supported.'}), 400
        staging_dir = os.path.join(migration_mgr.MIGRATION_DATA_DIR, 'tmp_uploads')
        os.makedirs(staging_dir, mode=0o700, exist_ok=True)
        bundle_path = os.path.join(staging_dir, f"import_{_uuid_mod.uuid4().hex[:8]}_{safe_name}")
        upload.save(bundle_path)
        cleanup_source = True
    else:
        filename = (request.form.get('filename') or '').strip()
        bundle_path = migration_mgr.resolve_bundle_path(filename)
        if not bundle_path or not os.path.isfile(bundle_path):
            return jsonify({'success': False, 'message': 'Selected migration bundle not found.'}), 404
        cleanup_source = False

    ok, job_id, msg = migration_mgr.start_bundle_import_job(bundle_path, options, cleanup_source=cleanup_source)
    if not ok:
        if cleanup_source and os.path.exists(bundle_path):
            os.remove(bundle_path)
        return jsonify({'success': False, 'message': msg}), 400
    return jsonify({'success': True, 'job_id': job_id, 'message': msg})


@app.route('/migration/download/<filename>', methods=['GET'])
@login_required
def migration_download_bundle(filename):
    import migration_mgr
    path = migration_mgr.resolve_bundle_path(filename)
    if not path or not os.path.isfile(path):
        flash('Migration bundle not found.', 'danger')
        return redirect(url_for('migration'))
    return _flask_send_file(path, as_attachment=True, download_name=os.path.basename(path))


@app.route('/migration/delete-bundle', methods=['POST'])
@login_required
def migration_delete_bundle():
    import migration_mgr
    filename = (request.form.get('filename') or '').strip()
    ok, msg = migration_mgr.delete_migration_bundle(filename)
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('migration'))


@app.route('/migration/job-status/<job_id>', methods=['GET'])
@login_required
def migration_job_status(job_id):
    import migration_mgr
    job = migration_mgr.get_job_status(job_id)
    if not job:
        return jsonify({'success': False, 'message': 'Migration job not found.'}), 404
    return jsonify({'success': True, 'job': job})


@app.route('/migration/log', methods=['GET'])
@login_required
def migration_log():
    import migration_mgr
    return jsonify({'success': True, 'log': migration_mgr.get_migration_log_tail()})


if __name__ == '__main__':
    # Run on all interfaces, port 2083
    app.run(host='0.0.0.0', port=2083, debug=True)

