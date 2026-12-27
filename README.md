<p align="center">
  <img src="cpanel/app/static/logo.png" alt="Lite cPanel Logo" width="260">
</p>

<h1 align="center">Lite cPanel</h1>

<p align="center">
  A lightweight, open-source web hosting control panel for Linux servers.<br>
  Install a full LAMP/LEMP stack and manage your server from a clean, modern web interface.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%20--%203.13%2B-blue?logo=python" />
  <img src="https://img.shields.io/badge/Flask-3.x-lightgrey?logo=flask" />
  <img src="https://img.shields.io/badge/Ubuntu-24.04%2B-orange?logo=ubuntu" />
  <img src="https://img.shields.io/badge/License-GPL--3.0-green" />
  <img src="https://img.shields.io/badge/Status-Active-brightgreen" />
</p>

---

## Screenshot

![Lite cPanel Dashboard](screenshot.png)

---

## What is Lite cPanel?

**Lite cPanel** is a self-hosted, open-source server management panel built on Python (Flask). It is designed for developers and system administrators who need a simple, fast, and dependency-light alternative to heavy commercial control panels like cPanel/WHM or Plesk.

It bundles a full automated LAMP/LEMP stack installer alongside a browser-based management interface — all in a single deployable unit.

## Looking for cPanel to manage shared hosting?

[github.com/tysonchamp/Lite-cPanel-Shared](https://github.com/tysonchamp/Lite-cPanel-Shared)

---

## Features

### 🖥️ Dashboard
- Real-time **CPU, RAM, and Disk** usage meters
- **Cluster Overview** — instant multi-server fleet summary (online/offline nodes, websites, databases, pending OS updates, and S3 buckets) with non-blocking refresh and quick links to remote panels & S3 file browser
- **Live Process View** — auto-refreshing top-10 process table with CPU/Memory percentages and 1/5/15-min load averages
- **System Services Monitor** — live status badges (Active / Inactive / Failed / Uninstalled) for Apache, Nginx, PHP-FPM, MySQL, MongoDB, Mongo Express, CSF Firewall, ModSecurity, and Lite cPanel itself
- **OS Updates Status** — quick badge for available/security APT packages and reboot-required alerts with one-click navigation to Manage Updates or Reboot Server
- One-click **Restart** button for each service directly from the dashboard

### 🌐 Domain Manager
- Add and remove Apache/Nginx virtual hosts with a single click
- Enable/Disable individual domains without deleting them
- **SSL Certificate management** — generate and renew Let's Encrypt certificates per domain
- Per-domain **log viewer** with live tail (Apache Error, Apache Access, Nginx Error, Nginx Access, Syslog)

### 🗄️ Database Manager
- Create MySQL/MariaDB databases with a dedicated user and strong password
- **Safe delete** — automatically removes the associated MySQL user when a database is deleted (or revokes only the specific grants if the user is shared)
- Change database user passwords from the panel
- Toggle user host access between `localhost` (local-only) and `%` (remote access)
- One-click **phpMyAdmin login** via secure single-sign-on token bridge

### 📁 FTP Manager
- Create and delete Pure-FTPd virtual FTP users
- Change FTP user passwords
- Bind FTP users to specific web root directories with path traversal prevention

### 🍃 MongoDB Manager
- **One-click installer** — installs MongoDB 8.x directly from the official repository
- Create MongoDB databases with a dedicated user and strong password
- Drop databases and automatically clean up associated users
- Change database user passwords from the panel
- **Mongo Express** — install, start, restart, and access the web-based MongoDB admin UI (`/mongo-express`) with auto-generated credentials and Apache reverse proxy

### 🗄️ Redis Manager
- **One-click installer** — installs Redis directly from the official repository
- Create Redis databases with a dedicated user and strong password
- Drop databases and automatically clean up associated users
- Change database user passwords from the panel
- **Redis Commander** — install, start, restart, and access the web-based Redis admin UI with auto-generated credentials



### 📂 File Manager
- Browse the full server filesystem from the browser with breadcrumb navigation
- Upload files (multiple at once) and download any file
- Create folders, rename, **copy**, **move**, and single/bulk delete files, folders, and symlinks
- Edit text files, configs, and code directly in-browser with non-binary text detection and a full-height editor
- **Compress** — select multiple files/folders and archive them as `.zip`, `.tar.gz`, `.tar.bz2`, or `.tar.xz` (with built-in Python `zipfile` fallback if `zip` CLI is missing)
- **Extract** — decompress any archive (`.zip`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar`, `.gz`, `.bz2`, `.xz`) in one click
- Path traversal and forbidden directory protection (`/proc`, `/sys`, `/dev`, etc.)

### 🛡️ Firewall (CSF)
- Start, Stop, and Restart ConfigServer Security & Firewall (CSF)
- Allow/Deny IP addresses with a single click
- View and manage temporary allow/deny entries
- Edit the raw `csf.allow`, `csf.deny`, `csf.ignore`, and `csf.conf` files in-browser
- Live port overview

### 🔒 ModSecurity (WAF)
- **One-click installer** — installs `libapache2-mod-security2` + OWASP Core Rule Set directly from the panel with a live progress bar
- Switch between **On / Detection-Only / Off** rule engine modes globally
- Toggle ModSecurity per-domain
- Activate rule profiles (OWASP CRS, Comodo WAF, Custom Rules)
- Edit main config, custom rules, and disabled rules list in-browser
- Live audit log viewer with domain filtering

### 🌟 WordPress Manager
- Auto-install WordPress on any configured domain with an optional sub-path
- Live streaming **progress bar** during installation
- Creates a secure, isolated MySQL database and user — credentials stored **only** in `wp-config.php`
- Detect existing and partial/broken WordPress installations
- One-click **Uninstall** — drops the WordPress database/user and removes all WordPress-specific files

### 🚀 Next.js & Node.js Manager
- **Node.js Process Manager** — Full graphical interface for **PM2**
- **Live Monitoring** — Real-time CPU, Memory, and Uptime tracking for background Node.js applications
- **Lifecycle Controls** — Start, Stop, Restart, and Delete processes with one click
- **Integrated Log Viewer** — View stdout/stderr logs in a beautiful modal for instant debugging
- **One-Click Startup** — Quickly launch Next.js apps on custom ports with automatic persistence
- **NVM Awareness** — Automatically detects and supports Node.js versions installed via NVM

### 🐳 Docker Manager
- **Container Controls** — List, start, stop, restart, and remove Docker containers directly from the UI
- **Run New Containers** — Easily launch new containers with custom images, names, port mappings, and environment variables
- **Domain Proxying** — Instantly map domain names to internal Docker container ports via automated Nginx/Apache reverse proxy configs
- **Automated Document Roots** — Automatically provisions a document root (`/var/www/{domain}`) when creating a Docker domain proxy for storing configuration files
- **Docker Compose Integration** — Upload a `docker-compose.yml` to the document root and trigger a background build & run (`docker compose up -d --build`) directly from the panel with one click
- **Logs Tracking** — Background compose builds pipe their output seamlessly to `/var/log/docker_compose_{domain}.log`

### 🔄 Git CI/CD & Auto-Deploy (Vercel-like)
- **Push-to-Deploy Webhooks** — Automatic deployments triggered by Git pushes from GitHub, GitLab, and custom Git providers
- **Multi-Stack Support** — Auto-builds and reloads Next.js apps (via PM2), Docker containers (via Docker Compose), and traditional PHP/HTML domains
- **Public & Private Repositories** — Built-in automated ed25519 SSH Deploy Key generation with 1-click copy for GitHub/GitLab, plus Personal Access Token (PAT) authentication for HTTPS
- **Cryptographic Verification** — HMAC-SHA256 signature verification (`X-Hub-Signature-256`, `X-Gitlab-Token`) and branch filtering
- **Live Build Logs** — Stream real-time deployment logs in a sleek dark terminal modal with 2s polling
- **1-Click Manual Deploy** — Inline "Git Pull / Redeploy" buttons across Domains, Next.js, and Docker pages
- **Post-Deploy Automation** — Execute custom commands (e.g. `composer install`, `php artisan migrate`, `php artisan optimize`) automatically after code pulls
- 📖 **Comprehensive Guide** — See [GIT-CICD.md](GIT-CICD.md) for full setup guides, SSH deploy keys, webhooks, and framework examples (Next.js, Docker, Laravel).


### 🌐 Domain & SSL Manager
- **Smart SSL Generation** — Automatically detects which webserver (Apache/Nginx) is serving port 80 to choose the correct Certbot plugin
- **DNS Verification** — Automatically verifies DNS resolution for the `www` subdomain before including it in the SSL request, preventing validation failures
- **Snap Certbot** — Uses the official, more robust Snap-based Certbot installation method
- **Domain-Specific Logs** — Enhanced per-domain log viewer with live tailing and fallback support
- **Reverse Proxy** — Automatically generate Nginx/Apache reverse proxy configurations for Next.js applications
- **Inline Editor** — Advanced configuration editor with built-in SSL generation support

### 📊 Web Traffic Analytics (GoAccess)
- **Real-time Monitoring** — Integrated GoAccess engine for live parsing of Nginx and Apache access logs
- **Traffic Overview** — Per-domain hits, unique visitors, and bandwidth usage statistics
- **Deep-Dive Reports** — One-click generation of full interactive HTML reports for every domain
- **Automated Log Mapping** — Automatically detects log locations for proxy domains and Next.js applications

### 💻 Web-based Terminal
- Fully interactive root shell directly in the browser (via xterm.js)
- Real-time bi-directional communication over WebSockets (flask-sock)
- **Slick Modern UI** — Custom minimalist scrollbars and improved terminal container styling
- Automatic terminal resizing and window management
- Run interactive console tools like `nano`, `htop`, or `top` natively

### 🕒 Cron Job Manager
- View, add, and delete system scheduled tasks directly from the UI
- Beginner-friendly dropdown scheduler (Minute, Hour, Day, Month, Weekday)
- **1-Click Let's Encrypt auto-renewal setup**
- Safely parses and preserves existing cron comments and advanced macros

### 💾 Backup & Restore Manager
- **Separate Backup Scope Toggles** — independently enable or disable **MySQL / MariaDB database backups** and **Website files (`/var/www`) backups**
- **Predefined Schedule Presets** — safe dropdown intervals (hourly, 2h/3h/6h/12h, daily, weekly, monthly, or disabled) or trigger manual backups instantly
- **Persistent Config Storage** — stores settings outside the Git repo (`/var/lib/lite-cpanel/backup_config.json`) so panel updates never reset backup settings
- **Local & Remote Storage** — save locally with retention rules, or upload to **FTP / FTPS / SFTP** and **S3-compatible storage** (DigitalOcean Spaces, AWS S3, etc.) with custom remote path prefix and S3 retention cleanup
- **4-Tab Restore & Log Viewer** — restore databases and `/var/www` domain folders in the background from **Local**, **FTP/SFTP**, **S3**, or **uploaded archives** (`.sql`, `.sql.gz`, `.tar.gz`), with live status polling and an in-panel backup/restore log modal

### 🌐 Multi-Server / Cluster Management
- Monitor and manage multiple `Lite-cPanel` servers over SSH from one control plane with Fernet-encrypted SSH passwords/keys (or shared Ed25519 key)
- Live remote telemetry: OS, uptime, load average, RAM/disk bars, services, website/database counts, and live **APT update & reboot-required** status
- **Remote APT Updates** modal to run `apt update`, view upgradable/security packages, and install all updates remotely
- **Edit Node Details** (switch IP to hostname, update ports, tags, and auth while preserving existing encrypted secrets) and **Reboot Server** actions
- Automatic **HTTPS** remote panel links for hostnames and **HTTP** links for IPv4/IPv6 addresses

### ☁️ Object Storage / S3 Buckets & File Manager
- Connect multiple **AWS S3**, **DigitalOcean Spaces**, **Cloudflare R2**, **Wasabi**, **Backblaze B2**, **MinIO**, or custom S3-compatible profiles with Fernet-encrypted credentials in Cluster Manager
- Full in-panel **S3 File Manager** (`/cluster/s3/<storage_id>`) with bucket switching/creation, breadcrumb navigation, search, pagination, multi-file upload, folder creation, inline text editor, streamed downloads, time-limited **Presigned URLs**, rename/move/copy, `private`/`public-read` ACL switching, bulk & recursive folder deletion, and safe `/var/www` / `/backup` server sync

### 🚚 Server-to-Server Migration Tool
- **Direct SSH Transfer** (`rsync` with `tar`-over-SSH fallback) and portable `.tar.gz` **Migration Bundle** export & import with manifest preview
- Transfers websites (`/var/www/<domain>` with optional `node_modules`/`.next/cache` exclusion), Nginx/Apache vhosts (with IP rewriting and automatic PHP-FPM socket remapping), Let's Encrypt SSL certificates, MySQL databases & users/grants, MongoDB databases, Pure-FTPd accounts, root cron jobs, Git CI/CD repos & deploy keys, CSF Firewall lists, and backup config
- Safe `skip`/`overwrite` conflict handling, path traversal validation, and automatic `nginx -t` / `apache2ctl configtest` verification before reload

### 📦 OS Updates, Reboot & Password Management
- In-panel **APT Updates** manager with live streaming `apt update` and `apt upgrade` (all, security, or selected packages), package classification, automatic PHP-FPM reload after PHP upgrades, and scheduled auto-updates with notifications
- **Reboot-required** detection with confirmation-gated server reboot modal
- Change Linux system user passwords from the header modal or dedicated `/account/password` page with current-password verification

### 🎨 Modern UI & Dark/Light Mode
- Collapsible grouped sidebar navigation with quick menu search (`/`), explicit header **Logout** button, refreshed login page, and persistent **Light / Dark mode** toggle

### 🔄 Panel Updater
- Built-in updater to seamlessly pull the latest features and bug fixes via Git directly from the UI

### ⚙️ Settings
- Edit core system configuration files (Apache, Nginx, MariaDB, PHP, FTP) directly in-browser with auto-reload on save
- **System Log Viewer** — tabbed viewer for Apache Error/Access, Nginx Error/Access, Syslog, and MySQL Error logs with auto-scroll and one-click refresh

### 🔐 Security
- **System-user authentication** — PAM-based login using the server's existing Linux user accounts
- **Jailed SFTP (Chroot)** — Secure file transfer isolation for virtual users, preventing access to the root filesystem
- **Private Group Isolation** — Each user operates in a private group, ensuring total data privacy between accounts while maintaining web server compatibility
- **Automatic Security Hardening** — Global protection for `.env` and sensitive dotfiles, plus automatic disabling of directory indexing (Autoindex) across Nginx and Apache
- **Framework Optimization** — Automated permission management (770/660) specifically tuned for Laravel, WordPress, and other modern PHP applications
- **CSRF Protection** on all forms (Flask-WTF)
- **Session-based login** with configurable secret key
- **phpMyAdmin SSO** via secure time-limited token files
- **Credential-free panel** — database passwords for web apps are managed securely, never stored in plaintext shared files
- **File Manager path boundary enforcement** — all operations validated against forbidden system paths

---

## Supported Operating Systems

| OS | Version | Status |
|---|---|---|
| **Ubuntu** | 20.04 LTS (Focal) | ✅ Fully Supported |
| **Ubuntu** | 22.04 LTS (Jammy) | ✅ Fully Supported |
| **Ubuntu** | 24.04 LTS (Noble) | ✅ Fully Supported |
| **Debian** | 11 (Bullseye) | ⚠️ Mostly Compatible |
| **Debian** | 12 (Bookworm) | ⚠️ Mostly Compatible |
| Other Linux | Any | ❌ Not Tested |

> **Note:** The automated stack installer (`install.sh`) is written specifically for Ubuntu/Debian `apt`-based systems. The panel itself (Flask app) will run on any Linux distribution with Python 3.10+ (tested on Python 3.10 through 3.13+).

---

## Stack Options

The automated installer supports three web stack configurations:

| Stack | Web Server | PHP | Use Case |
|---|---|---|---|
| **LAMP** | Apache 2 | `mod_php` | Classic shared hosting setup |
| **LEMP** | Nginx | PHP-FPM | High-performance modern sites |
| **Hybrid** | Nginx (port 80) + Apache (port 8080) | PHP-FPM | Best of both — Nginx as proxy, Apache for `.htaccess` compatibility |

All stacks include **MariaDB**, **phpMyAdmin**, and optional **MongoDB**.

---

## Installation

### Requirements
- Ubuntu 20.04+ or Debian 11+
- Root or `sudo` access
- Internet connection
- Git

### Step 1 — Clone the repository

```bash
git clone https://github.com/litecpanel/Lite-cPanel.git
cd Lite-cPanel
```

### Step 2 — Run the stack installer

```bash
sudo bash install.sh
```

The installer will:
1. Prompt you to choose your preferred web stack (LAMP / LEMP / Hybrid)
2. Install all required packages non-interactively
3. Configure Apache and/or Nginx with a default virtual host
4. Set up MariaDB with a secure root password
5. Install phpMyAdmin with auto-generated credentials
6. Deploy and start the Lite cPanel panel as a system service on port **2083**

### Step 3 — Access the panel

Open your browser and navigate to:

```
http://<your-server-ip>:2083
```

Log in with any **Linux system user** account on that server (e.g. your SSH username/password).

---

## Manual Panel Setup (without the stack installer)

If you already have a web stack and just want the panel:

```bash
cd cpanel
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Set a persistent secret key (recommended)
echo "FLASK_SECRET_KEY=$(openssl rand -hex 32)" > app/.env

# Run with Gunicorn (production)
gunicorn --worker-class gthread --threads 10 --timeout 3600 --workers 3 --bind 0.0.0.0:2083 app.cpanel:app

# Or for development only
python3 app/cpanel.py
```

---

## Project Structure

```
Lite-cPanel/
├── install.sh                  # Main orchestrator installer
├── scripts/
│   └── lamp-installer.sh      # Core LAMP/LEMP/Hybrid stack installer
├── cpanel/
│   ├── requirements.txt
│   └── app/
│       ├── cpanel.py           # Flask application & routing
│       ├── auth.py             # PAM authentication
│       ├── backup_mgr.py       # Automated Backup & Restore Manager (Local, FTP/FTPS/SFTP, S3)
│       ├── cicd_mgr.py         # Git CI/CD webhooks, SSH deploy keys & build pipelines
│       ├── cluster_mgr.py      # Multi-server Cluster Manager (SSH, APT, reboot, panel URLs)
│       ├── cron_mgr.py         # Cron job scheduling
│       ├── database_mgr.py     # MySQL management
│       ├── docker_mgr.py       # Docker & Docker Compose container management
│       ├── domains_mgr.py      # Virtual host management
│       ├── filemanager_mgr.py  # File Manager (browse, edit, copy/move, upload, compress, extract)
│       ├── ftp_mgr.py          # Pure-FTPd user management
│       ├── migration_mgr.py    # Server-to-Server Migration (SSH rsync & portable bundles)
│       ├── modsec_mgr.py       # ModSecurity management & installer
│       ├── mongodb_mgr.py      # MongoDB & Mongo Express management
│       ├── nextjs_mgr.py       # Next.js Apps Manager (PM2 + proxy)
│       ├── os_updates_mgr.py   # OS APT updates, reboot detection & auto-update scheduler
│       ├── redis_mgr.py        # Redis & Redis Commander management
│       ├── run_backup.py       # Automated backup execution script
│       ├── run_os_autoupdate.py # Scheduled OS auto-update runner
│       ├── s3_mgr.py           # S3 / Spaces / R2 / MinIO bucket & object manager
│       ├── security_mgr.py     # CSF Firewall management
│       ├── settings_mgr.py     # Config editor & log viewer
│       ├── terminal_mgr.py     # Web-based root terminal via WebSockets
│       ├── updater_mgr.py      # Git-based automated panel updater
│       ├── wordpress_mgr.py    # WordPress installer & manager
│       ├── static/
│       │   ├── logo.png        # Lite cPanel logo
│       │   └── favicon.png     # Browser favicon
│       └── templates/          # Jinja2 HTML templates
│           ├── account_password.html
│           ├── backups.html
│           ├── base.html
│           ├── cicd.html
│           ├── cluster.html
│           ├── cluster_s3.html
│           ├── cron.html
│           ├── dashboard.html
│           ├── databases.html
│           ├── docker.html
│           ├── domains.html
│           ├── filemanager.html
│           ├── firewall.html
│           ├── ftp.html
│           ├── login.html
│           ├── migration.html
│           ├── modsecurity.html
│           ├── mongodb.html
│           ├── nextjs.html
│           ├── server_updates.html
│           ├── settings.html
│           ├── terminal.html
│           └── wordpress.html
├── screenshot.png
└── README.md
```

---

## Contributing

Contributions are welcome! This project is fully open-source under the GPL-3.0 License.

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m "feat: add my feature"`
4. Push to your branch: `git push origin feature/my-feature`
5. Open a Pull Request

Please follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

---

## Roadmap

- [ ] Email server management (Postfix/Dovecot)
- [x] Automated backups (scheduled tar/mysqldump with remote upload)
- [ ] Multi-user support with role-based access control
- [x] Let's Encrypt auto-renewal via cron
- [x] Docker containerization support
- [x] Web-based terminal (xterm.js integration)
- [x] MongoDB & Mongo Express management
- [x] File Manager with compress/extract support

---

## License

This project is licensed under the **GNU General Public License v3.0**.  
See the [LICENSE](LICENSE) file for full details.

---

## Author

**Tyson**  
📧 tyson.granger181@gmail.com  
🐙 [github.com/tysonchamp](https://github.com/tysonchamp)
