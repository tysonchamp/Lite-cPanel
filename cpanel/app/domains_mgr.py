import os
import re
import logging
import subprocess


def _strip_comments(content):
    """Removes # comment text from Nginx/Apache config content for directive checks."""
    return "\n".join(line.split('#', 1)[0] for line in content.splitlines())


def is_vhost_ssl_configured(domain, config_paths=None):
    """
    Returns True only when BOTH an active webserver vhost for `domain` is configured
    to serve HTTPS on port 443 AND the referenced SSL certificate file exists.
    Prevents leftover certificates in /etc/letsencrypt/live/ from falsely marking a
    newly created HTTP-only virtual host as secured.
    """
    config_paths = config_paths or {}

    # 1. Inspect Nginx vhost config
    nginx_path = config_paths.get('Nginx') or f'/etc/nginx/sites-available/{domain}'
    if os.path.exists(nginx_path):
        try:
            with open(nginx_path, 'r') as f:
                raw = _strip_comments(f.read())
            has_443 = bool(re.search(r'\blisten\s+(?:\[::\]:|\*:)?443\b', raw))
            cert_match = re.search(r'\bssl_certificate\s+([^;\s]+)\s*;', raw)
            if has_443 and cert_match:
                cert_file = cert_match.group(1).strip('"\'')
                if os.path.exists(cert_file):
                    return True
        except Exception:
            pass

    # 2. Inspect Apache vhost configs ({domain}-le-ssl.conf or {domain}.conf)
    apache_candidates = []
    ssl_conf = f'/etc/apache2/sites-available/{domain}-le-ssl.conf'
    if os.path.exists(ssl_conf):
        apache_candidates.append(ssl_conf)

    apache_main = config_paths.get('Apache') or f'/etc/apache2/sites-available/{domain}.conf'
    if os.path.exists(apache_main):
        apache_candidates.append(apache_main)

    for conf_path in apache_candidates:
        try:
            with open(conf_path, 'r') as f:
                raw = _strip_comments(f.read())
            has_443 = bool(re.search(r'<VirtualHost\s+[^>]*:443\b', raw, re.I))
            cert_match = re.search(r'\bSSLCertificateFile\s+([^\s]+)', raw, re.I)
            if has_443 and cert_match:
                cert_file = cert_match.group(1).strip('"\'')
                if os.path.exists(cert_file):
                    return True
        except Exception:
            pass

    return False


def toggle_apache_ssl_vhost(domain, enable):
    """Enables or disables Certbot's Apache SSL virtual host if it exists."""
    ssl_conf = f'/etc/apache2/sites-available/{domain}-le-ssl.conf'
    if os.path.exists(ssl_conf):
        cmd = ['a2ensite', f"{domain}-le-ssl.conf"] if enable else ['a2dissite', f"{domain}-le-ssl.conf"]
        subprocess.run(cmd, check=False, capture_output=True)


def cleanup_apache_ssl_vhost(domain):
    """Disables and removes Certbot's Apache SSL virtual host if it exists."""
    ssl_avail = f'/etc/apache2/sites-available/{domain}-le-ssl.conf'
    ssl_enabled = f'/etc/apache2/sites-enabled/{domain}-le-ssl.conf'
    removed = False
    if os.path.lexists(ssl_enabled):
        subprocess.run(['a2dissite', f"{domain}-le-ssl.conf"], check=False, capture_output=True)
        if os.path.lexists(ssl_enabled):
            try:
                os.remove(ssl_enabled)
            except Exception:
                pass
        removed = True
    if os.path.exists(ssl_avail):
        try:
            os.remove(ssl_avail)
            removed = True
        except Exception:
            pass
    return removed


def generate_domain_ssl(domain, servers=''):
    """
    Generates or re-installs a Let's Encrypt SSL certificate for `domain` on the
    webserver serving port 80, preserving existing valid certs without rate-limit waste.
    """
    from security_mgr import check_dns_resolution

    detected = get_port80_webserver(domain)
    if detected == 'nginx':
        plugin = '--nginx'
    elif detected == 'apache':
        plugin = '--apache'
    else:
        plugin = '--nginx' if 'Nginx' in servers and 'Apache' not in servers else '--apache'

    logging.info(f"Generating SSL for {domain} using {plugin} (detected: {detected})")

    domain_args = ['-d', domain]
    if check_dns_resolution(f"www.{domain}"):
        domain_args.extend(['-d', f'www.{domain}'])
    else:
        logging.info(f"Skipping www.{domain} as it does not resolve in DNS.")

    cmd = [
        'certbot', plugin
    ] + domain_args + [
        '--non-interactive',
        '--keep-until-expiring',
        '--reinstall',
        '--expand',
        '--agree-tos',
        '-m', f'admin@{domain}'
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        return True, f"SSL Certificate generated successfully for {domain}!"

    # Fallback: if a valid cert already exists on disk (e.g. previously issued for
    # another domain list/subset such as Docker Proxy), install it into the new vhost.
    cert_path = f'/etc/letsencrypt/live/{domain}/fullchain.pem'
    if os.path.exists(cert_path):
        install_cmd = [
            'certbot', 'install', plugin,
            '--cert-name', domain,
            '--non-interactive'
        ]
        install_res = subprocess.run(install_cmd, capture_output=True, text=True)
        if install_res.returncode == 0:
            return True, f"Existing SSL Certificate installed successfully for {domain}!"

    err = (result.stderr or result.stdout or '').strip()
    return False, f"SSL Generation failed: {err}"


def get_virtual_hosts(include_docker_domains=False):
    """
    Returns a list of dictionaries with virtual host information, grouped by domain.
    Checks both Nginx and Apache directories.

    Args:
        include_docker_domains: When True, domains marked with # DOCKER_APP are
                                included in the result (useful for directory selects
                                like FTP where container web roots are needed).
                                Next.js app domains (# NEXTJS_APP) are always filtered
                                out of such selects.
                                When False (default), both # DOCKER_APP and # NEXTJS_APP
                                domains are removed so they don't appear on the generic
                                Domains management page.
    """
    grouped_vhosts = {}

    nginx_dir = '/etc/nginx/sites-available'
    if os.path.exists(nginx_dir):
        for f in os.listdir(nginx_dir):
            if f not in ['default', 'default-modsecurity.conf']:
                enabled = os.path.exists(f'/etc/nginx/sites-enabled/{f}')
                domain = f
                if domain not in grouped_vhosts:
                    grouped_vhosts[domain] = {
                        'domain': domain, 
                        'servers': [], 
                        'enabled': enabled, 
                        'config_paths': {}, 
                        'has_ssl': False
                    }
                grouped_vhosts[domain]['servers'].append('Nginx')
                grouped_vhosts[domain]['config_paths']['Nginx'] = os.path.join(nginx_dir, f)
                grouped_vhosts[domain]['enabled'] = grouped_vhosts[domain]['enabled'] or enabled

    # Check Apache
    apache_dir = '/etc/apache2/sites-available'
    if os.path.exists(apache_dir):
        for f in os.listdir(apache_dir):
            if f.endswith('-le-ssl.conf') or not f.endswith('.conf'):
                continue
            if f not in ['000-default.conf', 'default-ssl.conf', 'default-modsecurity.conf']:
                domain = f[:-5]
                enabled = os.path.exists(f'/etc/apache2/sites-enabled/{f}')
                if domain not in grouped_vhosts:
                    grouped_vhosts[domain] = {
                        'domain': domain, 
                        'servers': [], 
                        'enabled': enabled, 
                        'config_paths': {}, 
                        'has_ssl': False
                    }
                grouped_vhosts[domain]['servers'].append('Apache')
                grouped_vhosts[domain]['config_paths']['Apache'] = os.path.join(apache_dir, f)
                grouped_vhosts[domain]['enabled'] = grouped_vhosts[domain]['enabled'] or enabled

    # Check SSL against actual active webserver config (not just leftover cert files)
    for domain, data in grouped_vhosts.items():
        data['has_ssl'] = is_vhost_ssl_configured(domain, data.get('config_paths'))

    # Next.js / Docker App Filtering
    # Always filter out Next.js app domains from any non-Domains-page context.
    # Docker app domains are only shown when include_docker_domains=True (e.g. FTP
    # directory select needs the container web root paths).
    domains_to_remove = []
    for domain, data in grouped_vhosts.items():
        for server, path in data['config_paths'].items():
            try:
                with open(path, 'r') as f:
                    content = f.read()
                    is_nextjs = '# NEXTJS_APP' in content
                    is_docker = '# DOCKER_APP' in content
                    # Remove if it's a Next.js app, OR if it's a Docker app but
                    # the caller hasn't asked for Docker domains.
                    if is_nextjs or (is_docker and not include_docker_domains):
                        domains_to_remove.append(domain)
                        break
            except Exception:
                pass

    for domain in domains_to_remove:
        del grouped_vhosts[domain]

    return list(grouped_vhosts.values())

def add_virtual_host(domain):
    """
    Calls the existing vhost-manager.sh script to create a new virtual host.
    """
    # Try to find the script in the scripts directory
    script_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'scripts', 'web-stack-installer.sh')

    if os.path.exists(script_path):
        try:
            # Provide an explicit environment with guaranteed standard PATH to prevent 'command not found' errors
            env = os.environ.copy()
            env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" + env.get("PATH", "")
            
            # We assume it's run as root, so we just execute it directly
            result = subprocess.run(['/bin/bash', script_path, domain],
                                  capture_output=True, text=True, check=True, env=env)
            return True, "Virtual host created successfully."
        except subprocess.CalledProcessError as e:
            err_msg = e.stderr.strip() if e.stderr else e.stdout.strip()
            return False, f"Error creating virtual host: {err_msg}"
    else:
        # Fallback if the script isn't found
        return False, "vhost-manager.sh script not found."

def toggle_virtual_host(domain, enable):
    """
    Enables or disables a virtual host across all installed web servers.
    """
    successes = []
    errors = []

    # Check Nginx
    nginx_avail = f'/etc/nginx/sites-available/{domain}'
    if os.path.exists(nginx_avail):
        try:
            enabled_link = f'/etc/nginx/sites-enabled/{domain}'
            if enable and not os.path.exists(enabled_link):
                os.symlink(nginx_avail, enabled_link)
            elif not enable and os.path.exists(enabled_link):
                os.remove(enabled_link)
            subprocess.run(['systemctl', 'reload', 'nginx'], check=True)
            successes.append("Nginx")
        except Exception as e:
            errors.append(f"Nginx: {str(e)}")

    # Check Apache
    apache_avail = f'/etc/apache2/sites-available/{domain}.conf'
    if os.path.exists(apache_avail):
        try:
            cmd = ['a2ensite', f"{domain}.conf"] if enable else ['a2dissite', f"{domain}.conf"]
            subprocess.run(cmd, check=True, capture_output=True)
            toggle_apache_ssl_vhost(domain, enable)
            subprocess.run(['systemctl', 'reload', 'apache2'], check=True)
            successes.append("Apache")
        except Exception as e:
            errors.append(f"Apache: {str(e)}")

    if errors:
        return False, f"Errors: {', '.join(errors)}"
    elif successes:
        return True, f"Domain {domain} {'enabled' if enable else 'disabled'} successfully on: {', '.join(successes)}."
    else:
        return False, "Configuration not found for any web server."

def delete_virtual_host(domain):
    """
    Deletes the virtual host configuration files, disables it, and removes the document root.
    """
    import shutil
    successes = []
    errors = []

    # Nginx
    nginx_avail = f'/etc/nginx/sites-available/{domain}'
    nginx_enabled = f'/etc/nginx/sites-enabled/{domain}'
    if os.path.lexists(nginx_enabled):
        try:
            os.remove(nginx_enabled)
        except Exception as e:
            errors.append(f"Nginx disable: {str(e)}")
    if os.path.exists(nginx_avail):
        try:
            os.remove(nginx_avail)
            successes.append("Nginx config removed")
        except Exception as e:
            errors.append(f"Nginx config remove: {str(e)}")

    # Apache
    apache_avail = f'/etc/apache2/sites-available/{domain}.conf'
    apache_enabled = f'/etc/apache2/sites-enabled/{domain}.conf'
    if os.path.lexists(apache_enabled):
        try:
            subprocess.run(['a2dissite', f"{domain}.conf"], check=False, capture_output=True)
        except Exception as e:
            errors.append(f"Apache disable: {str(e)}")
    if os.path.exists(apache_avail):
        try:
            os.remove(apache_avail)
            successes.append("Apache config removed")
        except Exception as e:
            errors.append(f"Apache config remove: {str(e)}")

    if cleanup_apache_ssl_vhost(domain):
        successes.append("Apache SSL config removed")

    # Reload services if any configs were removed
    if successes:
        subprocess.run(['systemctl', 'reload', 'nginx'], check=False)
        subprocess.run(['systemctl', 'reload', 'apache2'], check=False)

    # Remove Document Root
    doc_root = f'/var/www/{domain}'
    if os.path.exists(doc_root):
        try:
            shutil.rmtree(doc_root)
            successes.append("Document root removed")
        except Exception as e:
            errors.append(f"Doc root remove: {str(e)}")

    if errors:
        return False, f"Deleted with errors: {', '.join(errors)}"
    elif successes:
        return True, f"Domain {domain} deleted successfully."
    else:
        return False, "Configuration not found to delete."


def get_port80_webserver(domain):
    """
    Checks the configuration files for a domain to see which webserver is serving port 80.
    Returns 'nginx', 'apache', or None.
    """
    # Check Nginx first (usually the frontend in hybrid stacks)
    nginx_conf = f'/etc/nginx/sites-available/{domain}'
    if os.path.exists(nginx_conf):
        try:
            with open(nginx_conf, 'r') as f:
                content = f.read()
                # Look for listen 80 or listen [::]:80
                if 'listen 80' in content or 'listen [::]:80' in content:
                    return 'nginx'
        except Exception:
            pass

    # Check Apache
    apache_conf = f'/etc/apache2/sites-available/{domain}.conf'
    if os.path.exists(apache_conf):
        try:
            with open(apache_conf, 'r') as f:
                content = f.read()
                # Look for <VirtualHost *:80>
                if '<VirtualHost *:80>' in content or '<VirtualHost _default_:80>' in content:
                    return 'apache'
        except Exception:
            pass

    return None
