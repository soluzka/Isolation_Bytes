"""Generate a hard-to-crack admin username and secure password hash.

Supports bcrypt (preferred) and PBKDF2-HMAC-SHA256.
Can print the lines, write the local .env, and push the same change to a
running Isolation Bytes website.

Plaintext ADMIN_PASSWORD is never added or removed automatically. If the
.env already has an ADMIN_PASSWORD line, it is updated to the new password.

Usage:
    python tools/make_admin_hash.py
    python tools/make_admin_hash.py --username my_custom_admin --password my_secret_pass
    python tools/make_admin_hash.py --generate-username --generate-password
    python tools/make_admin_hash.py --username NAME --password PASS --write-env
    python tools/make_admin_hash.py --username NAME --password PASS --write-env \
        --server https://origin.isolation-bytes.com

The built EXE (make_admin_hash.exe) asks for the same values when double-clicked.
"""
import argparse
import getpass
import hashlib
import json
import os
import secrets
import string
import sys
import urllib.error
import urllib.request
from pathlib import Path

try:
    import bcrypt
except ImportError:
    bcrypt = None


def generate_secure_username(prefix='soluzka_adm_', length=12):
    chars = string.ascii_lowercase + string.digits
    token = ''.join(secrets.choice(chars) for _ in range(length))
    return f"{prefix}{token}"


def generate_secure_password(length=24):
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pwd = ''.join(secrets.choice(chars) for _ in range(length))
        if (any(c.islower() for c in pwd)
                and any(c.isupper() for c in pwd)
                and any(c.isdigit() for c in pwd)
                and any(c in "!@#$%^&*()-_=+" for c in pwd)):
            return pwd


def hash_password(password: str) -> str:
    if bcrypt:
        salt = bcrypt.gensalt(rounds=12)
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
    else:
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000).hex()
        return f"pbkdf2:sha256:100000${salt}${h}"


def find_env_file():
    """Find the project .env near the current folder or the EXE."""
    roots = [Path.cwd()]
    if getattr(sys, 'frozen', False):
        roots.append(Path(sys.executable).resolve().parent)
    else:
        roots.append(Path(__file__).resolve().parent)
    seen = set()
    for root in roots:
        cur = root
        for _ in range(4):
            cand = cur / '.env'
            if cand not in seen and cand.is_file():
                seen.add(cand)
                try:
                    text = cand.read_text(encoding='utf-8', errors='ignore')
                except OSError:
                    text = ''
                if 'ADMIN_USERNAME' in text or 'CLOUD_ADMIN_USERNAME' in text:
                    return cand
            if cur.parent == cur:
                break
            cur = cur.parent
    return None


def update_env_file(path, username, pw_hash, password=None):
    """Update admin lines in .env.

    Plaintext ADMIN_PASSWORD is never added or removed automatically. If the
    line already exists and a new password is supplied, it is updated.
    Returns (ok, plain_state) where plain_state is 'updated', 'unchanged', or 'absent'.
    """
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except OSError as exc:
        print(f"[ERROR] Could not read {path}: {exc}")
        return False, None
    updates = {
        'ADMIN_USERNAME': username,
        'ADMIN_PASSWORD_HASH': pw_hash,
        'CLOUD_ADMIN_USERNAME': username,
        'CLOUD_ADMIN_PASSWORD_HASH': pw_hash,
    }
    out = []
    found = set()
    plain_state = 'absent'
    for line in lines:
        stripped = line.strip()
        if '=' in stripped and not stripped.startswith('#'):
            key = stripped.split('=', 1)[0].strip()
            if key == 'ADMIN_PASSWORD':
                if password:
                    out.append(f"ADMIN_PASSWORD={password}")
                    plain_state = 'updated'
                else:
                    out.append(line)
                    plain_state = 'unchanged'
                continue
            if key in updates:
                out.append(f"{key}={updates[key]}")
                found.add(key)
                continue
        out.append(line)
    for key, val in updates.items():
        if key not in found:
            out.append(f"{key}={val}")
    try:
        path.write_text('\n'.join(out) + '\n', encoding='utf-8')
        return True, plain_state
    except OSError as exc:
        print(f"[ERROR] Could not write {path}: {exc}")
        return False, None


def read_env_value(path, key):
    try:
        for line in path.read_text(encoding='utf-8', errors='ignore').splitlines():
            k, _, v = line.strip().partition('=')
            if k.strip() == key:
                return v.strip().strip('"').strip("'")
    except OSError:
        pass
    return ''


def push_admin_credentials(server, api_key, username, pw_hash, password=None):
    """Send the new admin username, hash, and optional plaintext password to a server."""
    url = server.strip().rstrip('/')
    if not url:
        return False, 'empty server URL'
    if not url.lower().startswith(('http://', 'https://')):
        url = 'https://' + url
    target = url + '/api/admin-credentials'
    payload = {'username': username, 'password_hash': pw_hash}
    if password:
        payload['password'] = password
    body = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(target, data=body, method='POST', headers={
        'Content-Type': 'application/json',
        'X-Api-Key': api_key,
        # Cloudflare blocks the default Python-urllib user agent (error 1010).
        'User-Agent': 'IsolationBytes-AdminHash/1.0',
    })
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read().decode('utf-8', errors='ignore')
            data = json.loads(raw or '{}')
            if resp.status == 200 and data.get('ok'):
                return True, data
            return False, data.get('error') or ('HTTP %s' % resp.status)
    except urllib.error.HTTPError as exc:
        try:
            data = json.loads(exc.read().decode('utf-8', errors='ignore') or '{}')
            return False, data.get('error') or ('HTTP %s' % exc.code)
        except Exception:
            return False, 'HTTP %s' % exc.code
    except Exception as exc:
        return False, str(exc)


def main():
    parser = argparse.ArgumentParser(description="Generate admin username and password hash.")
    parser.add_argument("--username", "-u", default="", help="Custom username (optional).")
    parser.add_argument("--password", "-p", default="", help="Password to hash (optional).")
    parser.add_argument("--generate-username", action="store_true", help="Generate a hard-to-guess username.")
    parser.add_argument("--generate-password", action="store_true", help="Generate a strong 24-character password.")
    parser.add_argument("--write-env", action="store_true", help="Save the new admin username and hash to .env.")
    parser.add_argument("--server", default="", help="Website URL to update remotely (e.g. https://origin.isolation-bytes.com).")
    parser.add_argument("--api-key", default="", help="Cloud API key for --server (default: CLOUD_API_KEY from local .env).")
    args = parser.parse_args()

    frozen = bool(getattr(sys, 'frozen', False))
    interactive = False
    username = args.username.strip()
    password = args.password

    if frozen and not (username or password or args.generate_username or args.generate_password):
        interactive = True
        print("Isolation Bytes - Admin Hash Generator")
        print("-" * 60)
        try:
            entered = input("Admin username (blank = generate one): ").strip()
            if entered:
                username = entered
            prompt = "Admin password (blank = generate a strong one): "
            if sys.stdin and sys.stdin.isatty():
                entered_pw = getpass.getpass(prompt)
            else:
                entered_pw = input(prompt)
            if entered_pw:
                password = entered_pw
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")
            return

    if not username or args.generate_username:
        username = generate_secure_username()

    if not password or args.generate_password:
        password = generate_secure_password()
        print(f"\n[+] Generated Secure Password: {password}")
        print("    (Save this in a safe password manager!)\n")

    pw_hash = hash_password(password)

    print("=" * 60)
    print("ADMIN CREDENTIALS & HASH CONFIGURATION")
    print("=" * 60)
    print(f"Username:      {username}")
    print(f"Password Hash: {pw_hash}")
    print("-" * 60)
    print("Add to cloud/.env (or .env.server):")
    print(f"CLOUD_ADMIN_USERNAME={username}")
    print(f"CLOUD_ADMIN_PASSWORD_HASH={pw_hash}")
    print("-" * 60)
    print("Add to .env (for local dashboard):")
    print(f"ADMIN_USERNAME={username}")
    print(f"ADMIN_PASSWORD_HASH={pw_hash}")
    print("=" * 60)

    def plain_note(state):
        if state == 'updated':
            return "Plaintext ADMIN_PASSWORD was updated to the new password."
        if state == 'unchanged':
            return "Plaintext ADMIN_PASSWORD was left unchanged."
        if state == 'absent':
            return "No plaintext ADMIN_PASSWORD line in .env; none was added."
        return ""

    auto_local = bool(args.write_env or args.server)
    env_path = find_env_file() if (auto_local or interactive) else None
    if auto_local:
        if env_path:
            ok, plain_state = update_env_file(env_path, username, pw_hash, password=password)
        else:
            ok, plain_state = False, None
        if ok:
            print(f"\n[OK] Updated local {env_path}")
            note = plain_note(plain_state)
            if note:
                print(f"     {note}")
            print("     You can log in with the new username and password now.")
        else:
            print("\n[WARN] No local .env file with admin settings was found.")
    elif interactive and env_path:
        answer = 'n'
        try:
            answer = input(f"\nUpdate local {env_path} with these admin credentials? [Y/n]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            pass
        if answer in ('', 'y', 'yes'):
            ok, plain_state = update_env_file(env_path, username, pw_hash, password=password)
            if ok:
                print(f"[OK] Updated local {env_path}")
                note = plain_note(plain_state)
                if note:
                    print(f"     {note}")
            else:
                print("[WARN] Local .env was not changed.")
        else:
            print("     Local .env was not changed.")

    push_url = args.server.strip()
    push_key = args.api_key.strip()
    local_for_key = env_path or find_env_file()
    if not push_key and local_for_key:
        push_key = read_env_value(local_for_key, 'CLOUD_API_KEY')

    if not push_url and interactive:
        try:
            entered_url = input(
                "\nWebsite URL to update (Enter = https://origin.isolation-bytes.com, 'skip' = no): "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            entered_url = 'skip'
        if entered_url.lower() not in ('skip', 'no', 'n'):
            push_url = entered_url or 'https://origin.isolation-bytes.com'

    if push_url:
        if not push_key and interactive:
            try:
                prompt = "Website API key: "
                push_key = getpass.getpass(prompt) if (sys.stdin and sys.stdin.isatty()) else input(prompt)
            except (EOFError, KeyboardInterrupt):
                push_key = ''
        if not push_key:
            print("[WARN] Website was not updated: no API key given (use --api-key).")
        else:
            ok, info = push_admin_credentials(push_url, push_key, username, pw_hash, password=password)
            if ok:
                data = info if isinstance(info, dict) else {}
                print(f"[OK] Updated website {push_url}" + (f" ({data.get('env')})" if data.get('env') else ""))
                note = plain_note(data.get('plaintext'))
                if note:
                    print(f"     Website .env: {note[0].lower() + note[1:]}")
            else:
                print(f"[WARN] Website update failed: {info}")

    if interactive:
        try:
            input("\nPress Enter to exit...")
        except (EOFError, KeyboardInterrupt):
            pass


if __name__ == '__main__':
    main()
