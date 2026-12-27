import os, json, subprocess, platform, ctypes, sys

# Check if running as admin
if platform.system() == 'Windows':
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("NOT RUNNING AS ADMIN - re-launching elevated...")
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, f'"{os.path.abspath(__file__)}"', None, 0)
        sys.exit(0)

# Load the blocked files registry
localappdata = os.environ.get('LOCALAPPDATA') or os.path.join(
    os.environ.get('USERPROFILE', r'C:\Users\Default'), 'AppData', 'Local')
registry_path = os.path.join(localappdata, 'IsolationBytes', 'blocked_files.json')

if not os.path.exists(registry_path):
    print(f"No blocked files registry at {registry_path}")
    exit(0)

with open(registry_path, 'r') as f:
    try:
        blocked = json.load(f)
    except:
        blocked = {}

if isinstance(blocked, dict):
    paths = list(blocked.keys())
else:
    paths = blocked

print(f"Found {len(paths)} blocked files in registry")

if platform.system() != 'Windows':
    print("Not Windows, skipping icacls")
    exit(0)

unblocked = 0
failed = 0
notfound = 0
for p in paths:
    if not os.path.exists(p):
        # Try .blocked extension
        bp = p + '.blocked'
        if os.path.exists(bp):
            try:
                os.rename(bp, p)
            except:
                pass
        if not os.path.exists(p):
            notfound += 1
            continue
    try:
        # For system files, take ownership first
        p_lower = p.lower()
        is_system = (p_lower.startswith(r'c:\windows\\') or
                     p_lower.startswith(r'c:\program files\\') or
                     p_lower.startswith(r'c:\program files (x86)\\'))
        if is_system:
            subprocess.run(['takeown', '/f', p, '/a', '/d', 'y'],
                          capture_output=True, timeout=10,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            subprocess.run(['icacls', p, '/grant', 'Administrators:(F)'],
                          capture_output=True, timeout=10,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        # Remove all deny ACEs
        for acct in ['SYSTEM', 'Administrators', 'Everyone']:
            subprocess.run(['icacls', p, '/remove:d', acct],
                          capture_output=True, timeout=10,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        # Grant full control back
        for acct in ['SYSTEM:(F)', 'Administrators:(F)', 'Everyone:(RX)']:
            subprocess.run(['icacls', p, '/grant', acct],
                          capture_output=True, timeout=10,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        # Clear read-only
        try:
            os.chmod(p, 0o755)
        except Exception:
            pass
        unblocked += 1
    except Exception as e:
        print(f"  FAILED: {p}: {e}")
        failed += 1

print(f"Unblocked: {unblocked}, Failed: {failed}, Not found: {notfound}")

# Clear the registry since all files are now unblocked
with open(registry_path, 'w') as f:
    json.dump({}, f)
print("Registry cleared")
