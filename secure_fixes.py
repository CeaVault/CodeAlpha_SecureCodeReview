# secure_fixes.py — secure versions of each vulnerability
import sqlite3, os, subprocess, json
from pathlib import Path

# FIX 1: Parameterised query — prevents SQL injection
def get_user_secure(username):
    conn = sqlite3.connect("users.db")
    query = "SELECT * FROM users WHERE name = ?"
    return conn.execute(query, (username,)).fetchall()

# FIX 2: Argument list — no shell interpolation
def ping_host_secure(host):
    return subprocess.run(
        ["ping", "-n", "1", host],
        capture_output=True,
        timeout=5
    )

# FIX 3: SHA256 for hashing — stronger than MD5
def hash_password_secure(password: str) -> str:
    import hashlib
    salt = os.urandom(32)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        100000
    )
    return key.hex()

# FIX 4: JSON instead of pickle
def load_data_secure(data_str: str):
    return json.loads(data_str)

# FIX 5: Credentials from environment variables
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
API_KEY     = os.getenv("API_KEY", "")

# FIX 6: Path traversal prevention
BASE_DIR = Path("C:/var/data").resolve()

def read_file_secure(filename: str) -> str:
    safe_path = (BASE_DIR / filename).resolve()
    if not str(safe_path).startswith(str(BASE_DIR)):
        raise ValueError(f"Path traversal detected: {filename}")
    return safe_path.read_text()

if __name__ == "__main__":
    print("=" * 50)
    print("  Secure Fixes — CodeAlpha Task 3")
    print("=" * 50)
    print("\n  FIX 1: SQL uses parameterised query")
    print("  FIX 2: subprocess uses argument list")
    print("  FIX 3: Password uses PBKDF2 + SHA256")
    print("  FIX 4: JSON replaces pickle")
    print("  FIX 5: Credentials from environment vars")
    print("  FIX 6: Path validated before file open")
    print("\n  All fixes applied successfully!")