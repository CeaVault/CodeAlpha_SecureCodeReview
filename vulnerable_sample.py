# vulnerable_sample.py — intentionally insecure for audit demo
import sqlite3, os, subprocess, hashlib, pickle

# VULN 1: SQL Injection
def get_user_insecure(username):
    conn = sqlite3.connect("users.db")
    query = f"SELECT * FROM users WHERE name = '{username}'"
    return conn.execute(query).fetchall()

# VULN 2: Command Injection
def ping_host_insecure(host):
    return subprocess.call(f"ping -c 1 {host}", shell=True)

# VULN 3: Weak hashing
def hash_password_insecure(password):
    return hashlib.md5(password.encode()).hexdigest()

# VULN 4: Insecure deserialisation
def load_data_insecure(data_bytes):
    return pickle.loads(data_bytes)

# VULN 5: Hardcoded credentials
DB_PASSWORD = "admin123"
API_KEY = "sk-prod-abc123secretkey"

# VULN 6: Path traversal
def read_file_insecure(filename):
    with open("/var/data/" + filename) as f:
        return f.read()