import os
import secrets

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "c2.db")
LOG_PATH = os.path.join(BASE_DIR, "logs", "teamserver.log")
CERT_DIR = os.path.join(BASE_DIR, "certs")

# Operator API
OPERATOR_HOST = os.environ.get("C2_OPERATOR_HOST", "127.0.0.1")
OPERATOR_PORT = int(os.environ.get("C2_OPERATOR_PORT", "8443"))
OPERATOR_TOKEN = os.environ.get("C2_OPERATOR_TOKEN", "")  # generated on first run if empty

# Agent listener
LISTENER_HOST = os.environ.get("C2_LISTENER_HOST", "0.0.0.0")
LISTENER_PORT = int(os.environ.get("C2_LISTENER_PORT", "8080"))
LISTENER_SSL = os.environ.get("C2_LISTENER_SSL", "0") == "1"

# Shared master key for agent traffic (32 bytes hex). Generated on first run if empty.
MASTER_KEY = os.environ.get("C2_MASTER_KEY", "")

# Agent defaults
DEFAULT_SLEEP = 5
DEFAULT_JITTER = 20  # percent

# TLS certs (self-signed generated if missing)
TLS_CERT = os.path.join(CERT_DIR, "server.crt")
TLS_KEY = os.path.join(CERT_DIR, "server.key")
