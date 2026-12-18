"""Constants for the Home V / Virtavo integration."""

DOMAIN = "home_v"

CONF_ACCOUNT = "account"
CONF_PASSWORD = "password"
CONF_DEVICE_UUID = "device_uuid"
CONF_DEVICE_ID = "device_id"
CONF_MOTION_TIMEOUT = "motion_timeout"
CONF_SESSION_TOKEN = "session_token"

DEFAULT_MOTION_TIMEOUT = 120

# Device type for protocol queries
DEVICE_TYPE_SHOWMO = 1

# Management servers (EU)
MGR_SERVERS = [
    ("52.58.164.25", 19000),   # Primary management server
    ("52.57.20.21", 19001),    # Relay / P2P signaling server
]

# Relay servers
RELAY_SERVERS = [
    ("3.127.218.23", 19020),   # Key exchange relay (UDP)
    ("54.38.93.118", 19105),   # Data relay (UDP video)
]

# Server tag constants
SERVER_TAG_MGR_19000 = 0x006912E4
SERVER_TAG_MGR_19001 = 0x006A12E4
SERVER_TAG_RELAY = 0x006912E4

# App info
APP_CODE = 201
APP_VERSION = "4.7.0.10"

# CCDDEEFF protocol magic
MAGIC = b"\xcc\xdd\xee\xff"

# DEBU frame constants
DEBU_MAGIC = b"DEBU"
DEBU_HEADER_SIZE = 32
DEBU_FRAG_HEADER_SIZE = 8
FRAME_TYPE_VIDEO_I = 0
FRAME_TYPE_VIDEO_P = 1
FRAME_TYPE_AUDIO = 3
