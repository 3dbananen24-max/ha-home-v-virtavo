"""
CCDDEEFF binary protocol implementation for ipc365 / Virtavo cameras.

Extracted and cleaned from reverse-engineering work. No personal data.
Handles: login, relay sign-in, P2P handshake, UDP video streaming,
key exchange, and DES video decryption.
"""

from __future__ import annotations

import hashlib
import logging
import random
import socket
import struct
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

from .const import (
    APP_CODE,
    DEBU_FRAG_HEADER_SIZE,
    DEBU_HEADER_SIZE,
    DEVICE_TYPE_SHOWMO,
    FRAME_TYPE_AUDIO,
    MAGIC,
    MGR_SERVERS,
    RELAY_SERVERS,
    SERVER_TAG_MGR_19000,
    SERVER_TAG_MGR_19001,
    SERVER_TAG_RELAY,
)

_LOGGER = logging.getLogger(__name__)

# Try importing crypto (optional — decryption won't work without it)
try:
    from Crypto.Cipher import AES, PKCS1_v1_5
    from Crypto.PublicKey import RSA

    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False

# Try importing custom DES (optional — decryption won't work without it)
try:
    from .crypto import (
        compute_des_keys,
        decrypt_slice_oneblock,
        des_set_key,
        pw_seEncryption,
    )

    _HAS_DES = True
except ImportError:
    _HAS_DES = False


# ============================================================================
# Command IDs
# ============================================================================


class Cmd:
    """CCDDEEFF protocol command IDs."""

    LOGIN_INIT = 0x0000272E
    LOGIN_FULL = 0x00002792
    HEARTBEAT = 0x00000007
    KEY_REQUEST = 0x00002770
    SESSION_DATA = 0x0000276E
    GET_DEVICE_LIST = 0x00002740
    GET_DEVICE_BY_ID = 0x00002741

    ALARM_PUSH = 0x00004F60

    RELAY_SIGNIN = 0x00004EE8
    DEVICE_CONN_REQ = 0x00004EEA
    P2P_SETUP_85 = 0x00004F85
    P2P_RELAY_FWD = 0x00004FB0
    P2P_RELAY_RECV = 0x00004FB1
    P2P_RELAY_OPEN = 0x00004FB2
    P2P_RELAY_INFO = 0x00004FB3
    P2P_SETUP_6A = 0x00004F6A
    P2P_DEVICE_INFO = 0x00004F67
    P2P_SETUP_5D = 0x00004F5D
    P2P_SETUP_66 = 0x00004F66
    P2P_STATUS = 0x00004F7F
    P2P_CHANNEL_INFO = 0x00004F65
    P2P_READY = 0x00004F75
    P2P_KEEPALIVE = 0x00004F86
    P2P_PUNCH_RESULT = 0x00004F6B
    P2P_SETUP_64 = 0x00004F64
    P2P_SETUP_71 = 0x00004F71
    P2P_SETUP_4D = 0x00004F4D

    INNER_PROBE_34 = 0x00016F34
    INNER_PROBE_49 = 0x00016B49
    INNER_STATUS_REQ = 0x00016B54
    INNER_STATUS_RSP = 0x00016B55
    INNER_SESSION_6D = 0x0001776D
    INNER_SESSION_6E = 0x0001776E
    INNER_RELAY_ACK = 0x000177DD
    INNER_RELAY_0A = 0x0001770A
    INNER_RELAY_09 = 0x00017709
    INNER_PUNCH_98 = 0x00004F98
    INNER_PUNCH_99 = 0x00004F99
    INNER_FWD_CA = 0x00004FCA
    INNER_RCV_C8 = 0x00004FC8
    INNER_RELAY_DA = 0x00004FDA
    INNER_CONFIRM_D4 = 0x00004FD4
    INNER_READY_CF = 0x00004FCF
    INNER_CHANNEL_FE = 0x00004FFE
    INNER_PING_09 = 0x00005009
    INNER_CLOSE_93 = 0x00004F93
    INNER_VIDEO_REQ = 0x00017793
    INNER_VIDEO_RSP = 0x00017794

    RELAY_HELLO = 0x00002EF5
    RELAY_HELLO_RESP = 0x00002EF6
    RELAY_KEY_NEW = 0x00002EF7
    RELAY_KEY_NEW_RSP = 0x00002EF8

    RELAY_DATA_PROBE = 0x00009C5F
    RELAY_DATA_ACK = 0x00009C60
    RELAY_DATA_PARAMS = 0x00009C64
    RELAY_DATA_READY = 0x00009C65
    RELAY_DATA_VIDEO = 0x00009C45
    RELAY_DATA_INIT = 0x00000011
    RELAY_DATA_INIT_R = 0x00000003
    RELAY_DATA_STATUS = 0x00009C41
    RELAY_DATA_CTRL = 0x00009C66


# ============================================================================
# Alarm types
# ============================================================================

ALARM_TYPE_FLAGS = {
    1: "motion",
    2: "pir",
    4: "doorbell",
    8: "smoke",
    16: "ai_person",
    32: "ai_car",
    64: "ai_animal",
    128: "fire",
    256: "fall",
}


def alarm_type_str(bitmask: int) -> str:
    """Convert alarm type bitmask to readable string."""
    if bitmask == 0:
        return "none"
    parts = []
    for bit, name in sorted(ALARM_TYPE_FLAGS.items()):
        if bitmask & bit:
            parts.append(name)
    return "|".join(parts) if parts else f"unknown(0x{bitmask:x})"


# ============================================================================
# DEBU frame dataclass
# ============================================================================


@dataclass
class DebuFrame:
    """A single DEBU video/audio frame fragment."""

    data_len: int
    format_tag: bytes
    device_id: int
    conn_id: int
    frame_type: int
    frame_type_raw: bytes
    frame_index: int
    sequence_num: int
    frag_index: int
    frag_total: int
    frag_data_len: int
    payload: bytes


# ============================================================================
# Packet building / parsing
# ============================================================================


def build_packet(cmd: int, server_tag: int, payload: bytes = b"") -> bytes:
    """Build a CCDDEEFF protocol packet."""
    total_len = 16 + len(payload)
    header = MAGIC + struct.pack("<III", cmd, server_tag, total_len)
    return header + payload


def parse_packet(data: bytes) -> Optional[dict]:
    """Parse a CCDDEEFF protocol packet."""
    if len(data) < 16 or data[:4] != MAGIC:
        return None
    cmd, server_tag, total_len = struct.unpack_from("<III", data, 4)
    payload = data[16:total_len] if total_len <= len(data) else data[16:]
    return {"cmd": cmd, "server_tag": server_tag, "total_len": total_len, "payload": payload}


def recv_packet(sock: socket.socket, timeout: float = 10.0) -> Optional[dict]:
    """Receive a complete CCDDEEFF packet from a TCP socket."""
    sock.settimeout(timeout)
    try:
        header = b""
        while len(header) < 16:
            chunk = sock.recv(16 - len(header))
            if not chunk:
                return None
            header += chunk

        if header[:4] != MAGIC:
            return None

        cmd, server_tag, total_len = struct.unpack_from("<III", header, 4)
        remaining = total_len - 16

        payload = b""
        while len(payload) < remaining:
            chunk = sock.recv(remaining - len(payload))
            if not chunk:
                break
            payload += chunk

        return {"cmd": cmd, "server_tag": server_tag, "total_len": total_len, "payload": payload}
    except socket.timeout:
        return None


def parse_debu_from_ccddeeff(pkt: dict) -> Optional[DebuFrame]:
    """Parse a DEBU video frame from a CCDDEEFF 0x9C45 packet."""
    if pkt["cmd"] != Cmd.RELAY_DATA_VIDEO:
        return None
    payload = pkt["payload"]
    if len(payload) < 32:
        return None

    return DebuFrame(
        data_len=pkt["total_len"],
        format_tag=payload[0:4],
        device_id=struct.unpack_from("<I", payload, 4)[0],
        conn_id=struct.unpack_from("<I", payload, 8)[0],
        frame_type=payload[12],
        frame_type_raw=payload[12:16],
        frame_index=struct.unpack_from("<I", payload, 16)[0],
        sequence_num=struct.unpack_from("<I", payload, 20)[0],
        frag_index=struct.unpack_from("<H", payload, 24)[0],
        frag_total=struct.unpack_from("<H", payload, 26)[0],
        frag_data_len=struct.unpack_from("<I", payload, 28)[0],
        payload=payload[32:],
    )


def parse_alarm_push(body: bytes, device_id: int) -> Optional[dict]:
    """Parse a 48-byte ALARM_PUSH payload."""
    if len(body) < 48:
        return None
    fields = struct.unpack_from("<12I", body, 0)
    return {
        "device_id": fields[3],
        "alarm_type": fields[5],
        "start_time": fields[7],
        "end_time": fields[8],
        "alarm_detail": fields[9],
        "event_id": fields[10],
    }


# ============================================================================
# Payload builders
# ============================================================================


def build_login_init_payload(account: str) -> bytes:
    """LOGIN_INIT payload."""
    payload = b"\x00" * 4
    account_bytes = account.encode("utf-8")
    payload += account_bytes + b"\x00" * (64 - len(account_bytes))
    payload += b"\x01\x00"
    return payload


def build_login_full_payload(
    account: str, password_md5: str, nonce: str, session_uuid: str, user_id: int
) -> bytes:
    """LOGIN_FULL payload."""
    payload = b"\x00" * 4
    uuid_str = session_uuid
    if len(uuid_str) < 36:
        uuid_str = uuid_str + "\x00" * (36 - len(uuid_str))
    payload += uuid_str[:36].encode("utf-8")
    payload += b"\x00" * 4
    acct_bytes = account.encode("utf-8")
    payload += acct_bytes + b"\x00" * (64 - len(acct_bytes))
    salted_hash = hashlib.md5((password_md5 + nonce).encode()).hexdigest()
    payload += salted_hash.encode("utf-8")
    payload += b"\x00" * 32
    payload += struct.pack("<HH", 9, 1)
    payload += struct.pack("<I", APP_CODE)
    payload += b"\x00" * 72
    return payload


def build_relay_signin_payload(user_id: int, auth_token: bytes) -> bytes:
    """RELAY_SIGNIN payload."""
    payload = b"\x00" * 4
    payload += struct.pack("<HH", 1, 1)
    payload += struct.pack("<I", user_id)
    payload += struct.pack("<I", user_id)
    payload += b"\x00" * 8
    if isinstance(auth_token, str):
        auth_token = auth_token.encode("utf-8")
    token_padded = auth_token[:128] + b"\x00" * max(0, 128 - len(auth_token))
    payload += token_padded
    return payload


def build_device_conn_payload(device_id: int) -> bytes:
    """DEVICE_CONN_REQ payload."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", device_id)
    payload += b"\x00" * 4
    payload += struct.pack("<I", 1)
    payload += struct.pack("<I", 10)
    return payload


def build_p2p_setup85_payload(device_id: int, user_id: int) -> bytes:
    """P2P_SETUP_85 payload."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", device_id)
    payload += struct.pack("<I", user_id)
    payload += struct.pack("<I", 1)
    return payload


def build_data_probe_payload(device_id: int, user_id: int) -> bytes:
    """RELAY_DATA_PROBE payload."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", device_id)
    payload += struct.pack("<I", user_id)
    payload += b"\x00" * 4
    return payload


def build_data_params_payload(user_id: int, device_id: int) -> bytes:
    """RELAY_DATA_PARAMS payload."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", user_id)
    payload += b"\x00" * 4
    payload += struct.pack("<I", 0x29)
    payload += b"\x00" * 4
    payload += struct.pack("<HH", 1, 1)
    payload += struct.pack("<I", device_id)
    return payload


def build_fwd_payload(
    device_id: int, user_id: int, inner_data_len: int,
    inner_cmd: int, inner_data: bytes = b"",
) -> bytes:
    """P2P_RELAY_FWD body."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", device_id)
    payload += struct.pack("<I", user_id)
    payload += struct.pack("<I", inner_data_len)
    payload += struct.pack("<I", inner_cmd)
    payload += inner_data
    return payload


def build_relay_open_payload(
    device_id: int, user_id: int, inner_cmd: int, timestamp: int
) -> bytes:
    """P2P_RELAY_OPEN body."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", device_id)
    payload += struct.pack("<I", user_id)
    payload += struct.pack("<I", 0xDC)
    payload += struct.pack("<I", inner_cmd)
    payload += struct.pack("<I", device_id)
    payload += struct.pack("<I", user_id)
    payload += struct.pack("<I", timestamp)
    payload += b"\x00" * (240 - 32)
    return payload


def build_relay_hello_payload(user_id: int, device_id: int) -> bytes:
    """RELAY_HELLO payload."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", user_id)
    payload += struct.pack("<I", device_id)
    payload += b"\x00" * 4
    return payload


def build_relay_key_new_payload(
    user_id: int, device_id: int, encrypted_data: bytes
) -> bytes:
    """RELAY_KEY_NEW payload."""
    payload = b"\x00" * 4
    payload += struct.pack("<I", user_id)
    payload += struct.pack("<I", device_id)
    payload += b"\x00" * 4
    payload += encrypted_data
    return payload


def rsa_ecb_pkcs1_encrypt(rsa_key, plaintext: bytes) -> bytes:
    """RSA/ECB/PKCS1 block-splitting encrypt."""
    block_size = rsa_key.size_in_bytes() - 11
    result = b""
    for i in range(0, len(plaintext), block_size):
        block = plaintext[i: i + block_size]
        cipher = PKCS1_v1_5.new(rsa_key)
        result += cipher.encrypt(block)
    return result


def extract_ascii_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Extract printable ASCII strings from binary data."""
    strings: list[str] = []
    current: list[str] = []
    for b in data:
        if 0x20 <= b < 0x7F:
            current.append(chr(b))
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []
    if len(current) >= min_len:
        strings.append("".join(current))
    return strings


# ============================================================================
# High-level protocol class
# ============================================================================


class HomeVProtocol:
    """Manages the full ipc365 protocol lifecycle for a single camera."""

    # Watch state machine
    _W_IDLE = 0
    _W_HANDSHAKING = 1
    _W_STREAMING = 2

    def __init__(
        self,
        account: str,
        password: str | None = None,
        password_md5: str | None = None,
        device_uuid: str = "",
        device_id: int = 0,
    ):
        self.account = account
        if password_md5:
            self.password_md5 = password_md5
        elif password:
            self.password_md5 = hashlib.md5(password.encode()).hexdigest()
        else:
            self.password_md5 = ""
        self.device_uuid = device_uuid
        self.device_id = device_id

        self.mgr_sock: Optional[socket.socket] = None
        self.relay_sock: Optional[socket.socket] = None
        self.auth_token: bytes = b""
        self.user_id: int = 0
        self.nonce: str = ""
        self.licence: str = ""
        self.session_uuid: str = ""

    # ------------------------------------------------------------------
    # Login
    # ------------------------------------------------------------------

    def connect_management(self, server_idx: int = 0) -> bool:
        """Connect TCP to management server."""
        host, port = MGR_SERVERS[server_idx]
        try:
            self.mgr_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.mgr_sock.settimeout(10)
            self.mgr_sock.connect((host, port))
            _LOGGER.debug("Connected to management server %s:%d", host, port)
            return True
        except Exception as e:
            _LOGGER.error("Management connection failed: %s", e)
            return False

    def login_step1(self) -> bool:
        """Send LOGIN_INIT, receive nonce."""
        payload = build_login_init_payload(self.account)
        pkt = build_packet(Cmd.LOGIN_INIT, SERVER_TAG_MGR_19000, payload)
        self.mgr_sock.sendall(pkt)

        resp = recv_packet(self.mgr_sock)
        if not resp:
            return False

        resp_payload = resp["payload"]
        if len(resp_payload) < 8:
            return False

        status = struct.unpack_from("<I", resp_payload, 0)[0]
        if status != 0:
            _LOGGER.error("LOGIN_INIT failed: status=%d", status)
            return False

        self.nonce = resp_payload[4:20].split(b"\x00")[0].decode("ascii")
        _LOGGER.debug("Got nonce: %s", self.nonce)
        return True

    def login_step2(self) -> bool:
        """Send LOGIN_FULL, receive auth token."""
        if not self.session_uuid:
            self.session_uuid = str(uuid.uuid4())

        payload = build_login_full_payload(
            self.account, self.password_md5, self.nonce,
            self.session_uuid, self.user_id,
        )
        pkt = build_packet(Cmd.LOGIN_FULL, SERVER_TAG_MGR_19000, payload)
        self.mgr_sock.sendall(pkt)

        resp = recv_packet(self.mgr_sock)
        if not resp:
            return False

        resp_payload = resp["payload"]
        if len(resp_payload) < 8:
            return False

        status = struct.unpack_from("<I", resp_payload, 0)[0]
        if status != 0:
            _LOGGER.error("LOGIN_FULL failed: status=%d", status)
            return False

        if len(resp_payload) >= 12:
            self.user_id = struct.unpack_from("<I", resp_payload, 8)[0]

        if len(resp_payload) >= 0x20 + 1:
            token_raw = resp_payload[0x20: 0x20 + 128]
            self.auth_token = token_raw.split(b"\x00")[0]
        else:
            return False

        _LOGGER.debug("Login OK, user_id=%d", self.user_id)
        return True

    def get_licence(self) -> bool:
        """Get licence from management server (needed for key exchange)."""
        if not _HAS_CRYPTO:
            _LOGGER.warning("pycryptodome not installed, skipping licence")
            return False
        if not self.mgr_sock:
            return False

        # Request RSA public key
        pubkey_payload = b"\x00" * 8 + b"puwellapp" + b"\x00" * (44 - 8 - 9)
        pkt = build_packet(Cmd.KEY_REQUEST, SERVER_TAG_MGR_19000, pubkey_payload)
        self.mgr_sock.sendall(pkt)

        resp = recv_packet(self.mgr_sock)
        if not resp:
            return False

        resp_payload = resp["payload"]
        status = struct.unpack_from("<I", resp_payload, 0)[0] if len(resp_payload) >= 4 else -1
        if status != 0:
            return False

        pem_data = resp_payload[4:].split(b"\x00")[0].decode("ascii", errors="replace")
        if "-----BEGIN PUBLIC KEY-----" not in pem_data:
            return False

        login_rsa_key = RSA.import_key(pem_data)

        # Build and encrypt licence request
        nonce_str = f"{random.randint(0, 9999999):07d}"
        req = bytearray(148)
        struct.pack_into("<I", req, 0, self.user_id)
        struct.pack_into("<I", req, 4, self.device_id)
        struct.pack_into("<H", req, 8, 0x0002)
        req[0x0A] = 0
        auth_bytes = self.auth_token if isinstance(self.auth_token, bytes) else self.auth_token.encode("utf-8")
        session_id = auth_bytes[:128].ljust(128, b"\x00")
        req[0x0C: 0x0C + 128] = session_id
        nonce_bytes = nonce_str.encode("ascii") + b"\x00"
        req[0x8C: 0x8C + 8] = nonce_bytes

        encrypted = rsa_ecb_pkcs1_encrypt(login_rsa_key, bytes(req))

        licence_payload = b"\x00" * 4 + encrypted
        pkt = build_packet(Cmd.SESSION_DATA, SERVER_TAG_MGR_19000, licence_payload)
        self.mgr_sock.sendall(pkt)

        resp = recv_packet(self.mgr_sock, timeout=15)
        if not resp or len(resp["payload"]) < 20:
            return False

        encrypted_resp = resp["payload"][4:]
        aes_key_str = f"puwell_pic{nonce_str}"
        aes_key = aes_key_str[:16].encode("ascii")

        try:
            cipher = AES.new(aes_key, AES.MODE_ECB)
            decrypted = cipher.decrypt(encrypted_resp)
            pad_len = decrypted[-1]
            if 1 <= pad_len <= 16 and all(b == pad_len for b in decrypted[-pad_len:]):
                decrypted = decrypted[:-pad_len]
        except Exception:
            return False

        if len(decrypted) < 8:
            return False

        licence_raw = decrypted[8: 8 + 128]
        self.licence = licence_raw.split(b"\x00")[0].decode("utf-8", errors="replace")
        _LOGGER.debug("Got licence (%d chars)", len(self.licence))
        return True

    # ------------------------------------------------------------------
    # Relay connection
    # ------------------------------------------------------------------

    def connect_relay(self) -> Optional[socket.socket]:
        """Connect to relay server, sign in, register device interest."""
        try:
            host, port = MGR_SERVERS[1]
            rs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            rs.settimeout(10)
            rs.connect((host, port))

            # TCP keepalives
            rs.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            try:
                rs.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
                rs.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
                rs.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
            except (AttributeError, OSError):
                pass

            signin_payload = build_relay_signin_payload(self.user_id, self.auth_token)
            relay_pkt = build_packet(Cmd.RELAY_SIGNIN, SERVER_TAG_MGR_19001, signin_payload)
            rs.sendall(relay_pkt)
            resp = recv_packet(rs, timeout=10)
            if resp:
                body_str = resp["payload"].decode("utf-8", errors="replace")
                if "success" not in body_str.lower():
                    rs.close()
                    return None
            else:
                rs.close()
                return None

            hb = build_packet(Cmd.HEARTBEAT, SERVER_TAG_MGR_19001, b"\x00" * 8)
            rs.sendall(hb)
            recv_packet(rs, timeout=5)

            conn_payload = build_device_conn_payload(self.device_id)
            conn_pkt = build_packet(Cmd.DEVICE_CONN_REQ, SERVER_TAG_MGR_19000, conn_payload)
            rs.sendall(conn_pkt)
            for _ in range(5):
                r = recv_packet(rs, timeout=5)
                if not r:
                    break
                if r["cmd"] == Cmd.DEVICE_CONN_REQ:
                    break

            return rs
        except Exception as e:
            _LOGGER.error("Relay connection failed: %s", e)
            return None

    # ------------------------------------------------------------------
    # Key exchange (UDP)
    # ------------------------------------------------------------------

    def do_key_exchange(self) -> bool:
        """Perform RSA key exchange on UDP relay."""
        if not _HAS_CRYPTO or not self.licence:
            return False

        host, port = RELAY_SERVERS[0]
        try:
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.settimeout(10)

            payload = build_relay_hello_payload(self.user_id, self.device_id)
            pkt = build_packet(Cmd.RELAY_HELLO, SERVER_TAG_RELAY, payload)
            udp_sock.sendto(pkt, (host, port))

            data, _ = udp_sock.recvfrom(4096)
            resp = parse_packet(data)
            if not resp:
                udp_sock.close()
                return False

            payload_str = resp["payload"].decode("latin-1", errors="replace")
            if "-----BEGIN" not in payload_str:
                udp_sock.close()
                return False

            start = payload_str.index("-----BEGIN")
            end_marker = "-----END RSA PUBLIC KEY-----"
            end = payload_str.index(end_marker) + len(end_marker)
            rsa_pem = payload_str[start:end]
            rsa_key = RSA.import_key(rsa_pem)

            licence_bytes = self.licence.encode("utf-8")
            licence_padded = licence_bytes[:127].ljust(128, b"\x00")
            relay_nonce = f"{random.randint(0, 9999999):07d}"
            nonce_bytes = relay_nonce.encode("ascii") + b"\x00"
            plaintext = licence_padded + nonce_bytes

            encrypted = rsa_ecb_pkcs1_encrypt(rsa_key, plaintext)

            payload = build_relay_key_new_payload(self.user_id, self.device_id, encrypted)
            pkt = build_packet(Cmd.RELAY_KEY_NEW, SERVER_TAG_RELAY, payload)
            udp_sock.sendto(pkt, (host, port))

            data, _ = udp_sock.recvfrom(4096)
            resp = parse_packet(data)
            udp_sock.close()

            if resp:
                strings = extract_ascii_strings(resp["payload"], min_len=4)
                for s in strings:
                    if "fail" in s.lower() or "error" in s.lower():
                        return False
            return True
        except Exception as e:
            _LOGGER.error("Key exchange failed: %s", e)
            return False

    # ------------------------------------------------------------------
    # P2P handshake commands
    # ------------------------------------------------------------------

    def send_p2p_setup(self, relay_sock: socket.socket) -> dict:
        """Send all P2P handshake commands, return state dict."""
        dev = self.device_id
        uid = self.user_id
        tag = SERVER_TAG_RELAY

        p2p = {
            "got_keepalive": False,
            "got_ready": False,
            "got_relay_info": 0,
            "got_channel_info": False,
            "ack_seq": 0x3E9,
            "relay_open_sent": 1,
            "setup_85_count": 1,
            "probe_sent": False,
            "session_sent": False,
            "data_host": None,
            "data_port": None,
            "start_time": time.time(),
            "video_req_sent": 0,
        }

        # DEVICE_CONN_REQ
        payload = build_device_conn_payload(dev)
        pkt = build_packet(Cmd.DEVICE_CONN_REQ, SERVER_TAG_MGR_19000, payload)
        relay_sock.sendall(pkt)

        # P2P_SETUP_85
        p85 = build_p2p_setup85_payload(dev, uid)
        pkt = build_packet(Cmd.P2P_SETUP_85, SERVER_TAG_MGR_19000, p85)
        relay_sock.sendall(pkt)

        # P2P_SETUP_66
        payload66 = b"\x00" * 4 + struct.pack("<II", dev, uid)
        pkt = build_packet(Cmd.P2P_SETUP_66, SERVER_TAG_MGR_19000, payload66)
        relay_sock.sendall(pkt)

        # P2P_SETUP_5D
        payload5d = b"\x00" * 4 + struct.pack("<II", dev, uid)
        payload5d += struct.pack("<III", 2, 1, 0)
        pkt = build_packet(Cmd.P2P_SETUP_5D, SERVER_TAG_MGR_19000, payload5d)
        relay_sock.sendall(pkt)

        # P2P_SETUP_64
        payload64 = b"\x00" * 4 + struct.pack("<II", dev, uid)
        pkt = build_packet(Cmd.P2P_SETUP_64, SERVER_TAG_MGR_19000, payload64)
        relay_sock.sendall(pkt)

        # FWD with PROBE_34
        inner = struct.pack("<II", dev, uid) + struct.pack("<I", 1) + b"\x00" * 204
        fwd_body = build_fwd_payload(dev, uid, 0xDC, Cmd.INNER_PROBE_34, inner)
        pkt = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
        relay_sock.sendall(pkt)

        # P2P_SETUP_71
        payload71 = b"\x00" * 4 + struct.pack("<II", dev, uid)
        pkt = build_packet(Cmd.P2P_SETUP_71, SERVER_TAG_MGR_19000, payload71)
        relay_sock.sendall(pkt)

        # RELAY_OPEN
        ts_now = int(time.time())
        ro = build_relay_open_payload(dev, uid, 0x15F91, ts_now)
        pkt = build_packet(Cmd.P2P_RELAY_OPEN, tag, ro)
        relay_sock.sendall(pkt)

        # Second DEVICE_CONN_REQ
        payload_eea2 = b"\x00" * 4 + struct.pack("<I", dev) + b"\x00" * 4
        payload_eea2 += struct.pack("<II", 1, 10)
        inner_eea = build_packet(Cmd.DEVICE_CONN_REQ, tag, payload_eea2[:20])
        full_eea2 = payload_eea2 + inner_eea
        pkt = build_packet(Cmd.DEVICE_CONN_REQ, SERVER_TAG_MGR_19000, full_eea2)
        relay_sock.sendall(pkt)

        # P2P_SETUP_4D (device wakeup)
        payload4d = b"\x00" * 4
        payload4d += struct.pack("<I", 0x14652)
        payload4d += struct.pack("<II", dev, 0x29)
        payload4d += struct.pack("<I", uid)
        payload4d += b"\x00" * 8
        payload4d += struct.pack("<I", 0xA00F)
        payload4d += b"\x00" * 4
        pkt = build_packet(Cmd.P2P_SETUP_4D, SERVER_TAG_MGR_19000, payload4d)
        relay_sock.sendall(pkt)

        return p2p

    def p2p_complete(self, p2p: dict) -> bool:
        """Check if P2P handshake is ready for streaming."""
        got_dr = p2p["data_host"] is not None
        if p2p["got_keepalive"] and (p2p["got_ready"] or p2p["got_relay_info"] >= 2) and got_dr:
            return True
        if p2p["got_keepalive"] and (p2p["got_ready"] or p2p["got_relay_info"] >= 2):
            if time.time() - p2p["start_time"] > 15:
                return True
        return False

    # ------------------------------------------------------------------
    # Test login (for config flow validation)
    # ------------------------------------------------------------------

    def test_login(self) -> str:
        """Test login, return 'ok', 'auth_error', or 'connect_error'."""
        try:
            if not self.connect_management(server_idx=0):
                return "connect_error"
            if not self.login_step1():
                return "auth_error"
            if not self.login_step2():
                return "auth_error"
            return "ok"
        except Exception as e:
            _LOGGER.error("Test login error: %s", e)
            return "connect_error"
        finally:
            if self.mgr_sock:
                try:
                    self.mgr_sock.close()
                except Exception:
                    pass
                self.mgr_sock = None

    # ------------------------------------------------------------------
    # Device discovery
    # ------------------------------------------------------------------

    def get_device_list(self, own_type: int = 0) -> list[int]:
        """Get list of device IDs from the management server.

        Args:
            own_type: 0 = owned devices, 1 = shared devices.

        Returns:
            List of device_id integers.
        """
        if not self.mgr_sock or not self.auth_token:
            return []

        # Layout (216 bytes):
        #   zeros(4) + user_id(4) + device_type(4) + own_type(4)
        #   + offset(2) + count(2) + orderBy(2) + desc(2)
        #   + username(64) + auth_token(128)
        pl = bytearray(216)
        struct.pack_into("<I", pl, 0, 0)
        struct.pack_into("<I", pl, 4, self.user_id)
        struct.pack_into("<I", pl, 8, DEVICE_TYPE_SHOWMO)
        struct.pack_into("<I", pl, 12, own_type)
        struct.pack_into("<H", pl, 16, 0)   # offset
        struct.pack_into("<H", pl, 18, 50)  # count (max per page)
        struct.pack_into("<H", pl, 20, 2)   # orderBy
        struct.pack_into("<H", pl, 22, 0)   # desc
        acct = self.account.encode("utf-8")
        pl[24: 24 + len(acct)] = acct
        token = self.auth_token if isinstance(self.auth_token, bytes) else self.auth_token.encode("utf-8")
        pl[88: 88 + len(token)] = token

        pkt = build_packet(Cmd.GET_DEVICE_LIST, SERVER_TAG_MGR_19000, bytes(pl))
        self.mgr_sock.sendall(pkt)
        resp = recv_packet(self.mgr_sock)

        if not resp or len(resp["payload"]) < 8:
            return []

        rp = resp["payload"]
        status = struct.unpack_from("<I", rp, 0)[0]
        if status != 0:
            _LOGGER.error("GET_DEVICE_LIST failed: status=%d", status)
            return []

        count = struct.unpack_from("<I", rp, 4)[0]
        device_ids = []
        for i in range(count):
            off = 16 + i * 4
            if off + 4 <= len(rp):
                device_ids.append(struct.unpack_from("<I", rp, off)[0])

        _LOGGER.debug("GET_DEVICE_LIST own_type=%d: %d device(s)", own_type, len(device_ids))
        return device_ids

    def get_device_by_id(self, device_id: int) -> Optional[dict]:
        """Get device details by ID.

        Returns:
            Dict with keys: device_id, uuid, model, name, password, or None.
        """
        if not self.mgr_sock or not self.auth_token:
            return None

        # Layout (148 bytes):
        #   zeros(4) + user_id(4) + device_id(4) + type(4) + zeros(4)
        #   + auth_token(128)
        pl = bytearray(148)
        struct.pack_into("<I", pl, 0, 0)
        struct.pack_into("<I", pl, 4, self.user_id)
        struct.pack_into("<I", pl, 8, device_id)
        struct.pack_into("<I", pl, 12, DEVICE_TYPE_SHOWMO)
        struct.pack_into("<I", pl, 16, 0)
        token = self.auth_token if isinstance(self.auth_token, bytes) else self.auth_token.encode("utf-8")
        pl[20: 20 + len(token)] = token

        pkt = build_packet(Cmd.GET_DEVICE_BY_ID, SERVER_TAG_MGR_19000, bytes(pl))
        self.mgr_sock.sendall(pkt)
        resp = recv_packet(self.mgr_sock)

        if not resp or len(resp["payload"]) < 8:
            return None

        rp = resp["payload"]
        status = struct.unpack_from("<I", rp, 0)[0]
        if status != 0:
            _LOGGER.error("GET_DEVICE_BY_ID failed: status=%d", status)
            return None

        dev_id = struct.unpack_from("<I", rp, 4)[0]
        uuid_str = rp[8:72].split(b"\x00")[0].decode("ascii", errors="replace")
        model = rp[72:136].split(b"\x00")[0].decode("ascii", errors="replace")
        name = rp[136:200].split(b"\x00")[0].decode("ascii", errors="replace")
        password = rp[200:264].split(b"\x00")[0].decode("ascii", errors="replace")

        _LOGGER.debug("Device %d: uuid=%s model=%s name=%s", dev_id, uuid_str, model, name)
        return {
            "device_id": dev_id,
            "uuid": uuid_str,
            "model": model,
            "name": name,
            "password": password,
        }

    def discover_devices(self) -> list[dict]:
        """Login and discover all devices on the account.

        Returns:
            List of device dicts with keys: device_id, uuid, model, name, password.
        """
        try:
            if not self.connect_management(server_idx=0):
                raise ConnectionError("Cannot connect to management server")
            if not self.login_step1():
                raise PermissionError("Login step 1 failed (bad account)")
            if not self.login_step2():
                raise PermissionError("Login step 2 failed (bad credentials)")

            devices = []
            # Fetch owned devices
            own_ids = self.get_device_list(own_type=0)
            # Fetch shared devices
            shared_ids = self.get_device_list(own_type=1)

            for did in own_ids + shared_ids:
                info = self.get_device_by_id(did)
                if info:
                    devices.append(info)

            return devices
        finally:
            if self.mgr_sock:
                try:
                    self.mgr_sock.close()
                except Exception:
                    pass
                self.mgr_sock = None

    # ------------------------------------------------------------------
    # Full login sequence
    # ------------------------------------------------------------------

    def full_login(self) -> bool:
        """Connect, login, get licence."""
        if not self.connect_management(server_idx=0):
            return False
        if not self.login_step1():
            return False
        if not self.login_step2():
            return False
        self.get_licence()  # optional, streaming may work without it

        # Initial heartbeat
        hb = build_packet(Cmd.HEARTBEAT, SERVER_TAG_MGR_19000, b"\x00" * 8)
        self.mgr_sock.sendall(hb)
        recv_packet(self.mgr_sock, timeout=5)
        return True
