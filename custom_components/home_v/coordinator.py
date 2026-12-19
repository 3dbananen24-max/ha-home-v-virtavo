"""Coordinator for Home V / Virtavo camera — manages protocol lifecycle.

Runs the TCP event loop + UDP streaming in background threads,
decodes video frames to JPEG snapshots for the camera entity.
"""

from __future__ import annotations

import asyncio
import logging
import select
import socket
import struct
import subprocess
import threading
import time
from collections import defaultdict
from typing import Any, Callable, Optional

from homeassistant.core import HomeAssistant, callback

from .const import (
    CONF_ACCOUNT,
    CONF_DEVICE_ID,
    CONF_DEVICE_UUID,
    CONF_MOTION_TIMEOUT,
    CONF_PASSWORD,
    DEFAULT_MOTION_TIMEOUT,
    DOMAIN,
    FRAME_TYPE_AUDIO,
    MAGIC,
    MGR_SERVERS,
    RELAY_SERVERS,
    SERVER_TAG_MGR_19000,
    SERVER_TAG_MGR_19001,
    SERVER_TAG_RELAY,
)
from .output import StreamOutput
from .protocol import (
    Cmd,
    DebuFrame,
    HomeVProtocol,
    alarm_type_str,
    build_data_params_payload,
    build_data_probe_payload,
    build_device_conn_payload,
    build_fwd_payload,
    build_p2p_setup85_payload,
    build_packet,
    build_relay_open_payload,
    parse_alarm_push,
    parse_debu_from_ccddeeff,
    parse_packet,
    recv_packet,
)

_LOGGER = logging.getLogger(__name__)

# Try importing decryption support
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


class HomeVCoordinator:
    """Manages connection to a single Virtavo camera."""

    # Watch states
    _W_IDLE = 0
    _W_HANDSHAKING = 1
    _W_STREAMING = 2

    def __init__(self, hass: HomeAssistant, config: dict[str, Any]) -> None:
        self.hass = hass
        self._account = config[CONF_ACCOUNT]
        self._password_md5 = config[CONF_PASSWORD]  # Already MD5 from config flow
        self._device_uuid = config[CONF_DEVICE_UUID]
        self._device_id = config[CONF_DEVICE_ID]
        self._motion_timeout = config.get(CONF_MOTION_TIMEOUT, DEFAULT_MOTION_TIMEOUT)

        # Shared state (thread-safe via GIL for simple reads/writes)
        self._motion_detected = False
        self._motion_type: str = ""
        self._last_motion_time: float = 0.0
        self._available = False
        self._detected_codec: str | None = None

        # Camera awake state (separate from motion detection)
        self._camera_awake = False

        # Motion wake control
        self._motion_wake_enabled = True

        # Always-on mode for mains-powered cameras (keep streaming permanently)
        self._always_on = bool(config.get("always_on", False))
        self._snapshot_fail_logged = False

        # Battery state (populated if/when battery data is received)
        self._battery_percent: int | None = None
        self._battery_charging: bool = False

        # Background thread
        self._thread: threading.Thread | None = None
        self._running = False
        self._protocol: HomeVProtocol | None = None

        # Manual wake trigger
        self._wake_event = threading.Event()

        # Listeners
        self._motion_callbacks: list[Callable[[], None]] = []
        self._update_callbacks: list[Callable[[], None]] = []

        # One MPEG-TS output per lens (lens 2 only used by dual-lens cameras)
        self._outputs: list[StreamOutput] = [
            StreamOutput(self._device_uuid, 0),
            StreamOutput(self._device_uuid, 1),
        ]
        # Dual-lens detection: header byte that tells the lenses apart
        self._dual_lens = False
        self._lens_pos: int | None = None
        self._lens_values: list[int] = []
        self._lens_checked = False  # lens check done once per HA run
        # Decryption layout, found by testing variants on the first keyframe
        self._dec_variant: dict = dict(self._DEFAULT_DEC_VARIANT)
        self._dec_calibrated = False
        self._dec_calib_tries = 0

        # Lens-2 search: extra VIDEO_REQ found by trying variants (persisted)
        extra = config.get("extra_video_req")
        self._extra_video_req: list[int] | None = list(extra) if extra else None
        self._lens_search_requested = False
        self._search_collect = False
        self._search_seen: set = set()
        self._persist_cb: Callable[[dict], None] | None = None
        # Lens switching (one picture stream, the camera switches lenses):
        # request that switches to lens 1 / lens 2, found by the search
        reqs = config.get("lens_requests") or {}
        self._lens_requests: dict[int, list[int]] = {int(k): list(v) for k, v in reqs.items()}
        self._active_lens: int = int(config.get("active_lens", 0))
        self._lens_switch_pending = False

    @property
    def available(self) -> bool:
        return self._available

    @property
    def latest_image(self) -> bytes | None:
        return self._outputs[0].latest_image

    def lens_image(self, lens: int) -> bytes | None:
        """Latest JPEG snapshot of one lens."""
        return self._outputs[lens].latest_image

    def lens_stream_port(self, lens: int) -> int:
        """TCP port of the MPEG-TS stream of one lens."""
        return self._outputs[lens].port

    @property
    def dual_lens(self) -> bool:
        """True once a second lens was found in the video data."""
        return self._dual_lens

    @property
    def motion_detected(self) -> bool:
        return self._motion_detected

    @property
    def motion_type(self) -> str:
        return self._motion_type

    @property
    def device_uuid(self) -> str:
        return self._device_uuid

    @property
    def device_id(self) -> int:
        return self._device_id

    @property
    def stream_port(self) -> int:
        """TCP port for the MPEG-TS stream server."""
        return self._outputs[0].port

    @property
    def camera_awake(self) -> bool:
        """Return True if the camera is currently awake (streaming or handshaking)."""
        return self._camera_awake

    @property
    def motion_wake_enabled(self) -> bool:
        """Return True if motion detection should wake the camera."""
        return self._motion_wake_enabled

    @property
    def motion_timeout(self) -> int:
        """Return the current motion timeout in seconds."""
        return self._motion_timeout

    @property
    def battery_percent(self) -> int | None:
        """Return battery percentage (0-100) or None if unknown."""
        return self._battery_percent

    @property
    def battery_charging(self) -> bool:
        """Return True if the battery is charging."""
        return self._battery_charging

    def set_motion_wake_enabled(self, enabled: bool) -> None:
        """Enable or disable camera wake on motion detection."""
        self._motion_wake_enabled = enabled
        _LOGGER.info("Motion wake %s for %s", "enabled" if enabled else "disabled", self._device_uuid)
        self._fire_update()

    def set_motion_timeout(self, timeout: int) -> None:
        """Set the motion timeout in seconds."""
        self._motion_timeout = max(10, min(timeout, 600))
        _LOGGER.info("Motion timeout set to %ds for %s", self._motion_timeout, self._device_uuid)
        self._fire_update()

    @property
    def always_on(self) -> bool:
        """Return True if the camera should stream permanently."""
        return self._always_on

    def set_always_on(self, enabled: bool) -> None:
        """Enable/disable permanent streaming (for cameras with power supply)."""
        self._always_on = enabled
        _LOGGER.info("Always-on %s for %s", "enabled" if enabled else "disabled", self._device_uuid)
        if enabled:
            self._wake_event.set()
        self._fire_update()

    def set_persist_callback(self, cb: Callable[[dict], None]) -> None:
        """Callback (run in the HA loop) that stores values in the config entry."""
        self._persist_cb = cb

    @property
    def lens_options(self) -> list[int]:
        """Lenses that can be switched to (indexes into lens_requests)."""
        return sorted(self._lens_requests)

    @property
    def active_lens(self) -> int:
        return self._active_lens

    def set_active_lens(self, lens: int) -> None:
        """Switch the picture to another lens (needs a found request)."""
        if lens not in self._lens_requests:
            return
        self._active_lens = lens
        self._lens_switch_pending = True
        if self._persist_cb and not self.hass.loop.is_closed():
            self.hass.loop.call_soon_threadsafe(self._persist_cb, {"active_lens": lens})
        self._wake_event.set()
        self._fire_update()

    def search_lens2(self) -> None:
        """Try video-request variants until a second picture stream shows up."""
        self._lens_search_requested = True
        self._wake_event.set()
        _LOGGER.info("Lens-2 search requested for %s", self._device_uuid)

    def _notify(self, message: str) -> None:
        """Show a persistent notification in Home Assistant."""
        if self.hass.loop.is_closed():
            return
        from homeassistant.components import persistent_notification

        self.hass.loop.call_soon_threadsafe(
            persistent_notification.async_create, self.hass, message,
            "Virtavo: Linse 2 suchen", f"home_v_lens2_{self._device_uuid}",
        )

    def wake_camera(self) -> None:
        """Trigger a manual camera wake (same as motion detection)."""
        self._wake_event.set()
        _LOGGER.info("Manual wake requested for %s", self._device_uuid)

    def register_motion_callback(self, cb: Callable[[], None]) -> Callable[[], None]:
        """Register a callback for motion events. Returns unregister function."""
        self._motion_callbacks.append(cb)
        return lambda: self._motion_callbacks.remove(cb)

    def register_update_callback(self, cb: Callable[[], None]) -> Callable[[], None]:
        """Register a callback for state updates. Returns unregister function."""
        self._update_callbacks.append(cb)
        return lambda: self._update_callbacks.remove(cb)

    def _fire_motion(self) -> None:
        """Notify motion listeners from background thread."""
        if self.hass.loop.is_closed():
            return
        for cb in self._motion_callbacks:
            self.hass.loop.call_soon_threadsafe(cb)

    def _fire_update(self) -> None:
        """Notify update listeners from background thread."""
        if self.hass.loop.is_closed():
            return
        for cb in self._update_callbacks:
            self.hass.loop.call_soon_threadsafe(cb)

    async def async_start(self) -> None:
        """Start the background watch loop."""
        if self._running:
            return
        self._running = True
        # Start idle stream immediately so Frigate always has a valid signal
        self._outputs[0].start(idle=True)
        self._outputs[1].start(idle=False)
        self._thread = threading.Thread(
            target=self._watch_loop, name=f"home_v_{self._device_uuid}", daemon=True
        )
        self._thread.start()
        _LOGGER.info("Started Home V coordinator for %s", self._device_uuid)

    async def async_stop(self) -> None:
        """Stop the background watch loop."""
        self._running = False
        for out in self._outputs:
            out.stop()
        if self._thread:
            self._thread.join(timeout=15)
            self._thread = None
        self._available = False
        _LOGGER.info("Stopped Home V coordinator for %s", self._device_uuid)

    # ------------------------------------------------------------------
    # Snapshot conversion
    # ------------------------------------------------------------------

    def _h264_to_jpeg(self, h264_data: bytes, codec: str = "h264") -> bytes | None:
        """Convert raw H264/H265 frame data to JPEG using ffmpeg."""
        try:
            proc = subprocess.run(
                [
                    "ffmpeg", "-hide_banner", "-loglevel", "error",
                    "-err_detect", "ignore_err",
                    "-f", codec,
                    "-probesize", "5000000",
                    "-i", "pipe:0",
                    "-frames:v", "1",
                    "-update", "1",
                    "-f", "image2pipe",
                    "-vcodec", "mjpeg",
                    "-q:v", "5",
                    "pipe:1",
                ],
                input=h264_data,
                capture_output=True,
                timeout=15,
            )
            if proc.stdout:
                self._snapshot_fail_logged = False
                return proc.stdout
            if not self._snapshot_fail_logged:
                self._snapshot_fail_logged = True
                _LOGGER.warning(
                    "Snapshot conversion failed (codec=%s, %d bytes): %s",
                    codec, len(h264_data),
                    proc.stderr.decode(errors="ignore")[-500:],
                )
        except (subprocess.TimeoutExpired, FileNotFoundError, Exception) as e:
            _LOGGER.warning("ffmpeg conversion failed: %s", e)
        return None

    # ------------------------------------------------------------------
    # Main watch loop (runs in background thread)
    # ------------------------------------------------------------------

    def _watch_loop(self) -> None:
        """Main event loop: login, listen for events, stream on motion."""
        _LOGGER.debug("Watch loop starting for %s", self._device_uuid)

        while self._running:
            try:
                self._run_session()
            except Exception as e:
                _LOGGER.error("Session error: %s", e)

            if self._running:
                self._available = False
                self._fire_update()
                _LOGGER.info("Reconnecting in 30s...")
                for _ in range(30):
                    if not self._running:
                        return
                    time.sleep(1)

        self._available = False
        self._fire_update()

    def _run_session(self) -> None:
        """Single session: login → relay → event loop."""
        protocol = HomeVProtocol(
            account=self._account,
            password_md5=self._password_md5,
            device_uuid=self._device_uuid,
            device_id=self._device_id,
        )
        self._protocol = protocol

        if not protocol.full_login():
            _LOGGER.error("Login failed")
            return

        mgr_sock = protocol.mgr_sock
        relay_sock = protocol.connect_relay()
        if not relay_sock:
            _LOGGER.error("Relay connection failed")
            if mgr_sock:
                mgr_sock.close()
            return

        self._available = True
        self._fire_update()
        _LOGGER.info("Connected and listening for events on %s", self._device_uuid)

        # Pre-compute DES keys
        do_decrypt = _HAS_DES
        primes = des_subkeys = None
        if do_decrypt:
            try:
                username = self._account.replace("#virtavo#", "").lower()
                first_key = username[:6] + str(self._device_id)
                _code1 = pw_seEncryption(first_key, "default_ori")
                _code2 = pw_seEncryption(_code1, "pro_final")
                _code3 = pw_seEncryption(_code2, "extention")
                primes = [3, 5, 7, 11, 13, 17, 19, 23]
                des_keys = compute_des_keys(_code1, _code2, _code3)
                des_subkeys = [des_set_key(k) for k in des_keys]
            except Exception:
                do_decrypt = False

        dev = self._device_id
        uid = protocol.user_id
        tag = SERVER_TAG_RELAY

        watch_state = self._W_IDLE
        motion_deadline = 0.0
        initial_grab = True
        p2p: dict = {}

        data_sock: socket.socket | None = None
        stream_thread: threading.Thread | None = None
        stream_active = False
        stream_active_lock = threading.Lock()
        probe_pkt = None
        params_pkt = None

        # Accumulated keyframe data for JPEG conversion
        self._keyframe_buf: bytearray = bytearray()
        self._keyframe_ready = False

        last_relay_rx = time.time()
        relay_reconnect_count = 0
        last_always_on_wake = 0.0

        def _send_video_req(words: list[int]) -> None:
            body = struct.pack("<11I", *(list(words) + [0] * 11)[:11])
            fb = build_fwd_payload(dev, uid, 0x2C, Cmd.INNER_VIDEO_REQ, body)
            try:
                relay_sock.sendall(build_packet(Cmd.P2P_RELAY_FWD, tag, fb))
            except Exception:  # noqa: BLE001
                pass

        search: dict | None = None

        def _send_p2p_setup() -> dict:
            nonlocal p2p
            p2p = protocol.send_p2p_setup(relay_sock)
            return p2p

        def _begin_udp_streaming():
            nonlocal data_sock, stream_thread, stream_active, probe_pkt, params_pkt
            nonlocal watch_state, motion_deadline

            # Keep idle stream running until the live muxer actually
            # starts producing data (first keyframe in UDP worker).
            # This avoids a gap where Frigate gets no MPEG-TS at all.

            data_host = p2p.get("data_host")
            data_port_val = p2p.get("data_port")
            if not data_host:
                data_host, data_port_val = RELAY_SERVERS[1]

            # Send VIDEO_REQ
            video_req = struct.pack("<I", 9) + b"\x00" * 40
            fwd_body = build_fwd_payload(dev, uid, 0x2C, Cmd.INNER_VIDEO_REQ, video_req)
            pkt = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
            relay_sock.sendall(pkt)
            p2p["video_req_sent"] = 1

            # Background key exchange
            kx_thread = threading.Thread(target=protocol.do_key_exchange, daemon=True)
            kx_thread.start()

            # UDP data channel
            data_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            data_sock.settimeout(2)

            probe_payload = build_data_probe_payload(dev, uid)
            probe_pkt = build_packet(Cmd.RELAY_DATA_PROBE, tag, probe_payload)
            params_payload = build_data_params_payload(uid, dev)
            params_pkt = build_packet(Cmd.RELAY_DATA_PARAMS, tag, params_payload)

            for _ in range(3):
                data_sock.sendto(probe_pkt, (data_host, data_port_val))
            for _ in range(2):
                data_sock.sendto(params_pkt, (data_host, data_port_val))
            time.sleep(0.04)
            for _ in range(3):
                data_sock.sendto(probe_pkt, (data_host, data_port_val))
            for _ in range(2):
                data_sock.sendto(params_pkt, (data_host, data_port_val))

            # Wait for DATA_READY
            for _ in range(20):
                try:
                    resp_data, _ = data_sock.recvfrom(4096)
                    resp = parse_packet(resp_data)
                    if resp and resp["cmd"] == Cmd.RELAY_DATA_READY:
                        break
                except socket.timeout:
                    break

            # Session init
            init_body = struct.pack("<IIII", 0, uid, 0, dev)
            init_pkt = build_packet(Cmd.RELAY_DATA_INIT, tag, init_body)
            data_sock.sendto(init_pkt, (data_host, data_port_val))
            try:
                data_sock.recvfrom(4096)
            except socket.timeout:
                pass

            # Second VIDEO_REQ
            video_req2 = struct.pack("<I", 0x12) + b"\x00" * 40
            fwd_body2 = build_fwd_payload(dev, uid, 0x2C, Cmd.INNER_VIDEO_REQ, video_req2)
            pkt2 = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body2)
            relay_sock.sendall(pkt2)
            p2p["video_req_sent"] = 2

            # Extra request found by the lens-2 search
            if self._extra_video_req:
                _send_video_req(self._extra_video_req)
            if self._active_lens in self._lens_requests:
                _send_video_req(self._lens_requests[self._active_lens])

            # Start UDP thread
            with stream_active_lock:
                stream_active = True

            stream_thread = threading.Thread(
                target=self._udp_worker,
                args=(
                    data_sock, data_host, data_port_val,
                    probe_pkt, params_pkt, dev, uid, tag,
                    stream_active_lock, relay_sock,
                    do_decrypt, primes, des_subkeys,
                ),
                daemon=True,
            )
            self._stream_active = True
            stream_thread.start()

            watch_state = self._W_STREAMING
            self._camera_awake = True
            self._fire_update()
            if initial_grab:
                motion_deadline = time.time() + 10
            _LOGGER.debug("Streaming started")

        def _end_streaming():
            nonlocal watch_state, stream_active, data_sock, stream_thread, initial_grab
            self._stream_active = False
            with stream_active_lock:
                stream_active = False
            if stream_thread:
                stream_thread.join(timeout=5)
                stream_thread = None
            if data_sock:
                try:
                    data_sock.close()
                except Exception:
                    pass
                data_sock = None
            # Stop live muxer, start idle stream on the same connection.
            # Both use libx264 with matching settings so no SPS/PPS mismatch.
            self._outputs[0].go_idle()
            if self._dual_lens:
                self._outputs[1].go_idle()
            else:
                self._outputs[1].stop_muxer()
            watch_state = self._W_IDLE
            self._camera_awake = False
            if initial_grab:
                initial_grab = False
                _LOGGER.debug("Initial frame captured")
            else:
                _LOGGER.debug("Stream stopped")

        # Set up sockets for select()
        sockets = [s for s in [mgr_sock, relay_sock] if s]
        for s in sockets:
            s.setblocking(False)

        last_hb_relay = time.time()
        last_hb_mgr = time.time()
        hb_interval_mgr = 20
        hb_interval_relay = 15
        relay_stale_timeout = 60
        recv_buffers: dict[int, bytes] = {id(s): b"" for s in sockets}

        # Grab initial frame
        _LOGGER.debug("Waking camera for initial frame...")
        _send_p2p_setup()
        watch_state = self._W_HANDSHAKING

        try:
            while self._running:
                active_socks = [s for s in sockets if s is not None]
                if not active_socks:
                    break
                readable, _, errored = select.select(active_socks, [], active_socks, 1.0)
                now = time.time()

                # Heartbeats
                if mgr_sock in sockets and now - last_hb_mgr >= hb_interval_mgr:
                    try:
                        hb = build_packet(Cmd.HEARTBEAT, SERVER_TAG_MGR_19000, b"\x00" * 8)
                        mgr_sock.sendall(hb)
                        last_hb_mgr = now
                    except Exception:
                        sockets.remove(mgr_sock)
                        mgr_sock = None

                if relay_sock in sockets and now - last_hb_relay >= hb_interval_relay:
                    try:
                        hb = build_packet(Cmd.HEARTBEAT, SERVER_TAG_MGR_19001, b"\x00" * 8)
                        relay_sock.sendall(hb)
                        last_hb_relay = now
                    except Exception:
                        sockets.remove(relay_sock)
                        relay_sock = None

                for s in errored:
                    if s in sockets:
                        sockets.remove(s)
                    if s is mgr_sock:
                        mgr_sock = None
                    elif s is relay_sock:
                        relay_sock = None

                # Stale relay detection
                if relay_sock and now - last_relay_rx > relay_stale_timeout:
                    _LOGGER.warning("Relay stale (%ds no data), reconnecting", relay_stale_timeout)
                    try:
                        if relay_sock in sockets:
                            sockets.remove(relay_sock)
                        relay_sock.close()
                    except Exception:
                        pass
                    relay_sock = None

                # Auto-reconnect relay
                if relay_sock is None:
                    if watch_state == self._W_STREAMING:
                        _end_streaming()
                    elif watch_state == self._W_HANDSHAKING:
                        watch_state = self._W_IDLE

                    relay_reconnect_count += 1
                    if relay_reconnect_count > 50:
                        _LOGGER.error("Too many relay reconnect failures")
                        break

                    wait = min(5 * relay_reconnect_count, 30)
                    _LOGGER.info("Reconnecting relay (attempt #%d, wait %ds)", relay_reconnect_count, wait)
                    time.sleep(wait)
                    if not self._running:
                        break

                    new_relay = protocol.connect_relay()
                    if new_relay:
                        relay_sock = new_relay
                        relay_sock.setblocking(False)
                        sockets.append(relay_sock)
                        recv_buffers[id(relay_sock)] = b""
                        last_hb_relay = time.time()
                        last_relay_rx = time.time()
                        relay_reconnect_count = 0
                        self._available = True
                        self._fire_update()
                    else:
                        continue

                # Manual wake check
                if self._wake_event.is_set():
                    self._wake_event.clear()
                    self._camera_awake = True
                    self._fire_update()
                    motion_deadline = now + self._motion_timeout
                    if watch_state == self._W_IDLE:
                        _send_p2p_setup()
                        watch_state = self._W_HANDSHAKING
                    elif watch_state == self._W_STREAMING:
                        pass  # extend deadline only

                # Watchdog: the UDP worker ended (no data from the camera) or the
                # live video stalled. Without this the coordinator stayed in
                # STREAMING forever (always-on kept extending the deadline),
                # the live muxer got no input and the camera showed no image.
                if watch_state == self._W_STREAMING:
                    worker_dead = stream_thread is not None and not stream_thread.is_alive()
                    out0 = self._outputs[0]
                    stalled = out0.live and time.monotonic() - out0.last_video_time > 20
                    if worker_dead or stalled:
                        _LOGGER.warning(
                            "Video from %s %s — restarting the stream",
                            self._device_uuid,
                            "stopped (no data)" if worker_dead else "stalled for 20 s",
                        )
                        _end_streaming()
                        self._camera_awake = False
                        self._fire_update()
                        last_always_on_wake = now

                # Lens switch requested via the "Aktive Linse" select
                if self._lens_switch_pending and watch_state == self._W_STREAMING:
                    self._lens_switch_pending = False
                    req = self._lens_requests.get(self._active_lens)
                    if req:
                        _send_video_req(req)
                        _LOGGER.info("Switched to lens %d (request %s)", self._active_lens + 1, req[:3])

                # Lens-2 search (one variant every 8 s while streaming)
                if search is None and self._lens_search_requested and watch_state == self._W_STREAMING:
                    self._lens_search_requested = False
                    search = {"i": -1, "t": now, "base": set(), "cands": [],
                              "views": [], "cur": 0, "to_view": {}}
                    self._search_seen = set()
                    self._search_collect = True
                    self._notify("Suche läuft … das dauert etwa 2–3 Minuten. Die Kamera kann dabei kurz ruckeln.")
                if search is not None:
                    if watch_state != self._W_STREAMING:
                        search["t"] = now  # pause while reconnecting
                    elif now - search["t"] >= 8:
                        seen = set(self._search_seen)
                        vec = self._view_vec()
                        if search["i"] < 0:
                            search["base"] = seen
                            search["views"] = [vec] if vec else []
                            _LOGGER.info("Lens-2 search baseline: %s", sorted(seen))
                        else:
                            words = self._LENS2_VARIANTS[search["i"]]
                            new = seen - search["base"]
                            both = bool(seen & search["base"])
                            _LOGGER.info("Lens-2 search variant %s: new=%s old_still_there=%s",
                                         words[:3], sorted(new), both)
                            # Did the picture switch to another view?
                            if vec and search["views"]:
                                d_cur = self._view_dist(vec, search["views"][search["cur"]])
                                if d_cur > self._VIEW_CHANGE:
                                    dists = [self._view_dist(vec, v) for v in search["views"]]
                                    best_i = min(range(len(dists)), key=lambda k: dists[k])
                                    if dists[best_i] > self._VIEW_CHANGE:
                                        search["views"].append(vec)
                                        best_i = len(search["views"]) - 1
                                    search["cur"] = best_i
                                    search["to_view"].setdefault(best_i, list(words))
                                _LOGGER.info("Lens-2 search variant %s: picture difference %.0f -> view %d",
                                             words[:3], d_cur, search["cur"] + 1)
                            new_hdr = {k for k in new if k.startswith("c")}
                            if new_hdr and both:
                                self._extra_video_req = list(words)
                                self._lens_checked = False
                                if self._persist_cb and not self.hass.loop.is_closed():
                                    self.hass.loop.call_soon_threadsafe(
                                        self._persist_cb, {"extra_video_req": list(words)})
                                self._notify(
                                    f"Gefunden! Mit der Anfrage {words[:3]} schickt die Kamera ein zweites Bild. "
                                    "Der Stream startet neu; danach erscheint die Kamera „Linse 2“.")
                                search = None
                                self._search_collect = False
                                _end_streaming()
                                last_always_on_wake = 0.0
                                continue
                            if new:
                                search["cands"].append((words[:3], sorted(new)))
                        if search is not None:
                            search["i"] += 1
                            if search["i"] >= len(self._LENS2_VARIANTS):
                                self._search_collect = False
                                to_view = search["to_view"]
                                if len(search["views"]) >= 2 and to_view:
                                    # A view seen at the start but never switched back to
                                    # gets the plain stream request (what started it)
                                    for k in range(len(search["views"])):
                                        to_view.setdefault(k, [9])
                                    self._lens_requests = {k: v for k, v in to_view.items() if k < 2}
                                    self._active_lens = search["cur"] if search["cur"] < 2 else 0
                                    if self._persist_cb and not self.hass.loop.is_closed():
                                        self.hass.loop.call_soon_threadsafe(self._persist_cb, {
                                            "lens_requests": {str(k): v for k, v in self._lens_requests.items()},
                                            "active_lens": self._active_lens,
                                        })
                                    msg = ("Gefunden! Die Kamera schaltet zwischen den Linsen um "
                                           f"(Linse 1 = Bild beim Start der Suche: Anfrage {self._lens_requests.get(0, [])[:3]}, "
                                           f"Linse 2: Anfrage {self._lens_requests.get(1, [])[:3]}). "
                                           "Umschalten geht jetzt mit der Auswahl „Aktive Linse“.")
                                    _LOGGER.info("Lens-2 search finished: %s", msg)
                                    self._notify(msg)
                                    self._fire_update()
                                    search = None
                                    _end_streaming()
                                    last_always_on_wake = 0.0
                                    continue
                                msg = "Keine Variante hat ein zweites Bild oder eine andere Linse gebracht."
                                if search["cands"]:
                                    msg += " Bei diesen Anfragen hat die Kamera aber auf ein anderes Bild umgeschaltet: " + \
                                        "; ".join(f"{w} → {n}" for w, n in search["cands"])
                                _LOGGER.info("Lens-2 search finished: %s", msg)
                                self._notify(msg)
                                search = None
                                # Back to the normal stream
                                _end_streaming()
                                last_always_on_wake = 0.0
                            else:
                                _send_video_req(self._LENS2_VARIANTS[search["i"]])
                                self._search_seen = set()
                                search["t"] = now

                # Always-on: keep the stream alive / re-wake when idle
                # (at most every 10 s, so a camera that does not answer is not hammered)
                if self._always_on and not initial_grab:
                    if watch_state == self._W_STREAMING:
                        motion_deadline = max(motion_deadline, now + 60)
                    elif (watch_state == self._W_IDLE and not self._wake_event.is_set()
                          and now - last_always_on_wake >= 10):
                        last_always_on_wake = now
                        self._wake_event.set()

                # Streaming timeout
                if watch_state == self._W_STREAMING and now > motion_deadline:
                    _end_streaming()
                    self._motion_detected = False
                    self._camera_awake = False
                    self._fire_update()

                # Handshake timeout / completion
                if watch_state == self._W_HANDSHAKING:
                    elapsed = now - p2p.get("start_time", now)
                    if elapsed > 30:
                        watch_state = self._W_IDLE
                    elif protocol.p2p_complete(p2p):
                        _begin_udp_streaming()

                # Process data
                for s in readable:
                    try:
                        data = s.recv(8192)
                        if not data:
                            if s in sockets:
                                sockets.remove(s)
                            if s is mgr_sock:
                                mgr_sock = None
                            elif s is relay_sock:
                                relay_sock = None
                            continue
                    except (BlockingIOError, ConnectionError):
                        continue

                    if s is relay_sock:
                        last_relay_rx = now

                    buf = recv_buffers.get(id(s), b"") + data
                    pos = 0
                    while pos < len(buf):
                        idx = buf.find(MAGIC, pos)
                        if idx == -1 or idx + 16 > len(buf):
                            break
                        cmd_id = struct.unpack_from("<I", buf, idx + 4)[0]
                        total_len = struct.unpack_from("<I", buf, idx + 12)[0]
                        if total_len < 16:
                            total_len = 16
                        if idx + total_len > len(buf):
                            break
                        body = buf[idx + 16: idx + total_len]

                        self._handle_packet(
                            cmd_id, body, dev, uid, tag,
                            relay_sock, watch_state, p2p,
                            now, data_sock, probe_pkt, params_pkt,
                        )

                        # ALARM_PUSH handling (must update outer variables)
                        if cmd_id == Cmd.ALARM_PUSH:
                            parsed = parse_alarm_push(body, dev)
                            if parsed:
                                atype = alarm_type_str(parsed["alarm_type"])
                                self._motion_detected = True
                                self._motion_type = atype
                                self._last_motion_time = now
                                self._fire_motion()
                                self._fire_update()
                                _LOGGER.info("Motion detected: %s", atype)

                            # Only wake camera if motion wake is enabled
                            if self._motion_wake_enabled:
                                motion_deadline = now + self._motion_timeout
                                if watch_state == self._W_IDLE:
                                    self._camera_awake = True
                                    self._fire_update()
                                    _send_p2p_setup()
                                    watch_state = self._W_HANDSHAKING
                                elif watch_state == self._W_STREAMING:
                                    pass  # timer already extended above

                        # P2P signaling
                        elif cmd_id == Cmd.P2P_KEEPALIVE and watch_state in (self._W_HANDSHAKING, self._W_STREAMING):
                            if not p2p.get("got_keepalive"):
                                p2p["got_keepalive"] = True
                            if p2p.get("setup_85_count", 0) < 3:
                                p85 = build_p2p_setup85_payload(dev, uid)
                                pk = build_packet(Cmd.P2P_SETUP_85, SERVER_TAG_MGR_19000, p85)
                                relay_sock.sendall(pk)
                                p2p["setup_85_count"] = p2p.get("setup_85_count", 0) + 1
                            inner = struct.pack("<II", dev, uid)
                            fwd_body = build_fwd_payload(dev, uid, 8, Cmd.INNER_PUNCH_98, inner)
                            pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                            relay_sock.sendall(pk)
                            if p2p.get("relay_open_sent", 0) < 3:
                                ts_now = int(time.time())
                                ro = build_relay_open_payload(dev, uid, 0x15F91, ts_now)
                                pk = build_packet(Cmd.P2P_RELAY_OPEN, tag, ro)
                                relay_sock.sendall(pk)
                                p2p["relay_open_sent"] = p2p.get("relay_open_sent", 0) + 1

                        elif cmd_id == Cmd.P2P_PUNCH_RESULT and watch_state == self._W_HANDSHAKING:
                            inner = struct.pack("<II", dev, uid)
                            for inner_cmd in (Cmd.INNER_RELAY_09, Cmd.INNER_FWD_CA, Cmd.INNER_RCV_C8):
                                fwd_body = build_fwd_payload(dev, uid, 8, inner_cmd, inner)
                                pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                relay_sock.sendall(pk)

                        elif cmd_id == Cmd.P2P_DEVICE_INFO and watch_state == self._W_HANDSHAKING:
                            payload71 = b"\x00" * 4 + struct.pack("<II", dev, uid)
                            pk = build_packet(Cmd.P2P_SETUP_71, SERVER_TAG_MGR_19000, payload71)
                            relay_sock.sendall(pk)
                            if not p2p.get("probe_sent"):
                                inner_data = struct.pack("<II", dev, uid) + struct.pack("<I", 1) + b"\x00" * 204
                                fwd_body = build_fwd_payload(dev, uid, 0xDC, Cmd.INNER_PROBE_34, inner_data)
                                pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                relay_sock.sendall(pk)
                                p2p["probe_sent"] = True

                        elif cmd_id == Cmd.P2P_CHANNEL_INFO and watch_state in (self._W_HANDSHAKING, self._W_STREAMING):
                            p2p["got_channel_info"] = True
                            fwd_body = build_fwd_payload(dev, uid, 0, Cmd.INNER_CONFIRM_D4, b"")
                            pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                            relay_sock.sendall(pk)
                            p85 = build_p2p_setup85_payload(dev, uid)
                            pk = build_packet(Cmd.P2P_SETUP_85, SERVER_TAG_MGR_19000, p85)
                            relay_sock.sendall(pk)

                        elif cmd_id == Cmd.P2P_READY and watch_state in (self._W_HANDSHAKING, self._W_STREAMING):
                            p2p["got_ready"] = True
                            p85 = build_p2p_setup85_payload(dev, uid)
                            pk = build_packet(Cmd.P2P_SETUP_85, SERVER_TAG_MGR_19000, p85)
                            relay_sock.sendall(pk)
                            if not p2p.get("session_sent"):
                                inner_sess = struct.pack("<II", dev, uid) + struct.pack("<I", 0x7F) + b"\x00" * 136
                                fwd_body = build_fwd_payload(dev, uid, 148, Cmd.INNER_SESSION_6D, inner_sess)
                                pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                relay_sock.sendall(pk)
                                p2p["session_sent"] = True
                                inner_data = struct.pack("<II", dev, uid) + struct.pack("<I", 1) + b"\x00" * 204
                                fwd_body = build_fwd_payload(dev, uid, 0xDC, Cmd.INNER_PROBE_34, inner_data)
                                pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                relay_sock.sendall(pk)
                                inner49 = struct.pack("<II", dev, uid) + struct.pack("<I", 1) + b"\x00" * 204
                                fwd_body = build_fwd_payload(dev, uid, 0xDC, Cmd.INNER_PROBE_49, inner49)
                                pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                relay_sock.sendall(pk)
                                # Request device config status (alarm mode, timeout)
                                status_data = struct.pack("<II", dev, uid)
                                fwd_body = build_fwd_payload(dev, uid, 8, Cmd.INNER_STATUS_REQ, status_data)
                                pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                relay_sock.sendall(pk)
                                # Request battery level (0x1776D sub_cmd 0x7F)
                                batt_data = struct.pack("<II", dev, uid) + struct.pack("<I", 0x7F) + b"\x00" * 136
                                fwd_body = build_fwd_payload(dev, uid, 148, Cmd.INNER_SESSION_6D, batt_data)
                                pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                relay_sock.sendall(pk)
                                payload71 = b"\x00" * 4 + struct.pack("<II", dev, uid)
                                pk = build_packet(Cmd.P2P_SETUP_71, SERVER_TAG_MGR_19000, payload71)
                                relay_sock.sendall(pk)

                        elif cmd_id == Cmd.P2P_RELAY_INFO and watch_state in (self._W_HANDSHAKING, self._W_STREAMING):
                            p2p["got_relay_info"] = p2p.get("got_relay_info", 0) + 1
                            if p2p["got_relay_info"] <= 2:
                                ts_now = int(time.time())
                                ro = build_relay_open_payload(dev, uid, 0x15F91, ts_now)
                                pk = build_packet(Cmd.P2P_RELAY_OPEN, tag, ro)
                                relay_sock.sendall(pk)
                                payload5d = b"\x00" * 4 + struct.pack("<II", dev, uid)
                                payload5d += struct.pack("<III", 2, 1, 0)
                                pk = build_packet(Cmd.P2P_SETUP_5D, SERVER_TAG_MGR_19000, payload5d)
                                relay_sock.sendall(pk)

                        elif cmd_id == Cmd.P2P_RELAY_RECV and watch_state in (self._W_HANDSHAKING, self._W_STREAMING):
                            if len(body) >= 20:
                                inner_cmd = struct.unpack_from("<I", body, 16)[0]
                                if inner_cmd == Cmd.INNER_RELAY_ACK:
                                    p2p["ack_seq"] = p2p.get("ack_seq", 0x3E9) + 1
                                    ack_data = struct.pack("<I", p2p["ack_seq"])
                                    fwd_body = build_fwd_payload(dev, uid, 4, Cmd.INNER_RELAY_ACK, ack_data)
                                    pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                    relay_sock.sendall(pk)
                                elif inner_cmd == Cmd.INNER_SESSION_6E:
                                    # Check if this is a battery response (sub_cmd 0x7F)
                                    inner_data = body[20:]
                                    sub_cmd = struct.unpack_from("<I", inner_data, 8)[0] if len(inner_data) >= 12 else 0
                                    if sub_cmd == 0x7F and len(inner_data) >= 20:
                                        # Battery data: u32 at offset 16
                                        # Bit 31 = charging flag, bits 0-14 = percentage
                                        raw_val = struct.unpack_from("<I", inner_data, 16)[0]
                                        battery_pct = raw_val & 0x7FFF
                                        is_charging = bool(raw_val & 0x80000000)
                                        if 0 <= battery_pct <= 100:
                                            self._battery_percent = battery_pct
                                            self._battery_charging = is_charging
                                            self._fire_update()
                                            _LOGGER.info(
                                                "Battery: %d%% %s",
                                                battery_pct,
                                                "(charging)" if is_charging else "",
                                            )
                                    else:
                                        # Session handshake response — continue P2P setup
                                        fwd_body = build_fwd_payload(dev, uid, 0, Cmd.INNER_CHANNEL_FE, b"")
                                        pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                        relay_sock.sendall(pk)
                                elif inner_cmd == Cmd.INNER_CHANNEL_FE:
                                    inner_sess = struct.pack("<II", dev, uid) + struct.pack("<I", 0x7F) + b"\x00" * 136
                                    fwd_body = build_fwd_payload(dev, uid, 148, Cmd.INNER_SESSION_6D, inner_sess)
                                    pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                    relay_sock.sendall(pk)
                                elif inner_cmd == Cmd.INNER_PING_09:
                                    fwd_body = build_fwd_payload(dev, uid, 0, Cmd.INNER_PING_09, b"")
                                    pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                    relay_sock.sendall(pk)
                                elif inner_cmd == Cmd.INNER_VIDEO_RSP:
                                    if data_sock and probe_pkt and params_pkt:
                                        dh = p2p.get("data_host") or RELAY_SERVERS[1][0]
                                        dp = p2p.get("data_port") or RELAY_SERVERS[1][1]
                                        try:
                                            data_sock.sendto(probe_pkt, (dh, dp))
                                            data_sock.sendto(params_pkt, (dh, dp))
                                        except Exception:
                                            pass
                                    if p2p.get("video_req_sent", 0) < 4:
                                        vr = struct.pack("<I", 0x12) + b"\x00" * 40
                                        fb = build_fwd_payload(dev, uid, 0x2C, Cmd.INNER_VIDEO_REQ, vr)
                                        pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fb)
                                        try:
                                            relay_sock.sendall(pk)
                                            p2p["video_req_sent"] = p2p.get("video_req_sent", 0) + 1
                                        except Exception:
                                            pass
                                elif inner_cmd == 0x16B4A:
                                    ts_now = int(time.time())
                                    ro = build_relay_open_payload(dev, uid, 0x15F94, ts_now)
                                    pk = build_packet(Cmd.P2P_RELAY_OPEN, tag, ro)
                                    relay_sock.sendall(pk)
                                    fwd_body = build_fwd_payload(dev, uid, 0, Cmd.INNER_READY_CF, b"")
                                    pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fwd_body)
                                    relay_sock.sendall(pk)
                                elif inner_cmd == Cmd.INNER_STATUS_RSP:
                                    # Device config response (alarm_mode, timeout) — NOT battery
                                    inner_data = body[20:]
                                    if len(inner_data) >= 16:
                                        alarm_mode = struct.unpack_from("<I", inner_data, 8)[0]
                                        timeout_val = struct.unpack_from("<I", inner_data, 12)[0]
                                        _LOGGER.debug(
                                            "Device config: alarm_mode=%d timeout=%ds",
                                            alarm_mode,
                                            timeout_val,
                                        )

                        elif cmd_id == 0x4F4E and watch_state in (self._W_HANDSHAKING, self._W_STREAMING):
                            if len(body) >= 30:
                                data_ip = socket.inet_ntoa(body[24:28])
                                data_port_v = struct.unpack_from(">H", body, 28)[0]
                                if data_port_v > 0:
                                    p2p["data_host"] = data_ip
                                    p2p["data_port"] = data_port_v

                        pos = idx + total_len
                    recv_buffers[id(s)] = buf[pos:]

        finally:
            # Cleanup
            self._stream_active = False
            for out in self._outputs:
                out.stop_muxer()
            with stream_active_lock:
                stream_active = False
            if stream_thread:
                stream_thread.join(timeout=5)
            if data_sock:
                try:
                    data_sock.close()
                except Exception:
                    pass
            for s in [mgr_sock, relay_sock]:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass

    def _handle_packet(self, cmd_id, body, dev, uid, tag,
                       relay_sock, watch_state, p2p,
                       now, data_sock, probe_pkt, params_pkt):
        """Placeholder for any additional packet processing."""
        pass

    # ------------------------------------------------------------------
    # Decryption (+ self-calibration of the encrypted-block layout)
    # ------------------------------------------------------------------

    # base: 0 = from the start code, 1 = after the start code, 2 = after the NAL header
    # hdr: "sei" = clear header size from the SEI, 0 = no clear header
    # len: "sei" = encrypted length from the SEI, "full" = whole NAL
    # p: "dec" = P-frames are decrypted too, "none" = only IDR frames
    # VIDEO_REQ payload variants (11 little-endian u32) tried by the lens-2 search.
    # The integration normally sends [9] and [0x12]; the guesses vary a
    # channel / stream word after the request type.
    _VIEW_CHANGE = 20.0  # mean gray difference that counts as another view

    _LENS2_VARIANTS = [
        [9, 1], [0x12, 1], [9, 0, 1], [0x12, 0, 1], [9, 1, 1], [0x12, 1, 1],
        [9, 2], [0x12, 2], [9, 3], [0x12, 3], [9, 0, 0, 1], [0x12, 0, 0, 1],
        [0x13], [0x13, 1], [0x11], [0x11, 1], [10, 1], [0x14, 1],
    ]

    _DEFAULT_DEC_VARIANT = {"base": 0, "hdr": "sei", "len": "sei", "p": "dec"}

    def _find_sei(self, frame_data, nals, h265: bool, st: dict) -> dict | None:
        """Read the 'PT' SEI with the encryption parameters (cached per lens)."""
        nal_hdr_size = 2 if h265 else 1
        sei_nal_type = 39 if h265 else 6
        for nal_off, nal_sc, nal_t, _ in nals:
            if nal_t != sei_nal_type:
                continue
            b = nal_off + nal_sc + nal_hdr_size
            if (b + 0x40 <= len(frame_data) and frame_data[b] == 0xF0
                    and frame_data[b + 1] >= 0x40 and bytes(frame_data[b + 2:b + 4]) == b"PT"):
                dword_3a = struct.unpack("<I", bytes(frame_data[b + 0x3A:b + 0x3E]))[0]
                st["sei"] = {
                    "header_size_idr": frame_data[b + 0x3E] * 8,
                    "header_size_non_idr": (dword_3a & 0x3F) << 3,
                    "extra_stride": (dword_3a >> 3) & 0xFFF8,
                    "total_enc_len": frame_data[b + 0x3F] << 6,
                }
            break
        return st["sei"]

    @staticmethod
    def _decrypt(frame_data, nals, sei: dict, h265: bool, v: dict, primes, des_subkeys) -> None:
        """Decrypt the first slice NAL of a frame in place, using layout v."""
        if v.get("none"):
            return
        slice_types = set(range(0, 22)) if h265 else {1, 5}
        for k, (nal_off, nal_sc, nal_t, _) in enumerate(nals):
            if nal_t not in slice_types:
                continue
            is_idr = (nal_t in (19, 20)) if h265 else (nal_t == 5)
            if not is_idr and v.get("p") == "none":
                return
            nal_end = nals[k + 1][0] if k + 1 < len(nals) else len(frame_data)
            base = nal_off
            if v.get("base") == 1:
                base += nal_sc
            elif v.get("base") == 2:
                base += nal_sc + (2 if h265 else 1)
            nal_len = (len(frame_data) if v.get("base", 0) == 0 else nal_end) - base
            length = nal_len if v.get("len") == "full" else min(sei["total_enc_len"], nal_len)
            if v.get("hdr", "sei") == "sei":
                hdr = sei["header_size_idr"] if is_idr else sei["header_size_non_idr"]
            else:
                hdr = 0
            decrypt_slice_oneblock(
                frame_data, base, length, primes, des_subkeys,
                header_size_raw=hdr, extra_stride=sei["extra_stride"],
            )
            return

    def _view_vec(self) -> bytes | None:
        """Tiny grayscale version (32x18) of the current lens-1 snapshot."""
        img = self._outputs[0].latest_image
        if not img:
            return None
        try:
            proc = subprocess.run(
                ["ffmpeg", "-hide_banner", "-loglevel", "error", "-i", "pipe:0",
                 "-vf", "scale=32:18,format=gray", "-f", "rawvideo", "pipe:1"],
                input=img, capture_output=True, timeout=10,
            )
        except Exception:  # noqa: BLE001
            return None
        return proc.stdout if len(proc.stdout) == 32 * 18 else None

    @staticmethod
    def _view_dist(a: bytes | None, b: bytes | None) -> float:
        if not a or not b:
            return 0.0
        # ignore the top rows (timestamp overlay)
        a, b = a[32 * 3:], b[32 * 3:]
        return sum(abs(x - y) for x, y in zip(a, b)) / len(a)

    @staticmethod
    def _score(data: bytes, codec: str, nframes: int) -> tuple[int, float, int]:
        """Decode up to nframes; return (frames decoded, stddev of last frame, error lines)."""
        w, h = 64, 36
        try:
            proc = subprocess.run(
                ["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", codec, "-i", "pipe:0",
                 "-frames:v", str(nframes), "-vf", f"scale={w}:{h},format=gray",
                 "-f", "rawvideo", "pipe:1"],
                input=data, capture_output=True, timeout=10,
            )
        except Exception:  # noqa: BLE001
            return 0, 0.0, 99
        n = len(proc.stdout) // (w * h)
        errors = len([l for l in proc.stderr.splitlines() if l.strip()])
        if n == 0:
            return 0, 0.0, errors
        px = proc.stdout[(n - 1) * w * h:n * w * h]
        mean = sum(px) / len(px)
        std = (sum((p - mean) ** 2 for p in px) / len(px)) ** 0.5
        return n, std, errors

    def _calibrate(self, calib: list, codec: str, primes, des_subkeys) -> None:
        """Find the decryption layout that turns the first keyframe into a picture."""
        self._dec_calib_tries += 1
        key_raw, key_nals, key_sei, h265 = calib[0]
        variants = [{"none": True}] + [
            {"base": b, "hdr": hd, "len": ln, "p": "dec"}
            for b in (0, 1, 2) for hd in ("sei", 0) for ln in ("sei", "full")
        ]

        def name(v):
            return "none" if v.get("none") else f"b{v['base']}/h{v['hdr']}/l{v['len']}"

        results = []
        for v in variants:
            d = bytearray(key_raw)
            self._decrypt(d, key_nals, key_sei, h265, v, primes, des_subkeys)
            n, std, err = self._score(bytes(d), codec, 1)
            results.append((v, n, std, err))
        best = max(results, key=lambda r: (r[1] > 0 and r[2] > 4.0, -r[3], r[2]))
        v_best = dict(best[0])
        ok = best[1] > 0 and best[2] > 4.0

        # P-frames: decrypt them too, or leave them alone?
        p_note = ""
        if ok and len(calib) > 1 and not v_best.get("none"):
            p_res = {}
            for pmode in ("dec", "none"):
                vv = dict(v_best, p=pmode)
                seq = bytearray()
                for raw, nals, sei, hh in calib:
                    d = bytearray(raw)
                    self._decrypt(d, nals, sei, hh, vv, primes, des_subkeys)
                    seq += d
                p_res[pmode] = self._score(bytes(seq), codec, len(calib))
            v_best["p"] = "none" if p_res["none"][2] < p_res["dec"][2] else "dec"
            p_note = " P-frames: " + ", ".join(
                f"{m}={r[0]}f/{r[2]}err" for m, r in p_res.items())

        _LOGGER.info(
            "Decryption calibration for %s (%s): %s -> %s%s",
            self._device_uuid, codec,
            " ".join(f"{name(v)}={n}f/sd{std:.0f}/{err}err" for v, n, std, err in results),
            f"using {name(v_best)} p={v_best.get('p', '-')}" if ok else "no variant gave a picture, keeping the default",
            p_note,
        )
        if ok:
            self._dec_variant = v_best
            self._dec_calibrated = True
        elif self._dec_calib_tries >= 3:
            self._dec_calibrated = True

    # ------------------------------------------------------------------
    # Dual-lens detection
    # ------------------------------------------------------------------

    # Offsets in the DEBU header that may tell two lenses apart:
    # conn_id (8-11) and the three bytes after the frame type (13-15).
    _LENS_CANDIDATE_POS = (8, 9, 10, 11, 13, 14, 15)
    _LENS_LEARN_FRAMES = 60
    _LENS_LEARN_MAX = 200

    def _lens_of(self, hdr: bytes) -> int:
        """Return the lens (0 or 1) a frame belongs to."""
        if not self._dual_lens or self._lens_pos is None:
            return 0
        try:
            return self._lens_values.index(hdr[self._lens_pos])
        except ValueError:
            return 0

    def _learn_lens(self, samples: list[tuple[bytes, bool, str]]) -> None:
        """Find the header byte that separates two lenses.

        samples: (header bytes 0-15, is_keyframe, parameter-set id) per frame.
        A byte qualifies when it takes exactly two values, each value has
        keyframes of its own and a fair share of the frames.
        """
        total = len(samples)
        summary = []
        found: tuple[int, list[int]] | None = None
        for pos in self._LENS_CANDIDATE_POS:
            counts: dict[int, int] = {}
            keys: dict[int, int] = {}
            order: list[int] = []
            for hdr, is_key, _ in samples:
                v = hdr[pos]
                if v not in counts:
                    order.append(v)
                counts[v] = counts.get(v, 0) + 1
                keys[v] = keys.get(v, 0) + (1 if is_key else 0)
            summary.append(
                f"b{pos}=" + ",".join(f"{v:02x}:{counts[v]}/{keys[v]}k" for v in order[:4])
                + ("…" if len(order) > 4 else "")
            )
            if (found is None and len(order) == 2
                    and all(counts[v] >= total * 0.1 and keys[v] >= 1 for v in order)):
                found = (pos, order)
        self._lens_checked = True
        param_sets = sorted({ps for _, _, ps in samples if ps})
        _LOGGER.info(
            "Lens check for %s over %d frames: %s; parameter sets: %s",
            self._device_uuid, total, " ".join(summary), param_sets or "none",
        )
        if found:
            self._lens_pos, self._lens_values = found
            self._dual_lens = True
            _LOGGER.info(
                "Dual-lens camera detected for %s (header byte %d: %s) — lens 2 gets its own camera entity",
                self._device_uuid, found[0], [f"{v:02x}" for v in found[1]],
            )
            self._fire_update()
        elif len(param_sets) >= 2:
            _LOGGER.warning(
                "%s sends %d different video parameter sets (maybe two lenses), "
                "but no header byte separates them — please report the 'Lens check' line",
                self._device_uuid, len(param_sets),
            )

    # ------------------------------------------------------------------
    # UDP video worker (runs in separate thread during streaming)
    # ------------------------------------------------------------------

    def _udp_worker(
        self, data_sock, data_host, data_port,
        probe_pkt, params_pkt, dev, uid, tag,
        stream_active_lock, relay_sock,
        do_decrypt, primes, des_subkeys,
    ):
        """Receive UDP video frames, split them per lens, feed muxers and snapshots."""
        frame_groups: dict[tuple[int, int], dict[int, DebuFrame]] = defaultdict(dict)
        audio_frame_groups: dict[int, dict[int, DebuFrame]] = defaultdict(dict)
        total_frames = 0
        no_data_count = 0

        # Per-lens state
        lens_state = [
            {"got_key": False, "codec": self._detected_codec, "sei": None,
             "snap": bytearray(), "snap_frames": 0, "frames": 0}
            for _ in self._outputs
        ]
        # Lens check once per HA run; video is held back until it is done so
        # frames of two lenses never get mixed into one stream.
        learn: list[tuple[bytes, bool, str]] | None = None if self._lens_checked else []
        learn_keys = 0
        # Decryption calibration: first keyframe + 6 frames, raw copies
        calib: list | None = None if self._dec_calibrated else []

        try:
            while getattr(self, "_stream_active", False):
                try:
                    data, addr = data_sock.recvfrom(65536)
                except socket.timeout:
                    no_data_count += 1
                    if no_data_count % 3 == 0:
                        data_sock.sendto(probe_pkt, (data_host, data_port))
                    if no_data_count % 5 == 0:
                        data_sock.sendto(params_pkt, (data_host, data_port))
                    if no_data_count == 10:
                        vr = struct.pack("<I", 9) + b"\x00" * 40
                        fb = build_fwd_payload(dev, uid, 0x2C, Cmd.INNER_VIDEO_REQ, vr)
                        pk = build_packet(Cmd.P2P_RELAY_FWD, tag, fb)
                        try:
                            relay_sock.sendall(pk)
                        except Exception:
                            pass
                    if no_data_count > 40:
                        break
                    continue

                no_data_count = 0
                pkt_parsed = parse_packet(data)
                if not pkt_parsed:
                    continue

                cmd = pkt_parsed["cmd"]

                if cmd == Cmd.RELAY_DATA_VIDEO:
                    frame = parse_debu_from_ccddeeff(pkt_parsed)
                    if not frame:
                        continue

                    # Audio goes to the first lens
                    if frame.frame_type == FRAME_TYPE_AUDIO:
                        audio_frame_groups[frame.frame_index][frame.frag_index] = frame
                        a_frags = audio_frame_groups[frame.frame_index]
                        if len(a_frags) >= frame.frag_total:
                            audio_data = bytearray()
                            for afi in range(frame.frag_total):
                                if afi in a_frags:
                                    audio_data.extend(a_frags[afi].payload)
                            del audio_frame_groups[frame.frame_index]
                            self._outputs[0].feed_audio(bytes(audio_data))
                        if len(audio_frame_groups) > 100:
                            audio_frame_groups.clear()
                        continue

                    gkey = (frame.conn_id, bytes(frame.frame_type_raw[1:4]), frame.frame_index)
                    frame_groups[gkey][frame.frag_index] = frame
                    frags = frame_groups[gkey]
                    if len(frags) < frame.frag_total:
                        if len(frame_groups) > 200:
                            # Drop incomplete frames that will never finish
                            for k in list(frame_groups)[:100]:
                                del frame_groups[k]
                        continue
                    del frame_groups[gkey]

                    # Reassemble
                    frame_data = bytearray()
                    for fi in range(frame.frag_total):
                        if fi in frags:
                            frame_data.extend(frags[fi].payload)

                    hdr = b"\x00" * 8 + struct.pack("<I", frame.conn_id) + frame.frame_type_raw
                    if self._search_collect:
                        self._search_seen.add(f"c{frame.conn_id}/{bytes(frame.frame_type_raw[1:4]).hex()}")
                    lens = self._lens_of(hdr)
                    st = lens_state[lens]
                    codec = st["codec"]

                    # Find NAL units. The codec is decided once per frame: an
                    # H.265 parameter set starts with 0x40/0x42/0x44 + 0x01.
                    # (Before, H.264 P-slices (0x41) were taken for H.265 VPS,
                    # so every P-frame counted as an H.265 keyframe: snapshots
                    # never formed and decryption used the wrong NAL layout.)
                    starts = []
                    j = 0
                    n_data = len(frame_data)
                    while j < n_data - 5:
                        if frame_data[j:j + 4] == b"\x00\x00\x00\x01":
                            starts.append((j, 4))
                            j += 5
                        elif frame_data[j:j + 3] == b"\x00\x00\x01":
                            starts.append((j, 3))
                            j += 4
                        else:
                            j += 1
                    if codec:
                        is_h265_frame = codec == "hevc"
                    elif starts:
                        o0, sc0 = starts[0]
                        is_h265_frame = (frame_data[o0 + sc0] in (0x40, 0x42, 0x44)
                                         and frame_data[o0 + sc0 + 1] == 0x01)
                    else:
                        is_h265_frame = False
                    nals = []
                    is_keyframe = False
                    param_set = ""
                    for nal_off, sc_len in starts:
                        nal_byte = frame_data[nal_off + sc_len]
                        if is_h265_frame:
                            nal_t = (nal_byte >> 1) & 0x3F
                            if nal_t in (19, 20, 21, 32, 33, 34):
                                is_keyframe = True
                            if nal_t == 33 and not param_set:
                                param_set = "hevc:" + bytes(frame_data[nal_off + sc_len:nal_off + sc_len + 20]).hex()
                        else:
                            nal_t = nal_byte & 0x1F
                            if nal_t in (5, 7, 8):
                                is_keyframe = True
                            if nal_t == 7 and not param_set:
                                param_set = "h264:" + bytes(frame_data[nal_off + sc_len:nal_off + sc_len + 12]).hex()
                        nals.append((nal_off, sc_len, nal_t, is_h265_frame))

                    if self._search_collect and param_set:
                        self._search_seen.add(param_set[:30])

                    # Learn which header byte (if any) separates two lenses
                    if learn is not None:
                        learn.append((hdr, is_keyframe, param_set))
                        learn_keys += 1 if is_keyframe else 0
                        if (len(learn) >= self._LENS_LEARN_FRAMES and learn_keys >= 3) or len(learn) >= self._LENS_LEARN_MAX:
                            self._learn_lens(learn)
                            learn = None
                        continue

                    # DES decryption (layout chosen by calibration, see _calibrate)
                    frame_is_h265 = is_h265_frame or (codec == "hevc")
                    raw_copy = bytes(frame_data) if calib is not None else b""
                    sei_params = self._find_sei(frame_data, nals, frame_is_h265, st)
                    if do_decrypt and sei_params is not None and len(frame_data) > 0x10:
                        self._decrypt(frame_data, nals, sei_params, frame_is_h265,
                                      self._dec_variant, primes, des_subkeys)
                        if calib is not None and (calib or is_keyframe):
                            calib.append((raw_copy, nals, sei_params, frame_is_h265))
                            if len(calib) >= 7:
                                self._calibrate(calib, "hevc" if frame_is_h265 else "h264",
                                                primes, des_subkeys)
                                calib = None

                    out = self._outputs[lens]

                    # Codec detection + switch from idle to live (per lens)
                    if is_keyframe and not st["got_key"]:
                        st["got_key"] = True
                        if codec is None:
                            codec = "hevc" if is_h265_frame else "h264"
                            st["codec"] = codec
                            if lens == 0:
                                self._detected_codec = codec
                        out.start_muxer(codec)
                        _LOGGER.debug("First keyframe on lens %d (%s)", lens + 1, codec)

                    if not st["got_key"]:
                        continue

                    total_frames += 1
                    st["frames"] += 1
                    out.feed_video(bytes(frame_data))

                    # Snapshot: a keyframe plus a few following frames
                    # (a lone HEVC keyframe often can't be decoded on its own)
                    if is_keyframe:
                        st["snap"] = bytearray(frame_data)
                        st["snap_frames"] = 1
                    elif st["snap"]:
                        st["snap"] += frame_data
                        st["snap_frames"] += 1
                    if st["snap"] and (st["snap_frames"] >= 8 or out.latest_image is None and st["snap_frames"] >= 3):
                        jpeg = self._h264_to_jpeg(bytes(st["snap"]), codec)
                        st["snap"] = bytearray()
                        if jpeg:
                            out.latest_image = jpeg
                            _LOGGER.debug("Snapshot lens %d updated (%d bytes)", lens + 1, len(jpeg))
                            self._fire_update()

                elif cmd in (Cmd.RELAY_DATA_ACK, Cmd.RELAY_DATA_READY):
                    data_sock.sendto(probe_pkt, (data_host, data_port))
                elif cmd == Cmd.RELAY_DATA_PROBE:
                    ack_payload = build_data_probe_payload(dev, uid)
                    ack_pkt = build_packet(Cmd.RELAY_DATA_ACK, tag, ack_payload)
                    data_sock.sendto(ack_pkt, (data_host, data_port))

        except Exception as e:
            _LOGGER.error("UDP stream error: %s", e)
        finally:
            if learn and len(learn) >= 30:
                self._learn_lens(learn)
            _LOGGER.debug(
                "UDP worker done: %d frames (lens 1: %d, lens 2: %d)",
                total_frames, lens_state[0]["frames"], lens_state[1]["frames"],
            )
