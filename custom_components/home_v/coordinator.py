"""Coordinator for Home V / Virtavo camera — manages protocol lifecycle.

Runs the TCP event loop + UDP streaming in background threads,
decodes video frames to JPEG snapshots for the camera entity.
"""

from __future__ import annotations

import asyncio
import logging
import os
import select
import socket
import struct
import subprocess
import tempfile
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
        self._latest_image: bytes | None = None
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

        # Stream server (MPEG-TS over TCP for HA stream / Frigate)
        self._stream_port: int = 0
        self._stream_server_sock: socket.socket | None = None
        self._stream_clients: list[socket.socket] = []
        self._stream_clients_lock = threading.Lock()
        self._stream_accept_thread: threading.Thread | None = None

        # ffmpeg muxer (H264/H265 + G.711 µ-law → MPEG-TS)
        self._ffmpeg_proc: subprocess.Popen | None = None
        self._ffmpeg_reader_thread: threading.Thread | None = None
        self._audio_write_fd: int = -1

        # Idle stream (static image → low-fps MPEG-TS when camera is sleeping)
        self._idle_ffmpeg_proc: subprocess.Popen | None = None
        self._idle_reader_thread: threading.Thread | None = None
        self._idle_image_path: str | None = None

    @property
    def available(self) -> bool:
        return self._available

    @property
    def latest_image(self) -> bytes | None:
        return self._latest_image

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
        return self._stream_port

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

    # ------------------------------------------------------------------
    # Stream server (MPEG-TS over TCP for HA stream / Frigate)
    # ------------------------------------------------------------------

    def _start_stream_server(self) -> None:
        """Start TCP server to serve MPEG-TS stream to clients."""
        try:
            self._stream_server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._stream_server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._stream_server_sock.bind(("0.0.0.0", 0))
            self._stream_port = self._stream_server_sock.getsockname()[1]
            self._stream_server_sock.listen(5)
            self._stream_server_sock.settimeout(2)
            self._stream_accept_thread = threading.Thread(
                target=self._accept_stream_clients, daemon=True
            )
            self._stream_accept_thread.start()
            _LOGGER.info(
                "Stream server started on port %d for %s",
                self._stream_port, self._device_uuid,
            )
        except OSError as e:
            _LOGGER.error("Failed to start stream server: %s", e)

    def _stop_stream_server(self) -> None:
        """Stop the TCP stream server and disconnect all clients."""
        if self._stream_server_sock:
            try:
                self._stream_server_sock.close()
            except OSError:
                pass
            self._stream_server_sock = None
        if self._stream_accept_thread:
            self._stream_accept_thread.join(timeout=5)
            self._stream_accept_thread = None
        with self._stream_clients_lock:
            for c in self._stream_clients:
                try:
                    c.close()
                except OSError:
                    pass
            self._stream_clients.clear()

    def _accept_stream_clients(self) -> None:
        """Accept loop for TCP stream clients (runs in thread)."""
        while self._running and self._stream_server_sock:
            try:
                client, addr = self._stream_server_sock.accept()
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client.settimeout(5)
                with self._stream_clients_lock:
                    self._stream_clients.append(client)
                _LOGGER.debug("Stream client connected from %s", addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def _broadcast_stream(self, data: bytes) -> None:
        """Send MPEG-TS data to all connected stream clients."""
        with self._stream_clients_lock:
            dead: list[socket.socket] = []
            for client in self._stream_clients:
                try:
                    client.sendall(data)
                except (BrokenPipeError, ConnectionError, OSError):
                    dead.append(client)
            for c in dead:
                self._stream_clients.remove(c)
                try:
                    c.close()
                except OSError:
                    pass

    # ------------------------------------------------------------------
    # ffmpeg muxer (H264/H265 + G.711 µ-law → MPEG-TS)
    # ------------------------------------------------------------------

    def _start_ffmpeg_muxer(self, codec: str = "h264") -> None:
        """Start ffmpeg to mux video + audio into MPEG-TS."""
        if self._ffmpeg_proc is not None:
            return

        audio_r, audio_w = os.pipe()
        os.set_blocking(audio_w, False)
        self._audio_write_fd = audio_w
        self._last_real_audio = 0.0
        self._last_silence = time.monotonic()
        ffmpeg_codec = "hevc" if codec == "hevc" else "h264"

        cmd = [
            "ffmpeg", "-hide_banner", "-loglevel", "warning",
            # Video input (H264/H265 NALs from stdin)
            "-fflags", "+discardcorrupt+nobuffer",
            "-probesize", "32768",
            "-analyzeduration", "500000",
            "-thread_queue_size", "512",
            "-f", ffmpeg_codec, "-i", "pipe:0",
            # Audio input (G.711 µ-law from pipe)
            # PTS computed from byte count (each byte = 1 sample at 8kHz)
            "-thread_queue_size", "1024",
            "-f", "mulaw", "-ar", "8000", "-ac", "1",
            "-i", f"pipe:{audio_r}",
            # Output: re-encode video with libx264 so SPS/PPS matches
            # the idle stream (both libx264). This prevents H264 decode
            # errors when go2rtc receives idle→live transitions on the
            # same TCP connection.
            "-map", "0:v", "-map", "1:a",
            "-c:v", "libx264",
            "-preset", "ultrafast",
            "-tune", "zerolatency",
            "-pix_fmt", "yuv420p",
            "-r", "15",
            "-g", "30",
            "-crf", "23",
            "-c:a", "aac", "-b:a", "64k",
            "-max_delay", "0",
            "-flush_packets", "1",
            "-f", "mpegts",
            "-mpegts_flags", "resend_headers",
            "pipe:1",
        ]

        try:
            self._ffmpeg_proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                pass_fds=(audio_r,),
            )
            os.close(audio_r)

            # Send initial silence to prime the audio input so ffmpeg
            # can start producing output without waiting for real audio.
            # 2s of silence gives ffmpeg enough to properly interleave A/V.
            silence = b"\xff" * 16000  # 2 seconds of 8kHz µ-law silence
            try:
                os.write(self._audio_write_fd, silence)
            except OSError:
                pass

            # Start reader thread to broadcast ffmpeg output to TCP clients
            self._ffmpeg_reader_thread = threading.Thread(
                target=self._ffmpeg_stdout_reader, daemon=True
            )
            self._ffmpeg_reader_thread.start()
            _LOGGER.debug("ffmpeg muxer started (codec=%s)", ffmpeg_codec)

        except FileNotFoundError:
            _LOGGER.error("ffmpeg not found — streaming will not work")
            os.close(audio_r)
            self._close_audio_fd()
            self._ffmpeg_proc = None
        except Exception as e:
            _LOGGER.error("Failed to start ffmpeg muxer: %s", e)
            os.close(audio_r)
            self._close_audio_fd()
            self._ffmpeg_proc = None

    def _stop_ffmpeg_muxer(self) -> None:
        """Stop the ffmpeg muxer and disconnect stream clients."""
        if self._ffmpeg_proc:
            try:
                self._ffmpeg_proc.stdin.close()
            except OSError:
                pass
            self._close_audio_fd()
            try:
                self._ffmpeg_proc.terminate()
                self._ffmpeg_proc.wait(timeout=5)
            except Exception:
                try:
                    self._ffmpeg_proc.kill()
                    self._ffmpeg_proc.wait(timeout=2)
                except Exception:
                    pass
            self._ffmpeg_proc = None

        if self._ffmpeg_reader_thread:
            self._ffmpeg_reader_thread.join(timeout=5)
            self._ffmpeg_reader_thread = None

    def _close_audio_fd(self) -> None:
        """Close the audio write fd if open."""
        if self._audio_write_fd >= 0:
            try:
                os.close(self._audio_write_fd)
            except OSError:
                pass
            self._audio_write_fd = -1

    def _ffmpeg_stdout_reader(self) -> None:
        """Read MPEG-TS from ffmpeg stdout and broadcast to TCP clients."""
        try:
            while self._ffmpeg_proc and self._ffmpeg_proc.poll() is None:
                data = self._ffmpeg_proc.stdout.read(32768)
                if not data:
                    break
                self._broadcast_stream(data)
        except Exception as e:
            _LOGGER.debug("ffmpeg reader stopped: %s", e)

    def _feed_silence_if_needed(self) -> None:
        """Keep the audio input flowing when the camera sends no audio.

        ffmpeg muxes video + audio; without audio packets it stalls,
        stops reading video and the whole stream freezes. If no real
        audio arrived for 1 s, write wall-clock-paced µ-law silence.
        """
        if self._audio_write_fd < 0:
            return
        now = time.monotonic()
        if now - getattr(self, "_last_real_audio", 0.0) < 1.0:
            self._last_silence = now
            return
        last = getattr(self, "_last_silence", 0.0) or now
        n = int((now - last) * 8000)
        if n <= 0:
            return
        self._last_silence = now
        try:
            os.write(self._audio_write_fd, b"\xff" * min(n, 16000))
        except (BlockingIOError, BrokenPipeError, OSError):
            pass

    def _feed_video(self, data: bytes) -> None:
        """Write video frame data (H264/H265 NALs) to ffmpeg stdin."""
        self._feed_silence_if_needed()
        if self._ffmpeg_proc and self._ffmpeg_proc.stdin:
            try:
                self._ffmpeg_proc.stdin.write(data)
                self._ffmpeg_proc.stdin.flush()
            except (BrokenPipeError, OSError):
                pass

    def _feed_audio(self, data: bytes) -> None:
        """Write G.711 µ-law audio data to ffmpeg audio input."""
        if self._audio_write_fd >= 0:
            self._last_real_audio = time.monotonic()
            try:
                os.write(self._audio_write_fd, data)
            except (BlockingIOError, BrokenPipeError, OSError):
                pass

    # ------------------------------------------------------------------
    # Idle stream (static snapshot → low-fps MPEG-TS when camera sleeps)
    # ------------------------------------------------------------------

    def _start_idle_stream(self) -> None:
        """Start low-fps MPEG-TS stream for Frigate continuity.

        Uses the latest camera snapshot if available, otherwise generates
        a black frame. Runs at 5 fps with periodic MPEG-TS header resends
        so Frigate can always detect valid video.
        """
        if self._idle_ffmpeg_proc is not None:
            return

        # Prepare video input (snapshot or generated black frame)
        input_args: list[str] = []
        if self._latest_image:
            self._idle_image_path = os.path.join(
                tempfile.gettempdir(), f"home_v_idle_{self._device_uuid}.jpg"
            )
            try:
                with open(self._idle_image_path, "wb") as f:
                    f.write(self._latest_image)
                input_args = ["-re", "-loop", "1", "-framerate", "15", "-i", self._idle_image_path]
            except OSError as e:
                _LOGGER.warning("Failed to write idle image: %s — using black frame", e)
                self._idle_image_path = None

        if not input_args:
            # No snapshot yet — generate a solid black frame
            input_args = [
                "-re", "-f", "lavfi",
                "-i", "color=c=black:s=640x360:r=15,format=yuv420p",
            ]

        cmd = [
            "ffmpeg", "-hide_banner", "-loglevel", "warning",
            *input_args,
            # Generate silent audio so MPEG-TS has both tracks (matches live stream)
            "-f", "lavfi", "-i", "anullsrc=r=8000:cl=mono",
            "-c:v", "libx264",
            "-preset", "ultrafast",
            "-tune", "zerolatency",
            "-pix_fmt", "yuv420p",
            "-r", "15",
            "-g", "30",
            "-b:v", "200k",
            "-c:a", "aac", "-b:a", "32k",
            "-shortest",
            "-fflags", "+genpts",
            "-max_delay", "0",
            "-flush_packets", "1",
            "-f", "mpegts",
            "-mpegts_flags", "resend_headers",
            "pipe:1",
        ]

        try:
            self._idle_ffmpeg_proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            self._idle_reader_thread = threading.Thread(
                target=self._idle_ffmpeg_reader, daemon=True
            )
            self._idle_reader_thread.start()
            _LOGGER.debug("Idle stream started for %s", self._device_uuid)
        except FileNotFoundError:
            _LOGGER.error("ffmpeg not found — idle stream will not work")
            self._idle_ffmpeg_proc = None
        except Exception as e:
            _LOGGER.error("Failed to start idle stream: %s", e)
            self._idle_ffmpeg_proc = None

    def _stop_idle_stream(self) -> None:
        """Stop the idle stream."""
        if self._idle_ffmpeg_proc:
            try:
                self._idle_ffmpeg_proc.terminate()
                self._idle_ffmpeg_proc.wait(timeout=5)
            except Exception:
                try:
                    self._idle_ffmpeg_proc.kill()
                    self._idle_ffmpeg_proc.wait(timeout=2)
                except Exception:
                    pass
            self._idle_ffmpeg_proc = None

        if self._idle_reader_thread:
            self._idle_reader_thread.join(timeout=5)
            self._idle_reader_thread = None

        if self._idle_image_path:
            try:
                os.unlink(self._idle_image_path)
            except OSError:
                pass
            self._idle_image_path = None

    def _idle_ffmpeg_reader(self) -> None:
        """Read MPEG-TS from idle ffmpeg and broadcast to TCP clients."""
        try:
            while self._idle_ffmpeg_proc and self._idle_ffmpeg_proc.poll() is None:
                data = self._idle_ffmpeg_proc.stdout.read(32768)
                if not data:
                    break
                self._broadcast_stream(data)
        except Exception as e:
            _LOGGER.debug("Idle stream reader stopped: %s", e)

    async def async_start(self) -> None:
        """Start the background watch loop."""
        if self._running:
            return
        self._running = True
        self._start_stream_server()
        # Start idle stream immediately so Frigate always has a valid signal
        self._start_idle_stream()
        self._thread = threading.Thread(
            target=self._watch_loop, name=f"home_v_{self._device_uuid}", daemon=True
        )
        self._thread.start()
        _LOGGER.info("Started Home V coordinator for %s", self._device_uuid)

    async def async_stop(self) -> None:
        """Stop the background watch loop."""
        self._running = False
        self._stop_idle_stream()
        self._stop_ffmpeg_muxer()
        self._stop_stream_server()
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
            self._stop_ffmpeg_muxer()
            self._start_idle_stream()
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

                # Always-on: keep the stream alive / re-wake when idle
                if self._always_on and not initial_grab:
                    if watch_state == self._W_STREAMING:
                        motion_deadline = max(motion_deadline, now + 60)
                    elif watch_state == self._W_IDLE and not self._wake_event.is_set():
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
            self._stop_ffmpeg_muxer()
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
    # UDP video worker (runs in separate thread during streaming)
    # ------------------------------------------------------------------

    def _udp_worker(
        self, data_sock, data_host, data_port,
        probe_pkt, params_pkt, dev, uid, tag,
        stream_active_lock, relay_sock,
        do_decrypt, primes, des_subkeys,
    ):
        """Receive UDP video frames, decode keyframes to JPEG snapshots."""
        frame_groups: dict[int, dict[int, DebuFrame]] = defaultdict(dict)
        audio_frame_groups: dict[int, dict[int, DebuFrame]] = defaultdict(dict)
        total_frames = 0
        no_data_count = 0
        got_keyframe = False
        detected_codec = self._detected_codec
        cached_sei_params = None

        # Buffer for accumulating frame data to feed to ffmpeg
        keyframe_data = bytearray()
        snap_frames = 0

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

                    # Handle audio frames separately
                    if frame.frame_type == FRAME_TYPE_AUDIO:
                        audio_frame_groups[frame.frame_index][frame.frag_index] = frame
                        a_frags = audio_frame_groups[frame.frame_index]
                        if len(a_frags) >= frame.frag_total:
                            audio_data = bytearray()
                            for afi in range(frame.frag_total):
                                if afi in a_frags:
                                    audio_data.extend(a_frags[afi].payload)
                            del audio_frame_groups[frame.frame_index]
                            self._feed_audio(bytes(audio_data))
                        continue

                    frame_groups[frame.frame_index][frame.frag_index] = frame
                    frags = frame_groups[frame.frame_index]
                    if len(frags) < frame.frag_total:
                        continue

                    # Reassemble
                    frame_data = bytearray()
                    for fi in range(frame.frag_total):
                        if fi in frags:
                            frame_data.extend(frags[fi].payload)

                    # Parse NALs
                    nals = []
                    is_keyframe = False
                    is_h265_frame = False
                    j = 0
                    while j < len(frame_data) - 5:
                        sc_len = 0
                        if frame_data[j:j + 4] == b"\x00\x00\x00\x01":
                            sc_len = 4
                        elif frame_data[j:j + 3] == b"\x00\x00\x01":
                            sc_len = 3
                        if sc_len > 0:
                            nal_byte = frame_data[j + sc_len]
                            h265_type = (nal_byte >> 1) & 0x3F
                            h264_type = nal_byte & 0x1F
                            if h265_type in (32, 33, 34):
                                is_h265_frame = True
                                is_keyframe = True
                                nals.append((j, sc_len, h265_type, True))
                            elif is_h265_frame or (detected_codec == "hevc"):
                                nals.append((j, sc_len, h265_type, True))
                                if h265_type in (19, 20):
                                    is_keyframe = True
                            else:
                                nals.append((j, sc_len, h264_type, False))
                                if h264_type in (7, 8):
                                    is_keyframe = True
                                elif h264_type == 5:
                                    is_keyframe = True
                            j += sc_len + 1
                        else:
                            j += 1

                    # DES decryption
                    if do_decrypt and len(frame_data) > 0x10 and nals:
                        sei_params = None
                        frame_is_h265 = is_h265_frame or (detected_codec == "hevc")
                        nal_hdr_size = 2 if frame_is_h265 else 1
                        sei_nal_type = 39 if frame_is_h265 else 6
                        for nal_off, nal_sc, nal_t, _ in nals:
                            if nal_t == sei_nal_type:
                                sei_type_off = nal_off + nal_sc + nal_hdr_size
                                if (sei_type_off < len(frame_data) and frame_data[sei_type_off] == 0xF0):
                                    buf_start = sei_type_off
                                    sei_payload_size = (
                                        frame_data[buf_start + 1] if buf_start + 1 < len(frame_data) else 0
                                    )
                                    version_bytes = (
                                        bytes(frame_data[buf_start + 2:buf_start + 4])
                                        if buf_start + 4 <= len(frame_data) else b""
                                    )
                                    if (version_bytes == b"PT" and sei_payload_size >= 0x40
                                            and buf_start + 0x40 <= len(frame_data)):
                                        buf_3e = frame_data[buf_start + 0x3E]
                                        dword_3a = struct.unpack(
                                            "<I",
                                            bytes(frame_data[buf_start + 0x3A:buf_start + 0x3E]),
                                        )[0]
                                        buf_3f = frame_data[buf_start + 0x3F]
                                        sei_params = {
                                            "header_size_idr": buf_3e * 8,
                                            "header_size_non_idr": (dword_3a & 0x3F) << 3,
                                            "extra_stride": (dword_3a >> 3) & 0xFFF8,
                                            "total_enc_len": buf_3f << 6,
                                        }
                                        cached_sei_params = sei_params
                                break
                        if sei_params is None:
                            sei_params = cached_sei_params
                        if sei_params is not None:
                            if frame_is_h265:
                                slice_types = set(range(0, 22))
                            else:
                                slice_types = {1, 5}
                            for nal_off, nal_sc, nal_t, _ in nals:
                                if nal_t in slice_types:
                                    is_idr = (nal_t == 5) if not frame_is_h265 else (nal_t in (19, 20))
                                    header_size = (
                                        sei_params["header_size_idr"] if is_idr
                                        else sei_params["header_size_non_idr"]
                                    )
                                    nal_len = len(frame_data) - nal_off
                                    total_length = min(sei_params["total_enc_len"], nal_len)
                                    decrypt_slice_oneblock(
                                        frame_data, nal_off, total_length, primes, des_subkeys,
                                        header_size_raw=header_size,
                                        extra_stride=sei_params["extra_stride"],
                                    )
                                    break

                    # Codec detection + switchover from idle to live
                    if is_keyframe and not got_keyframe:
                        got_keyframe = True
                        if detected_codec is None:
                            detected_codec = "hevc" if is_h265_frame else "h264"
                            self._detected_codec = detected_codec
                        # Stop idle stream and start live muxer on same connection.
                        # Both use libx264 so SPS/PPS is compatible — no decode errors.
                        self._stop_idle_stream()
                        self._start_ffmpeg_muxer(detected_codec)

                    if not got_keyframe:
                        del frame_groups[frame.frame_index]
                        continue

                    total_frames += 1

                    # Feed video frame to ffmpeg muxer for streaming
                    self._feed_video(bytes(frame_data))

                    # Snapshot: collect a keyframe plus a few following frames
                    # (a lone HEVC keyframe often can't be decoded on its own)
                    if is_keyframe:
                        keyframe_data = bytearray(frame_data)
                        snap_frames = 1
                    elif keyframe_data:
                        keyframe_data += frame_data
                        snap_frames += 1
                    if keyframe_data and (snap_frames >= 8 or self._latest_image is None and snap_frames >= 3):
                        jpeg = self._h264_to_jpeg(bytes(keyframe_data), detected_codec)
                        keyframe_data = bytearray()
                        if jpeg:
                            self._latest_image = jpeg
                            _LOGGER.debug("Snapshot updated (%d bytes)", len(jpeg))
                            self._fire_update()

                    del frame_groups[frame.frame_index]

                elif cmd in (Cmd.RELAY_DATA_ACK, Cmd.RELAY_DATA_READY):
                    data_sock.sendto(probe_pkt, (data_host, data_port))
                elif cmd == Cmd.RELAY_DATA_PROBE:
                    ack_payload = build_data_probe_payload(dev, uid)
                    ack_pkt = build_packet(Cmd.RELAY_DATA_ACK, tag, ack_payload)
                    data_sock.sendto(ack_pkt, (data_host, data_port))

        except Exception as e:
            _LOGGER.error("UDP stream error: %s", e)
        finally:
            _LOGGER.debug("UDP worker done: %d frames", total_frames)
