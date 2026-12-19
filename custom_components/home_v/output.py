"""Per-lens video output: MPEG-TS stream server, live muxer and idle stream.

Each camera lens gets its own StreamOutput, so a dual-lens camera can be
shown as two independent camera entities.
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import tempfile
import threading
import time

_LOGGER = logging.getLogger(__name__)


class StreamOutput:
    """MPEG-TS output for one lens (TCP server + ffmpeg muxer/idle stream)."""

    def __init__(self, device_uuid: str, lens: int) -> None:
        self.device_uuid = device_uuid
        self.lens = lens
        self.latest_image: bytes | None = None
        self.last_video_time: float = 0.0
        self.port: int = 0

        self._running = False
        self._server_sock: socket.socket | None = None
        self._clients: list[socket.socket] = []
        self._clients_lock = threading.Lock()
        self._accept_thread: threading.Thread | None = None

        self._ffmpeg_proc: subprocess.Popen | None = None
        self._ffmpeg_reader_thread: threading.Thread | None = None
        self._audio_write_fd: int = -1
        self._last_real_audio = 0.0
        self._last_silence = 0.0

        self._idle_proc: subprocess.Popen | None = None
        self._idle_reader_thread: threading.Thread | None = None
        self._idle_image_path: str | None = None

    @property
    def name(self) -> str:
        return f"{self.device_uuid}/lens{self.lens + 1}"

    @property
    def live(self) -> bool:
        """True while the live muxer is running."""
        return self._ffmpeg_proc is not None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self, idle: bool = True) -> None:
        """Start the TCP server (and optionally the idle stream)."""
        if self._running:
            return
        self._running = True
        try:
            self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._server_sock.bind(("0.0.0.0", 0))
            self.port = self._server_sock.getsockname()[1]
            self._server_sock.listen(5)
            self._server_sock.settimeout(2)
            self._accept_thread = threading.Thread(
                target=self._accept_loop, daemon=True, name=f"home_v_accept_{self.lens}"
            )
            self._accept_thread.start()
            _LOGGER.info("Stream server for %s started on port %d", self.name, self.port)
        except OSError as e:
            _LOGGER.error("Failed to start stream server for %s: %s", self.name, e)
        if idle:
            self.start_idle()

    def stop(self) -> None:
        """Stop everything."""
        self._running = False
        self.stop_idle()
        self.stop_muxer()
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._accept_thread:
            self._accept_thread.join(timeout=5)
            self._accept_thread = None
        with self._clients_lock:
            for c in self._clients:
                try:
                    c.close()
                except OSError:
                    pass
            self._clients.clear()

    def go_idle(self) -> None:
        """Switch from live video back to the idle (still image) stream."""
        self.stop_muxer()
        self.start_idle()

    # ------------------------------------------------------------------
    # TCP server
    # ------------------------------------------------------------------

    def _accept_loop(self) -> None:
        while self._running and self._server_sock:
            try:
                client, addr = self._server_sock.accept()
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client.settimeout(5)
                with self._clients_lock:
                    self._clients.append(client)
                _LOGGER.debug("Stream client for %s connected from %s", self.name, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def _broadcast(self, data: bytes) -> None:
        with self._clients_lock:
            dead: list[socket.socket] = []
            for client in self._clients:
                try:
                    client.sendall(data)
                except (BrokenPipeError, ConnectionError, OSError):
                    dead.append(client)
            for c in dead:
                self._clients.remove(c)
                try:
                    c.close()
                except OSError:
                    pass

    # ------------------------------------------------------------------
    # Live muxer (H264/H265 + G.711 µ-law -> MPEG-TS)
    # ------------------------------------------------------------------

    def start_muxer(self, codec: str = "h264") -> None:
        """Start ffmpeg to mux video + audio into MPEG-TS."""
        if self._ffmpeg_proc is not None:
            return
        self.stop_idle()

        audio_r, audio_w = os.pipe()
        os.set_blocking(audio_w, False)
        self._audio_write_fd = audio_w
        self._last_real_audio = 0.0
        self._last_silence = time.monotonic()
        self.last_video_time = time.monotonic()
        ffmpeg_codec = "hevc" if codec == "hevc" else "h264"

        cmd = [
            "ffmpeg", "-hide_banner", "-loglevel", "warning",
            "-fflags", "+discardcorrupt+nobuffer",
            "-probesize", "32768",
            "-analyzeduration", "500000",
            "-thread_queue_size", "512",
            "-f", ffmpeg_codec, "-i", "pipe:0",
            "-thread_queue_size", "1024",
            "-f", "mulaw", "-ar", "8000", "-ac", "1",
            "-i", f"pipe:{audio_r}",
            # Re-encode with libx264 so SPS/PPS matches the idle stream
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
            try:
                os.write(self._audio_write_fd, b"\xff" * 16000)  # 2 s of silence
            except OSError:
                pass
            self._ffmpeg_reader_thread = threading.Thread(
                target=self._reader, args=(self._ffmpeg_proc,), daemon=True,
                name=f"home_v_mux_{self.lens}",
            )
            self._ffmpeg_reader_thread.start()
            _LOGGER.debug("Live muxer for %s started (codec=%s)", self.name, ffmpeg_codec)
        except FileNotFoundError:
            _LOGGER.error("ffmpeg not found — streaming will not work")
            os.close(audio_r)
            self._close_audio_fd()
            self._ffmpeg_proc = None
        except Exception as e:  # noqa: BLE001
            _LOGGER.error("Failed to start ffmpeg muxer for %s: %s", self.name, e)
            os.close(audio_r)
            self._close_audio_fd()
            self._ffmpeg_proc = None

    def stop_muxer(self) -> None:
        proc = self._ffmpeg_proc
        if proc:
            self._ffmpeg_proc = None
            try:
                proc.stdin.close()
            except OSError:
                pass
            self._close_audio_fd()
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:  # noqa: BLE001
                    pass
        if self._ffmpeg_reader_thread:
            self._ffmpeg_reader_thread.join(timeout=5)
            self._ffmpeg_reader_thread = None

    def _close_audio_fd(self) -> None:
        if self._audio_write_fd >= 0:
            try:
                os.close(self._audio_write_fd)
            except OSError:
                pass
            self._audio_write_fd = -1

    def _reader(self, proc: subprocess.Popen) -> None:
        try:
            while proc.poll() is None:
                data = proc.stdout.read(32768)
                if not data:
                    break
                self._broadcast(data)
        except Exception as e:  # noqa: BLE001
            _LOGGER.debug("Reader for %s stopped: %s", self.name, e)

    def _feed_silence_if_needed(self) -> None:
        """Keep audio flowing; without audio packets ffmpeg stalls."""
        if self._audio_write_fd < 0:
            return
        now = time.monotonic()
        if now - self._last_real_audio < 1.0:
            self._last_silence = now
            return
        last = self._last_silence or now
        n = int((now - last) * 8000)
        if n <= 0:
            return
        self._last_silence = now
        try:
            os.write(self._audio_write_fd, b"\xff" * min(n, 16000))
        except (BlockingIOError, BrokenPipeError, OSError):
            pass

    def feed_video(self, data: bytes) -> None:
        self._feed_silence_if_needed()
        proc = self._ffmpeg_proc
        if proc and proc.stdin:
            try:
                proc.stdin.write(data)
                proc.stdin.flush()
                self.last_video_time = time.monotonic()
            except (BrokenPipeError, OSError):
                pass

    def feed_audio(self, data: bytes) -> None:
        if self._audio_write_fd >= 0:
            self._last_real_audio = time.monotonic()
            try:
                os.write(self._audio_write_fd, data)
            except (BlockingIOError, BrokenPipeError, OSError):
                pass

    # ------------------------------------------------------------------
    # Idle stream (still image -> MPEG-TS while the camera sleeps)
    # ------------------------------------------------------------------

    def start_idle(self) -> None:
        if self._idle_proc is not None or not self._running:
            return
        input_args: list[str] = []
        if self.latest_image:
            self._idle_image_path = os.path.join(
                tempfile.gettempdir(), f"home_v_idle_{self.device_uuid}_{self.lens}.jpg"
            )
            try:
                with open(self._idle_image_path, "wb") as f:
                    f.write(self.latest_image)
                input_args = ["-re", "-loop", "1", "-framerate", "15", "-i", self._idle_image_path]
            except OSError as e:
                _LOGGER.warning("Failed to write idle image: %s — using black frame", e)
                self._idle_image_path = None
        if not input_args:
            input_args = ["-re", "-f", "lavfi", "-i", "color=c=black:s=640x360:r=15,format=yuv420p"]

        cmd = [
            "ffmpeg", "-hide_banner", "-loglevel", "warning",
            *input_args,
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
            self._idle_proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            self._idle_reader_thread = threading.Thread(
                target=self._reader, args=(self._idle_proc,), daemon=True,
                name=f"home_v_idle_{self.lens}",
            )
            self._idle_reader_thread.start()
            _LOGGER.debug("Idle stream for %s started", self.name)
        except FileNotFoundError:
            _LOGGER.error("ffmpeg not found — idle stream will not work")
            self._idle_proc = None
        except Exception as e:  # noqa: BLE001
            _LOGGER.error("Failed to start idle stream for %s: %s", self.name, e)
            self._idle_proc = None

    def stop_idle(self) -> None:
        proc = self._idle_proc
        if proc:
            self._idle_proc = None
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:  # noqa: BLE001
                    pass
        if self._idle_reader_thread:
            self._idle_reader_thread.join(timeout=5)
            self._idle_reader_thread = None
        if self._idle_image_path:
            try:
                os.unlink(self._idle_image_path)
            except OSError:
                pass
            self._idle_image_path = None
