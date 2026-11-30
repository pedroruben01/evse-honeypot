"""Follow a growing log file, like ``tail -F``.

Survives log rotation (the file is renamed and recreated), truncation and
restarts: the position of the last complete line is kept in a small state
dictionary that the caller persists.
"""

from __future__ import annotations

import os
from typing import BinaryIO


class FileFollower:
    def __init__(self, path: str, state: dict | None = None, max_line: int = 256 * 1024) -> None:
        self.path = path
        self.max_line = max_line
        self._fh: BinaryIO | None = None
        self._ino: int | None = None
        self._offset = 0
        self._buffer = b""
        self._head = b""
        self.dropped_lines = 0
        if state and isinstance(state.get("ino"), int) and isinstance(state.get("offset"), int):
            self._resume_ino = state["ino"]
            self._resume_offset = state["offset"]
        else:
            self._resume_ino = None
            self._resume_offset = 0

    def state(self) -> dict:
        return {"ino": self._ino, "offset": self._offset}

    def _open(self) -> bool:
        try:
            fh = open(self.path, "rb")  # noqa: SIM115 - kept open on purpose
        except FileNotFoundError:
            return False
        st = os.fstat(fh.fileno())
        self._fh, self._ino, self._buffer, self._head = fh, st.st_ino, b"", b""
        if self._resume_ino == st.st_ino and self._resume_offset <= st.st_size:
            self._offset = self._resume_offset
        else:
            self._offset = 0
        self._resume_ino = None
        fh.seek(self._offset)
        return True

    def _drain(self) -> list[str]:
        assert self._fh is not None
        lines: list[str] = []
        while True:
            chunk = self._fh.read(65536)
            if not chunk:
                break
            data = self._buffer + chunk
            parts = data.split(b"\n")
            self._buffer = parts.pop()
            for raw in parts:
                self._offset += len(raw) + 1
                if len(raw) > self.max_line:
                    self.dropped_lines += 1
                    continue
                if raw.strip():
                    lines.append(raw.decode("utf-8", errors="replace"))
            if len(self._buffer) > self.max_line:
                # A line without end: skip it rather than grow without bound.
                self._offset += len(self._buffer)
                self._buffer = b""
                self.dropped_lines += 1
        return lines

    def _fingerprint(self, size: int) -> bytes:
        assert self._fh is not None
        try:
            return os.pread(self._fh.fileno(), size, 0)
        except OSError:
            return b""

    def _remember_head(self) -> None:
        # The first bytes already consumed identify the file. If they change
        # while the inode stays the same, the file was truncated and rewritten.
        if not self._head and self._offset:
            self._head = self._fingerprint(min(64, self._offset))

    def read_lines(self) -> list[str]:
        if self._fh is None and not self._open():
            return []
        lines = self._drain()
        self._remember_head()
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return lines  # rotated away, the new file is not there yet
        if st.st_ino != self._ino:
            # Rotation: finish the old file, then start the new one from 0.
            lines += self._drain()
            self._fh.close()
            self._fh = None
            if self._open():
                lines += self._drain()
                self._remember_head()
        elif st.st_size < self._offset or (self._head and self._fingerprint(len(self._head)) != self._head):
            # Truncated in place (copytruncate style), possibly already refilled.
            self._fh.seek(0)
            self._offset, self._buffer, self._head = 0, b"", b""
            lines = self._drain()
            self._remember_head()
        return lines

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None
