"""Simple append-only JSONL ledger for VMGA evidence."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

from .evidence_integrity import (
    canonical_json_line,
    expired_segment_path,
    split_numbered_files,
    sync_directory,
    unfinished_line,
)


class JSONLVMGALedger:
    def __init__(self, path: str | Path, *, rotate_bytes: int = 0, backup_count: int = 5):
        self.path = Path(path)
        self.rotate_bytes = max(0, int(rotate_bytes))
        self.backup_count = max(1, int(backup_count))
        self._reported_unclear = False
        self._uncertain = False
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _slot(self, index: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{index}")

    def _rotate_if_needed(self, next_line_bytes: int) -> None:
        if not self.rotate_bytes or not self.path.exists():
            return
        size = self.path.stat().st_size
        if not size or size + next_line_bytes <= self.rotate_bytes:
            return
        # Rotation deletes one name only: ".expired", which it creates itself
        # from its oldest slot. Shifting deletes nothing, and one that stops
        # part way leaves a free slot, so the next append finishes it.
        if not self._numbering_is_clear():
            return
        expired = expired_segment_path(self.path)
        free = 1
        while free <= self.backup_count and self._slot(free).exists():
            free += 1
        if free > self.backup_count:
            if expired.exists():
                # Its replacement is on disk, but deleting it failed last time.
                try:
                    expired.unlink()
                except OSError:
                    return  # keep recording in the current file
            free = self.backup_count
            self._slot(free).rename(expired)
        for index in range(free, 1, -1):
            self._slot(index - 1).rename(self._slot(index))
        self.path.rename(self._slot(1))

    def _numbering_is_clear(self) -> bool:
        """False if a numbered file in the way may not belong to this rotation."""
        segments, others = split_numbered_files(self.path)
        unclear = [n for n in segments if n > self.backup_count] + [n for n in others if n <= self.backup_count]
        if unclear and not self._reported_unclear:
            self._reported_unclear = True
            names = ", ".join(self._slot(number).name for number in unclear)
            print(
                f"[VMGA WARNING] Evidence rotation is paused and nothing is deleted: {names} may not belong to it. "
                "Recording continues in the current file.",
                file=sys.stderr,
            )
        return not unclear

    def append(self, event: Dict[str, Any]) -> None:
        line = canonical_json_line(event)
        self.append_line(line)

    def append_line(self, line: str) -> None:
        if not line.endswith("\n"):
            raise ValueError("ledger lines must end with newline")
        if self._uncertain or unfinished_line(self.path):
            raise RuntimeError(
                "the last evidence write is unfinished or uncertain; restart the broker, and if it refuses to start "
                "follow 'Repairing An Unfinished Evidence Write' in docs/deployment_runbook.md"
            )
        data = line.encode("utf-8")
        self._rotate_if_needed(len(data))
        size = self.path.stat().st_size if self.path.exists() else 0
        if not size:
            self._publish_first_line(data)
            return
        try:
            with open(self.path, "ab") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except OSError:
            # The caller treats this event as not recorded, so leave no trace of
            # it. If that fails too, record nothing more until a restart has
            # compared the file with the checkpoint.
            try:
                os.truncate(self.path, size)
            except OSError:
                self._uncertain = True
            raise

    def _publish_first_line(self, data: bytes) -> None:
        """Start a segment in one step, so it never exists with half a line."""
        staged = self.path.with_name(f"{self.path.name}.new")
        with open(staged, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(staged, self.path)
        sync_directory(self.path.parent)
        # The event is recorded even if deleting the oldest segment fails; the
        # next rotation tries again.
        with contextlib.suppress(OSError):
            expired_segment_path(self.path).unlink()

    def read_all(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        events: List[Dict[str, Any]] = []
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    events.append(json.loads(line))
        return events


class LedgerVestaAdapter:
    """Minimal vesta-compatible adapter around a VMGA JSONL ledger."""

    def __init__(self, ledger: JSONLVMGALedger):
        self.audit_ledger = ledger

    def execute(self, request: Any, handler: Any) -> Any:
        result = handler(request)

        class ExecutionResult:
            request_id = getattr(request, "request_id", "vmga-request")
            duration_ms = 0
            output = result

        return ExecutionResult()
