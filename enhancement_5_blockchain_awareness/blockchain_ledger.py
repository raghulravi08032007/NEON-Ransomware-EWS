"""
Local tamper-evident SHA-256 Blockchain Ledger for security logging.

Note: This is a local tamper-evident hash chain designed for local auditability
and tamper detection. It does not use decentralized consensus or proof-of-work.
An attacker with direct filesystem write access to both the JSONL ledger and the
head anchor file could rewrite history.
"""

from __future__ import annotations

import csv
import hashlib
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .security_event import SecurityEvent, DISPLAY_NAMES

logger = logging.getLogger(__name__)

_DEFAULT_LEDGER: Optional[BlockchainLedger] = None
_DEFAULT_LEDGER_LOCK = threading.Lock()


def sanitize_value(val: Any) -> Any:
    """Recursively sanitize data types to standard JSON-serializable types."""
    if val is None or isinstance(val, (bool, int, float, str)):
        # Check if numpy scalar
        if hasattr(val, "item") and callable(getattr(val, "item")):
            try:
                return sanitize_value(val.item())
            except Exception:
                pass
        return val

    # Numpy type checks without hard import dependency
    val_type_str = str(type(val))
    if "numpy" in val_type_str or hasattr(val, "item"):
        try:
            return sanitize_value(val.item())
        except Exception:
            pass

    if isinstance(val, (Path, os.PathLike)):
        return str(val).replace("\\", "/")

    if isinstance(val, (set, frozenSet if 'frozenSet' in globals() else set)):
        return [sanitize_value(x) for x in sorted(list(val), key=lambda item: str(item))]

    if isinstance(val, (list, tuple)):
        return [sanitize_value(x) for x in val]

    if isinstance(val, dict):
        return {str(k): sanitize_value(v) for k, v in val.items()}

    # Fallback to str for unknown custom objects
    return str(val)


def canonical_hash(block_dict: Dict[str, Any]) -> str:
    """Computes SHA-256 digest of canonical JSON representation excluding 'hash'."""
    dict_to_hash = {k: sanitize_value(v) for k, v in block_dict.items() if k != "hash"}
    canonical_json = json.dumps(dict_to_hash, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


@dataclass
class Block:
    """Represents an immutable block in the security blockchain ledger."""
    index: int
    timestamp: float
    iso_time: str
    event_type: str
    severity: str
    source: str
    event_id: str
    details: Dict[str, Any]
    prev_hash: str
    hash: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "iso_time": self.iso_time,
            "event_type": self.event_type,
            "severity": self.severity,
            "source": self.source,
            "event_id": self.event_id,
            "details": sanitize_value(self.details),
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> Block:
        return cls(
            index=int(d["index"]),
            timestamp=float(d["timestamp"]),
            iso_time=str(d.get("iso_time", "")),
            event_type=str(d.get("event_type", "UNKNOWN")),
            severity=str(d.get("severity", "INFO")),
            source=str(d.get("source", "system")),
            event_id=str(d.get("event_id", "")),
            details=sanitize_value(d.get("details", {})),
            prev_hash=str(d.get("prev_hash", "")),
            hash=str(d.get("hash", "")),
        )


@dataclass
class VerifyResult:
    """Integrity verification status result."""
    ok: bool
    checked: int
    first_bad_index: Optional[int]
    reason: str
    verified_at: str


class BlockchainLedger:
    """Local SHA-256 tamper-evident blockchain ledger with persistent JSONL storage."""

    def __init__(self, path: Optional[Union[str, Path]] = None) -> None:
        if path is None:
            path = Path("security_ledger.jsonl")
        else:
            path = Path(path)

        self.path = path.resolve()
        self.head_path = self.path.with_suffix(".head")
        self._lock = threading.RLock()
        self.blocks: List[Block] = []
        self._is_corrupt_on_disk: bool = False
        self._load_reason: str = ""

        with self._lock:
            self._init_ledger()

    def _init_ledger(self) -> None:
        """Loads existing ledger from disk or initializes a new chain with Genesis block."""
        if self.path.exists() and self.path.stat().st_size > 0:
            self._load_from_disk()
        else:
            self._create_genesis()

    def _create_genesis(self) -> None:
        now = time.time()
        iso = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        genesis_dict = {
            "index": 0,
            "timestamp": now,
            "iso_time": iso,
            "event_type": "GENESIS",
            "severity": "INFO",
            "source": "system",
            "event_id": str(uuid.uuid4())[:8],
            "details": {"message": "Initial Genesis Block for NEON EWS Ledger"},
            "prev_hash": "0" * 64,
        }
        block_hash = canonical_hash(genesis_dict)
        genesis_dict["hash"] = block_hash
        genesis_block = Block.from_dict(genesis_dict)

        self.blocks = [genesis_block]
        self._write_block_to_disk(genesis_block, mode="w")
        self._update_head_anchor()

    def _write_block_to_disk(self, block: Block, mode: str = "a") -> None:
        """Appends a block to disk with flush and fsync for crash resilience."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, mode=mode, encoding="utf-8") as f:
                f.write(json.dumps(block.to_dict(), sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
        except Exception as err:
            logger.error(f"Failed to write block #{block.index} to disk: {err}", exc_info=True)

    def _update_head_anchor(self) -> None:
        """Updates the head anchor file storing current block count and latest hash."""
        if not self.blocks:
            return
        last_block = self.blocks[-1]
        anchor = {
            "count": len(self.blocks),
            "head_hash": last_block.hash,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
        try:
            tmp_head = self.head_path.with_suffix(".tmp")
            with open(tmp_head, "w", encoding="utf-8") as f:
                json.dump(anchor, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            tmp_head.replace(self.head_path)
        except Exception as err:
            logger.error(f"Failed to update head anchor file: {err}", exc_info=True)

    def _load_from_disk(self) -> None:
        """Loads and parses JSONL blocks from disk without crashing on corrupt lines."""
        loaded_blocks: List[Block] = []
        corrupt_found = False
        reason = ""

        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line_idx, line in enumerate(f):
                    line_str = line.strip()
                    if not line_str:
                        continue
                    try:
                        data = json.loads(line_str)
                        block = Block.from_dict(data)
                        loaded_blocks.append(block)
                    except Exception as err:
                        corrupt_found = True
                        reason = f"Corrupt block JSON at line #{line_idx+1}: {err}"
                        logger.warning(reason)
                        break
        except Exception as err:
            corrupt_found = True
            reason = f"Failed to read ledger file: {err}"

        if not loaded_blocks:
            self._create_genesis()
            return

        self.blocks = loaded_blocks
        if corrupt_found:
            self._is_corrupt_on_disk = True
            self._load_reason = reason

    def add_event(self, event: SecurityEvent) -> Block:
        """Converts a SecurityEvent to a block and appends it to the ledger."""
        return self.add_block(
            event_type=event.event_type,
            details=event.details,
            severity=str(event.severity),
            source=event.source,
            event_id=event.event_id,
            timestamp=event.timestamp,
        )

    def add_block(
        self,
        event_type: str,
        details: Dict[str, Any],
        severity: str = "INFO",
        source: str = "manual",
        event_id: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> Block:
        """Appends a new block to the chain thread-safely."""
        with self._lock:
            if not self.blocks:
                self._create_genesis()

            last_block = self.blocks[-1]
            new_idx = last_block.index + 1
            ts = timestamp if timestamp is not None else time.time()
            iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            eid = event_id if event_id else str(uuid.uuid4())[:8]

            block_dict = {
                "index": new_idx,
                "timestamp": ts,
                "iso_time": iso,
                "event_type": str(event_type),
                "severity": str(severity),
                "source": str(source),
                "event_id": eid,
                "details": sanitize_value(details),
                "prev_hash": last_block.hash,
            }
            blk_hash = canonical_hash(block_dict)
            block_dict["hash"] = blk_hash

            new_block = Block.from_dict(block_dict)
            self.blocks.append(new_block)
            self._write_block_to_disk(new_block, mode="a")
            self._update_head_anchor()
            return new_block

    def verify(self) -> VerifyResult:
        """Verifies integrity of the blockchain against hashes, prev links, and head anchor."""
        with self._lock:
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            if self._is_corrupt_on_disk:
                return VerifyResult(
                    ok=False,
                    checked=len(self.blocks),
                    first_bad_index=len(self.blocks),
                    reason=self._load_reason or "corrupt line on disk",
                    verified_at=now_iso,
                )

            if not self.blocks:
                return VerifyResult(
                    ok=False, checked=0, first_bad_index=0, reason="empty ledger", verified_at=now_iso
                )

            # 1. Verify Genesis
            genesis = self.blocks[0]
            if genesis.index != 0 or genesis.event_type != "GENESIS" or genesis.prev_hash != "0" * 64:
                return VerifyResult(
                    ok=False,
                    checked=1,
                    first_bad_index=0,
                    reason="modified genesis block structure",
                    verified_at=now_iso,
                )

            gen_hash = canonical_hash(genesis.to_dict())
            if gen_hash != genesis.hash:
                return VerifyResult(
                    ok=False,
                    checked=1,
                    first_bad_index=0,
                    reason="hash mismatch on genesis block",
                    verified_at=now_iso,
                )

            # 2. Verify whole chain
            for i in range(len(self.blocks)):
                curr = self.blocks[i]

                # Index check
                if curr.index != i:
                    return VerifyResult(
                        ok=False,
                        checked=i + 1,
                        first_bad_index=i,
                        reason=f"index gap or reorder (expected #{i}, got #{curr.index})",
                        verified_at=now_iso,
                    )

                # Hash integrity check
                expected_hash = canonical_hash(curr.to_dict())
                if curr.hash != expected_hash:
                    return VerifyResult(
                        ok=False,
                        checked=i + 1,
                        first_bad_index=i,
                        reason="hash mismatch",
                        verified_at=now_iso,
                    )

                # Prev hash link check
                if i > 0:
                    prev = self.blocks[i - 1]
                    if curr.prev_hash != prev.hash:
                        return VerifyResult(
                            ok=False,
                            checked=i + 1,
                            first_bad_index=i,
                            reason=f"broken prev_hash link at block #{i}",
                            verified_at=now_iso,
                        )

            # 3. Verify against head anchor file if present
            if self.head_path.exists():
                try:
                    with open(self.head_path, "r", encoding="utf-8") as f:
                        anchor = json.load(f)
                    expected_count = int(anchor.get("count", 0))
                    expected_head_hash = str(anchor.get("head_hash", ""))

                    if len(self.blocks) < expected_count:
                        return VerifyResult(
                            ok=False,
                            checked=len(self.blocks),
                            first_bad_index=len(self.blocks),
                            reason=f"truncated tail detected (anchor expected {expected_count} blocks, found {len(self.blocks)})",
                            verified_at=now_iso,
                        )
                    if len(self.blocks) == expected_count and self.blocks[-1].hash != expected_head_hash:
                        return VerifyResult(
                            ok=False,
                            checked=len(self.blocks),
                            first_bad_index=len(self.blocks) - 1,
                            reason="head anchor hash mismatch",
                            verified_at=now_iso,
                        )
                except Exception as err:
                    logger.warning(f"Could not read head anchor file: {err}")

            return VerifyResult(
                ok=True,
                checked=len(self.blocks),
                first_bad_index=None,
                reason="all blocks valid",
                verified_at=now_iso,
            )

    def stats(self) -> Dict[str, Any]:
        """Returns statistics summary dictionary."""
        with self._lock:
            res = self.verify()
            status_str = "VERIFIED" if res.ok else "TAMPERED"

            last_event_name = "None"
            last_event_time = "N/A"
            if len(self.blocks) > 1:
                last_blk = self.blocks[-1]
                last_event_name = DISPLAY_NAMES.get(
                    last_blk.event_type, last_blk.event_type.replace("_", " ").title()
                )
                last_event_time = last_blk.iso_time
            elif len(self.blocks) == 1:
                last_event_name = "Genesis"
                last_event_time = self.blocks[0].iso_time

            return {
                "blocks": len(self.blocks),
                "last_event_name": last_event_name,
                "last_event_time": last_event_time,
                "status": status_str,
                "last_verified": res.verified_at,
                "head_hash": self.blocks[-1].hash if self.blocks else "",
            }

    def format_status(self) -> str:
        """Returns exact spec-formatted integrity status string."""
        with self._lock:
            res = self.verify()
            st = self.stats()

            if res.ok:
                return (
                    "BLOCKCHAIN INTEGRITY\n"
                    "✓ VERIFIED\n\n"
                    f"Blocks: {st['blocks']}\n"
                    f"Last Event: {st['last_event_name']}"
                )
            else:
                bad_idx = f"#{res.first_bad_index}" if res.first_bad_index is not None else "Unknown"
                return (
                    "BLOCKCHAIN INTEGRITY\n"
                    "✗ TAMPERED\n\n"
                    f"Blocks: {st['blocks']}\n"
                    f"First Invalid Block: {bad_idx}\n"
                    f"Reason: {res.reason}"
                )

    def get_blocks(
        self, limit: int = 200, offset: int = 0, event_type: Optional[str] = None
    ) -> List[Block]:
        """Retrieves a slice of blocks optionally filtered by event_type."""
        with self._lock:
            filtered = self.blocks
            if event_type:
                filtered = [b for b in filtered if b.event_type == event_type]
            return filtered[offset : offset + limit]

    def latest(self) -> Optional[Block]:
        """Returns the most recent block."""
        with self._lock:
            return self.blocks[-1] if self.blocks else None

    def __len__(self) -> int:
        with self._lock:
            return len(self.blocks)

    def export_json(self, export_path: Union[str, Path]) -> None:
        """Exports entire ledger to JSON format."""
        with self._lock:
            export_path = Path(export_path)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            data = [b.to_dict() for b in self.blocks]
            with open(export_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

    def export_csv(self, export_path: Union[str, Path]) -> None:
        """Exports entire ledger to CSV format."""
        with self._lock:
            export_path = Path(export_path)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            fieldnames = [
                "index",
                "iso_time",
                "event_type",
                "severity",
                "source",
                "event_id",
                "hash",
                "prev_hash",
                "details_json",
            ]
            with open(export_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                for b in self.blocks:
                    writer.writerow({
                        "index": b.index,
                        "iso_time": b.iso_time,
                        "event_type": b.event_type,
                        "severity": b.severity,
                        "source": b.source,
                        "event_id": b.event_id,
                        "hash": b.hash,
                        "prev_hash": b.prev_hash,
                        "details_json": json.dumps(b.details),
                    })

    def simulate_tamper(self, index: int, field_name: str = "details") -> bool:
        """[DEMO ONLY] Mutates a block in memory to demonstrate tamper detection."""
        with self._lock:
            if index < 0 or index >= len(self.blocks):
                return False
            blk = self.blocks[index]
            if field_name == "details":
                blk.details = {"TAMPERED": True, "original": blk.details}
            elif hasattr(blk, field_name):
                setattr(blk, field_name, "TAMPERED_VALUE")
            return True

    def reload_from_disk(self) -> None:
        """Restores in-memory ledger from persistent disk file."""
        with self._lock:
            self._is_corrupt_on_disk = False
            self._load_reason = ""
            self._init_ledger()


def get_default_ledger(path: Optional[Union[str, Path]] = None) -> BlockchainLedger:
    """Returns process-wide default singleton BlockchainLedger instance."""
    global _DEFAULT_LEDGER
    if _DEFAULT_LEDGER is None:
        with _DEFAULT_LEDGER_LOCK:
            if _DEFAULT_LEDGER is None:
                _DEFAULT_LEDGER = BlockchainLedger(path)
    return _DEFAULT_LEDGER
