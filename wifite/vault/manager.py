"""Job/crack architecture: tool abstraction, job persistence, and vault management.

Ported from wifit3's vault/ and models/jobs.py, adapted for wifite2.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field, fields
from enum import Enum, IntFlag, StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence

if TYPE_CHECKING:
    from wifite.persist.vault import Vault


class ToolName(StrEnum):
    CPU_CRACK = "cpu_crack"
    HASHCAT = "hashcat"
    HASHTOPOLIS = "hashtopolis"


class ToolCapability(IntFlag):
    NONE = 0
    KILLABLE = auto()
    SINGLETON = auto()      # only one instance of this tool may run at a time
    ADOPTABLE = auto()      # the job outlives the app (its process, or a saved place); adopt it on relaunch


class JobAction(IntFlag):
    """What a job will accept right now; recomputed on every poll, never persisted."""
    NONE = 0
    STOP = auto()
    SKIP = auto()
    CLEAR = auto()
    PAUSE = auto()
    RESUME = auto()


class ToolStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    ERROR = "ERROR"
    STOPPED = "STOPPED"


@dataclass
class JobState:
    """Schema for jobs.json persistence."""
    job_id: str                 # tool name, capture file stem, submit time; also names the job's files
    tool_name: str
    capture_path: str           # the AP's capture the job was submitted for
    hashlines_path: str         # the .hc22000 the tool cracks
    status: ToolStatus
    progress_msg: str           # e.g., "12% (ETA: 1h)" or error reason
    display_name: str = "Unknown Job"           # Human-readable name (e.g. "Hashcat (ASUS)")
    percent: Optional[float] = None             # how far through the current work, once known
    detail: str = ""                            # what the work is on, e.g. "rockyou.txt (2/3)"
    key: Optional[str] = None                   # recovered PSK; None for tools that recover none
    auto_crack: bool = False                    # submitted by auto-crack on capture, not by the user
    # Tool-specific tracking data (only one of these usually populated)
    pid: Optional[int] = None
    log_path: Optional[str] = None
    api_id: Optional[str] = None
    config: dict[str, Any] = field(default_factory=dict)        # launch request from the tool's modal
    tool_state: dict[str, Any] = field(default_factory=dict)    # tool-owned; no caller reads inside it
    actions: JobAction = JobAction.NONE                         # derived each poll, not persisted

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        del data["actions"]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "JobState":
        """Build a job from its persisted form, ignoring keys this version no longer has."""
        known = {f.name for f in fields(cls)}
        kwargs = {k: v for k, v in data.items() if k in known}
        if "automatic" in data:
            kwargs.setdefault("auto_crack", data["automatic"])
        kwargs.setdefault("hashlines_path", data["capture_path"])     # older jobs cracked the capture
        kwargs["status"] = ToolStatus(data["status"])
        for name in ("config", "tool_state"):
            if kwargs.get(name) is None:
                kwargs[name] = {}
        return cls(**kwargs)


@dataclass
class ToolResult:
    status: ToolStatus
    value: Optional[str] = None # The progress string or error msg
    percent: Optional[float] = None
    detail: str = ""
    keys: tuple[str, ...] = ()                  # every PSK recovered so far; empty for tools that recover none
    actions: JobAction = JobAction.NONE

    def __str__(self) -> str:
        return (f"status={self.status.value}, value={self.value}, percent={self.percent}, "
                f"detail={self.detail}, keys={self.keys}, actions={self.actions.name}")


def jobs_dir() -> Path:
    """Each job's own files, named ``<job_id>.<suffix>``."""
    from wifite.config import Configuration
    return Path(Configuration.captures_dir) / "jobs"


def job_file(job_id: str, suffix: str) -> Path:
    return jobs_dir() / f"{job_id}{suffix}"


class VaultTool(ABC):
    """Abstract base for a cracking tool (hashcat, cpu_crack, hashtopolis)."""
    name: ToolName
    label: str                  # what the UI calls the tool, e.g. "Hashcat"
    capabilities: ToolCapability

    @abstractmethod
    def can_crack(self, lines: Sequence) -> bool:
        """Whether this tool can attempt to crack these hashlines."""
        pass

    @abstractmethod
    def launch(self, job: JobState, capture) -> None:
        """Start the local process (detached, writing to log) or API request for ``job``,
        reading the user's request from ``job.config``."""
        pass

    @abstractmethod
    def poll_status(self, job: JobState, assume_dead: bool = False) -> ToolResult:
        """When ``assume_dead`` is set the process is known gone."""
        pass

    def auto_crack_config(self) -> Optional[dict[str, Any]]:
        """The ``job.config`` auto-crack runs with, from saved settings; None until configured."""
        return None

    def apply(self, action: JobAction, job: JobState) -> bool:
        """Carry out one of the ``actions`` the last poll offered; whether it took effect."""
        return False


class JobManager:
    """Manages crack jobs: persistence, tool registration, polling."""

    def __init__(self, vault: Optional["Vault"] = None):
        self.vault = vault
        self.jobs: Dict[str, JobState] = {}
        self.tools: Dict[str, VaultTool] = {}
        self._load()

    def register_tool(self, tool: VaultTool) -> None:
        self.tools[tool.name] = tool

    def get_jobs_file(self) -> Path:
        from wifite.config import Configuration
        return Path(Configuration.captures_dir) / "jobs.json"

    def _load(self) -> None:
        jobs_file = self.get_jobs_file()
        if not jobs_file.exists():
            return
        try:
            import json
            data = json.loads(jobs_file.read_text(encoding="utf-8"))
        except Exception:
            self.jobs = {}  # Corrupt file: reset
            return
        for k, v in data.items():
            try:
                self.jobs[k] = JobState.from_dict(v)
            except Exception:
                pass  # Skipping unreadable job entry

    def _save(self) -> None:
        import json
        jobs_file = self.get_jobs_file()
        if not self.jobs:
            jobs_file.unlink(missing_ok=True)
            return
        data = {k: v.to_dict() for k, v in self.jobs.items()}
        temporary = jobs_file.with_name(jobs_file.name + ".tmp")
        try:
            temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
            temporary.replace(jobs_file)
        except OSError:
            pass

    def reconcile_on_startup(self) -> None:
        """Resolve jobs left in a ``RUNNING`` state by a previous session."""
        changed = False
        for job_id, job in self.jobs.items():
            if job.status != ToolStatus.RUNNING:
                continue
            tool = self.tools.get(job.tool_name)
            if tool and ToolCapability.ADOPTABLE not in tool.capabilities:
                job.status = ToolStatus.STOPPED
                changed = True
        if changed:
            self._save()

    def create_job(self, tool_name: str, capture_path: str, hashlines_path: str,
                   config: Optional[dict] = None) -> JobState:
        """Create and register a new crack job."""
        import uuid
        job_id = f"{tool_name}_{Path(capture_path).stem}_{uuid.uuid4().hex[:8]}"
        job = JobState(
            job_id=job_id,
            tool_name=tool_name,
            capture_path=capture_path,
            hashlines_path=hashlines_path,
            status=ToolStatus.QUEUED,
            progress_msg="Queued",
            config=config or {},
        )
        self.jobs[job_id] = job
        self._save()
        return job

    def get_job(self, job_id: str) -> Optional[JobState]:
        return self.jobs.get(job_id)

    def list_jobs(self) -> List[JobState]:
        return list(self.jobs.values())

    def remove_job(self, job_id: str) -> bool:
        if job_id in self.jobs:
            del self.jobs[job_id]
            self._save()
            return True
        return False

    def poll_all(self) -> List[ToolResult]:
        """Poll all running jobs and return their results."""
        results = []
        for job in self.jobs.values():
            if job.status == ToolStatus.RUNNING:
                tool = self.tools.get(job.tool_name)
                if tool:
                    result = tool.poll_status(job)
                    if result.status != ToolStatus.RUNNING:
                        job.status = result.status
                        job.progress_msg = result.value or ""
                        job.percent = result.percent
                        job.detail = result.detail
                        job.key = result.keys[0] if result.keys else None
                        self._save()
                    results.append(result)
        return results
