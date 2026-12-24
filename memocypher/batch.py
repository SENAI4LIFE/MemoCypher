"""Plan and run batches of encrypt / decrypt jobs.

The planner turns a pile of user-selected paths into a concrete list of
:class:`Job` objects with their output paths and collisions already resolved,
plus a list of things that were skipped and why. The runner then executes
jobs one at a time, never aborting the whole batch because one file failed,
and emits events so a GUI can show live progress. A job that succeeds but has
to leave something out adds it to the same list of skipped things. :func:`run`
is synchronous (used by the CLI and tests); :class:`BatchRunner` is the
threaded wrapper.
"""

from __future__ import annotations

import contextlib
import enum
import os
import queue
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from . import archive, containers, fsops
from .crypto import Credential
from .errors import CancelledError, CollisionError, MemocypherError, WrongCredentialError
from .messages import Message


class JobKind(enum.StrEnum):
    ENCRYPT = "encrypt"
    ENCRYPT_ARCHIVE = "encrypt-archive"
    DECRYPT = "decrypt"
    DECRYPT_LEGACY = "decrypt-legacy"


class ItemStatus(enum.StrEnum):
    OK = "ok"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


@dataclass
class Job:
    kind: JobKind
    src: Path
    dst: Path
    credential: Credential | None = None
    legacy_key: bytes | None = None
    delete_source: bool = False
    overwrite: bool = False
    total_bytes: int = 0


@dataclass
class Skipped:
    path: Path
    reason: str
    collision: bool = False

    @classmethod
    def left_out(cls, folder: Path, entry: Path, reason: str) -> Skipped:
        """Something inside ``folder`` that its encryption or decryption missed."""

        name = entry.relative_to(folder).as_posix()
        return cls(folder, Message("left out {name}: {reason}", name=name, reason=reason))


@dataclass
class ItemResult:
    job: Job
    status: ItemStatus
    message: str = ""
    elapsed: float = 0.0
    skipped: list[Skipped] = field(default_factory=list)
    wrong_credential: bool = False

    @property
    def ok(self) -> bool:
        return self.status is ItemStatus.OK


@dataclass
class BatchSummary:
    results: list[ItemResult] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    elapsed: float = 0.0
    cancelled: bool = False

    @property
    def ok_count(self) -> int:
        return sum(1 for r in self.results if r.status is ItemStatus.OK)

    @property
    def failed_count(self) -> int:
        return sum(1 for r in self.results if r.status is ItemStatus.FAILED)

    @property
    def cancelled_count(self) -> int:
        return sum(1 for r in self.results if r.status is ItemStatus.CANCELLED)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped) + sum(
            1 for r in self.results if r.status is ItemStatus.SKIPPED
        )

    @property
    def success(self) -> bool:
        return self.failed_count == 0 and not self.cancelled


@dataclass
class BatchStarted:
    total: int


@dataclass
class ItemStarted:
    index: int
    job: Job


@dataclass
class ItemProgress:
    index: int
    job: Job
    done_bytes: int
    total_bytes: int


@dataclass
class ItemFinished:
    index: int
    job: Job
    result: ItemResult


@dataclass
class BatchFinished:
    summary: BatchSummary


Event = BatchStarted | ItemStarted | ItemProgress | ItemFinished | BatchFinished
EventFn = Callable[[Event], None]


def plan_encrypt(
    sources: Iterable[Path],
    credential: Credential,
    *,
    out_dir: Path | None = None,
    subdirs: Mapping[Path, Path] | None = None,
    collision: fsops.CollisionPolicy = fsops.CollisionPolicy.ERROR,
    delete_source: bool = False,
) -> tuple[list[Job], list[Skipped]]:
    """Turn files and directories into encrypt jobs.

    A file becomes ``name.age``, or ``name.mcz`` when the credential writes that
    format. A directory becomes a single ``name.zip.age`` archive job (the CLI's
    ``-r`` flag expands the directory to individual files before it gets here).
    ``subdirs`` places a source in a folder below ``out_dir``, where a link to a
    file keeps its own name; without ``out_dir`` every output goes beside its
    source. ``delete_source`` applies to files; a directory and the target of a
    link are kept and listed as skipped.
    """

    jobs: list[Job] = []
    skipped: list[Skipped] = []
    planned_outputs: set[Path] = set()
    for raw in sources:
        src = Path(raw)
        is_dir = src.is_dir()
        try:
            src = fsops.validate_source_dir(src) if is_dir else fsops.validate_source_file(src)
        except MemocypherError as exc:
            skipped.append(Skipped(src, exc.message))
            continue

        name = f"{src.name}.zip" if is_dir else _named_as(raw, src, out_dir).name
        suffix = credential.container_format.suffix
        desired = _target_dir(raw, src, out_dir, subdirs) / f"{name}{suffix}"

        final = _resolve(desired, collision, planned_outputs, skipped, src)
        if final is None:
            continue
        planned_outputs.add(final)
        jobs.append(
            Job(
                kind=JobKind.ENCRYPT_ARCHIVE if is_dir else JobKind.ENCRYPT,
                src=src,
                dst=final,
                credential=credential,
                delete_source=delete_source and _may_delete(raw, src, skipped),
                overwrite=collision is fsops.CollisionPolicy.OVERWRITE,
                total_bytes=_tree_size(src) if is_dir else src.stat().st_size,
            )
        )
    return jobs, skipped


def _target_dir(
    raw: Path, src: Path, out_dir: Path | None, subdirs: Mapping[Path, Path] | None
) -> Path:
    if not out_dir:
        return src.parent
    return Path(out_dir).expanduser().resolve() / (subdirs or {}).get(raw, "")


def _is_link(raw: Path) -> bool:
    return os.path.islink(Path(raw).expanduser())


def _named_as(raw: Path, src: Path, out_dir: Path | None) -> Path:
    """The path whose name the output takes."""

    return raw if out_dir and _is_link(raw) else src


def _may_delete(raw: Path, src: Path, skipped: list[Skipped]) -> bool:
    """Whether ``delete_source`` applies to an input; what stays is reported."""

    if src.is_dir():
        reason = Message("only files are removed, not folders")
    elif _is_link(raw):
        reason = Message("it was reached through a link")
    else:
        return True
    skipped.append(Skipped(src, Message("source not deleted: {reason}", reason=reason)))
    return False


def _tree_size(folder: Path, *, cap: int = 200_000) -> int:
    total = 0
    for i, path in enumerate(folder.rglob("*")):
        if i >= cap:
            break
        try:
            if path.is_file():
                total += path.stat().st_size
        except OSError:
            continue
    return total


def plan_decrypt(
    sources: Iterable[Path],
    credential: Credential | None,
    *,
    out_dir: Path | None = None,
    subdirs: Mapping[Path, Path] | None = None,
    collision: fsops.CollisionPolicy = fsops.CollisionPolicy.ERROR,
    delete_source: bool = False,
    legacy_key: bytes | None = None,
) -> tuple[list[Job], list[Skipped]]:
    jobs: list[Job] = []
    skipped: list[Skipped] = []
    planned_outputs: set[Path] = set()
    for raw in sources:
        src = Path(raw)
        try:
            src = fsops.validate_source_file(src)
        except MemocypherError as exc:
            skipped.append(Skipped(src, exc.message))
            continue

        name = fsops.decrypted_name(_named_as(raw, src, out_dir))
        desired = _target_dir(raw, src, out_dir, subdirs) / name

        if containers.looks_like_container(src):
            if credential is None:
                skipped.append(Skipped(src, Message("no passphrase or key file supplied")))
                continue
            try:
                header = containers.read_header(src)
            except MemocypherError as exc:
                reason = Message("unreadable container: {reason}", reason=exc.message)
                skipped.append(Skipped(src, reason))
                continue
            if header.cred != credential.cred_type:
                reason = Message("needs its key file, not a passphrase")
                if header.is_passphrase:
                    reason = Message("needs its passphrase, not a key file")
                skipped.append(Skipped(src, reason))
                continue
            final = _resolve(desired, collision, planned_outputs, skipped, src)
            if final is None:
                continue
            planned_outputs.add(final)
            jobs.append(
                Job(
                    kind=JobKind.DECRYPT,
                    src=src,
                    dst=final,
                    credential=credential,
                    delete_source=delete_source and _may_delete(raw, src, skipped),
                    overwrite=collision is fsops.CollisionPolicy.OVERWRITE,
                    total_bytes=src.stat().st_size,
                )
            )
        else:
            if legacy_key is None:
                reason = Message("not a container that MemoCypher can read")
                if containers.is_legacy(src):
                    reason = Message("legacy whole-file .enc container; pass a legacy .key")
                skipped.append(Skipped(src, reason))
                continue
            final = _resolve(desired, collision, planned_outputs, skipped, src)
            if final is None:
                continue
            planned_outputs.add(final)
            jobs.append(
                Job(
                    kind=JobKind.DECRYPT_LEGACY,
                    src=src,
                    dst=final,
                    legacy_key=legacy_key,
                    delete_source=delete_source and _may_delete(raw, src, skipped),
                    overwrite=collision is fsops.CollisionPolicy.OVERWRITE,
                    total_bytes=src.stat().st_size,
                )
            )
    return jobs, skipped


def _resolve(
    desired: Path,
    policy: fsops.CollisionPolicy,
    planned_outputs: set[Path],
    skipped: list[Skipped],
    src: Path,
) -> Path | None:
    """Resolve a collision against both the disk and earlier jobs in this batch."""

    def taken(path: Path) -> bool:
        return path.exists() or path in planned_outputs

    if desired in planned_outputs and policy is not fsops.CollisionPolicy.RENAME:
        reason = Message("another file already targets {name}", name=desired.name)
        skipped.append(Skipped(src, reason, collision=True))
        return None

    try:
        resolved = fsops.resolve_collision(desired, policy, taken=taken)
    except MemocypherError as exc:
        collision = isinstance(exc, CollisionError)
        exists = Message("output already exists: {name}", name=desired.name)
        skipped.append(Skipped(src, exists if collision else exc.message, collision=collision))
        return None
    if resolved is None:
        reason = Message("skipped, output exists: {name}", name=desired.name)
        skipped.append(Skipped(src, reason, collision=True))
    return resolved


def run(
    jobs: list[Job],
    *,
    on_event: EventFn | None = None,
    cancel_check: Callable[[], bool] | None = None,
    skipped: list[Skipped] | None = None,
) -> BatchSummary:
    emit = on_event or (lambda _e: None)
    summary = BatchSummary(skipped=list(skipped or []))
    started = time.perf_counter()
    emit(BatchStarted(total=len(jobs)))

    outputs = _Outputs()
    stop = False
    for index, job in enumerate(jobs):
        if stop or (cancel_check and cancel_check()):
            result = ItemResult(job, ItemStatus.CANCELLED, Message("cancelled"))
            summary.results.append(result)
            summary.cancelled = True
            emit(ItemFinished(index, job, result))
            continue
        emit(ItemStarted(index, job))
        result = _run_one(job, index, emit, cancel_check, outputs)
        if result.status is ItemStatus.CANCELLED:
            summary.cancelled = True
            stop = True
        summary.results.append(result)
        summary.skipped += result.skipped
        emit(ItemFinished(index, job, result))

    summary.elapsed = time.perf_counter() - started
    emit(BatchFinished(summary))
    return summary


class _Outputs:
    """The files a run has written, to keep it from replacing one of them.

    The planner compares names as the program sees them. Many drives do not
    tell ``A.txt`` from ``a.txt``, nor the two ways to encode an accented
    letter, and only the drive itself knows. So once names are alike, the drive
    is asked whether they lead to the same file.
    """

    def __init__(self) -> None:
        self._written: dict[str, list[Path]] = {}

    @staticmethod
    def _key(path: Path) -> str:
        return unicodedata.normalize("NFC", str(path)).casefold()

    def add(self, path: Path) -> None:
        self._written.setdefault(self._key(path), []).append(path)

    def include(self, path: Path) -> bool:
        for other in self._written.get(self._key(path), ()):
            with contextlib.suppress(OSError):
                if path.samefile(other):
                    return True
        return False


def _run_one(
    job: Job, index: int, emit: EventFn, cancel_check, outputs: _Outputs
) -> ItemResult:
    started = time.perf_counter()

    def progress(done: int) -> None:
        emit(ItemProgress(index, job, min(done, job.total_bytes or done), job.total_bytes))

    try:
        if outputs.include(job.dst):
            raise MemocypherError(
                "another file of this run was written to {name}", name=job.dst.name
            )
        skipped = _execute(job, progress, cancel_check)
        outputs.add(job.dst)
    except CancelledError:
        return ItemResult(job, ItemStatus.CANCELLED, Message("cancelled"))
    except MemocypherError as exc:
        wrong = isinstance(exc, WrongCredentialError)
        return ItemResult(job, ItemStatus.FAILED, exc.message, wrong_credential=wrong)
    except OSError as exc:
        return ItemResult(job, ItemStatus.FAILED, Message("filesystem error: {error}", error=str(exc)))
    except Exception as exc:  # noqa: BLE001 - last-resort guard for the batch
        return ItemResult(job, ItemStatus.FAILED, Message("unexpected error: {error}", error=repr(exc)))

    elapsed = time.perf_counter() - started
    if job.delete_source:
        try:
            fsops.delete_file(job.src)
        except OSError as exc:
            reason = Message("source not deleted: {reason}", reason=str(exc))
            skipped.append(Skipped(job.src, reason))
    return ItemResult(job, ItemStatus.OK, elapsed=elapsed, skipped=skipped)


def _execute(job: Job, progress, cancel_check) -> list[Skipped]:
    """Run one job and return what it had to leave out."""

    cancel = cancel_check if cancel_check else None
    options = {"progress": progress, "cancel": cancel, "overwrite": job.overwrite}
    if job.kind is JobKind.ENCRYPT:
        containers.encrypt_file(job.src, job.dst, job.credential, **options)
    elif job.kind is JobKind.ENCRYPT_ARCHIVE:
        return _execute_archive(job, options)
    elif job.kind is JobKind.DECRYPT:
        containers.decrypt_file(job.src, job.dst, job.credential, **options)
    elif job.kind is JobKind.DECRYPT_LEGACY:
        containers.decrypt_legacy_file(job.src, job.dst, job.legacy_key, overwrite=job.overwrite)
    else:  # pragma: no cover
        raise ValueError(f"Unknown job kind: {job.kind}")
    return []


def _execute_archive(job: Job, options: dict) -> list[Skipped]:
    """Zip the folder straight into its container.

    The folder is listed before the output is created, because the output may
    be inside it.
    """

    tree = archive.list_folder(job.src)
    with (
        fsops.atomic_writer(job.dst, overwrite=options["overwrite"]) as out,
        containers.sealing_writer(out, job.credential) as container,
    ):
        archive.write_zip(
            job.src, tree, container, cancel=options["cancel"], progress=options["progress"]
        )
    return [Skipped.left_out(job.src, entry, reason) for entry, reason in tree.missing]


class BatchRunner:
    """Run a batch on a worker thread, delivering events through a queue."""

    def __init__(self, jobs: list[Job], *, skipped: list[Skipped] | None = None):
        self._jobs = jobs
        self._skipped = skipped or []
        self.events: queue.Queue[Event] = queue.Queue()
        self._cancel = threading.Event()
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self.summary: BatchSummary | None = None

    def start(self) -> None:
        self._thread.start()

    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)

    def _worker(self) -> None:
        self.summary = run(
            self._jobs,
            on_event=self.events.put,
            cancel_check=self._cancel.is_set,
            skipped=self._skipped,
        )
