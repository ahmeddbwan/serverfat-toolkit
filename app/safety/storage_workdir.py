"""Toolkit-owned storage test directory with race-resistant file creation and ownership-checked cleanup.

* The directory is created with ``mkdir`` (never ``exist_ok``) so an existing path
  can never be adopted; its name carries the run id and a random token.
* It is opened with ``O_NOFOLLOW|O_DIRECTORY`` and its device/inode/owner are verified,
  so symlink or path substitution between approval and use is detected.
* Test files are created ``O_CREAT|O_EXCL|O_NOFOLLOW`` relative to the directory fd,
  so an existing file is never overwritten or truncated.
* Cleanup removes only files this object created (inode-matched) and then ``rmdir``s the
  directory (never recursive).  Anything unexpected is left in place and reported.
"""
from __future__ import annotations

import json
import os
import secrets
import stat
from pathlib import Path


class WorkdirError(RuntimeError):
    pass


class StorageWorkdir:
    def __init__(self, base: str | Path, run_id: str, expected_dev: int | None = None, label: str = "fio"):
        self.base = Path(base)
        safe_run = "".join(c if c.isalnum() or c in "-_" else "_" for c in run_id)[:48] or "run"
        self.label = label
        self._prefix = f".serverfat-{safe_run}-{label}-"
        self.expected_dev = expected_dev
        self.path: Path | None = None
        self._fd: int | None = None
        self._dir_ino: int | None = None
        self._dir_dev: int | None = None
        self._files: dict[str, int] = {}
        self.leftovers: list[str] = []

    # -- creation -----------------------------------------------------------------
    def create(self) -> Path:
        if self.path is not None:
            raise WorkdirError("workdir already created")
        for _ in range(8):
            p = self.base / (self._prefix + secrets.token_hex(6))
            try:
                os.mkdir(p, 0o700)
            except FileExistsError:
                continue
            except OSError as exc:
                raise WorkdirError(f"cannot create test directory in {self.base}: {exc}") from exc
            break
        else:
            raise WorkdirError("could not create a unique test directory")
        try:
            fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            raise WorkdirError(f"test directory {p} replaced during creation: {exc}") from exc
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
            os.close(fd)
            raise WorkdirError(f"test directory {p} has unexpected owner/permissions")
        if self.expected_dev is not None and st.st_dev != self.expected_dev:
            os.close(fd)
            raise WorkdirError(f"test directory {p} is on a different device than the approved target")
        self._fd, self._dir_ino, self._dir_dev, self.path = fd, st.st_ino, st.st_dev, p
        return p

    def verify(self) -> None:
        """Detect directory replacement / symlink substitution / device change."""
        if self.path is None or self._fd is None:
            raise WorkdirError("workdir not created")
        try:
            lst = os.lstat(self.path)
        except OSError as exc:
            raise WorkdirError(f"test directory vanished: {exc}") from exc
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
            raise WorkdirError("test directory was replaced by a symbolic link or non-directory")
        if (lst.st_ino, lst.st_dev) != (self._dir_ino, self._dir_dev):
            raise WorkdirError("test directory identity changed (inode/device)")
        if self.expected_dev is not None and lst.st_dev != self.expected_dev:
            raise WorkdirError("test directory device identity changed")

    def new_file(self, name: str) -> Path:
        if self._fd is None or self.path is None:
            raise WorkdirError("workdir not created")
        if os.sep in name or name in ("", ".", ".."):
            raise WorkdirError("invalid test file name")
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self._fd)
        except FileExistsError as exc:
            raise WorkdirError(f"refusing to overwrite existing file {name}") from exc
        except OSError as exc:
            raise WorkdirError(f"cannot create test file {name}: {exc}") from exc
        try:
            self._files[name] = os.fstat(fd).st_ino
        finally:
            os.close(fd)
        return self.path / name

    # -- cleanup ------------------------------------------------------------------
    def cleanup(self) -> list[str]:
        """Remove only what we created. Returns list of leftovers (empty on full success)."""
        self.leftovers = []
        if self._fd is None or self.path is None:
            return self.leftovers
        try:
            try:
                present = set(os.listdir(self._fd))
            except OSError:
                present = set()
            for name, ino in self._files.items():
                if name not in present:
                    continue
                try:
                    st = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode) and st.st_ino == ino and st.st_uid == os.geteuid():
                        os.unlink(name, dir_fd=self._fd)
                    else:
                        self.leftovers.append(str(self.path / name))
                except OSError:
                    self.leftovers.append(str(self.path / name))
            for extra in sorted(set(os.listdir(self._fd)) - set(self._files)):
                self.leftovers.append(str(self.path / extra))  # not ours: never touched
            try:
                lst = os.lstat(self.path)
                if (lst.st_ino, lst.st_dev) == (self._dir_ino, self._dir_dev) and not self.leftovers:
                    os.rmdir(self.path)
                elif (lst.st_ino, lst.st_dev) != (self._dir_ino, self._dir_dev):
                    self.leftovers.append(f"{self.path} (identity changed; left untouched)")
            except OSError as exc:
                self.leftovers.append(f"{self.path} ({exc})")
        finally:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        return self.leftovers

    def manifest(self) -> dict:
        return {"path": str(self.path) if self.path else None, "files": sorted(self._files), "leftovers": self.leftovers}

    def write_manifest(self, dest: Path) -> None:
        try:
            Path(dest).write_text(json.dumps(self.manifest(), indent=2), encoding="utf-8")
        except OSError:
            pass

