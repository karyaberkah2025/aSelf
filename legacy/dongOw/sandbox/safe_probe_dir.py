from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path


class PreexistingPathAbort(RuntimeError):
    pass


class SafeProbeDir:
    """Private probe directory with dirfd-relative operations and identity-checked cleanup."""

    def __init__(self, path: str):
        self.path = os.fspath(path)
        target = Path(self.path)
        self.leaf = target.name
        if self.leaf in ("", ".", "..") or os.sep in self.leaf or (os.altsep and os.altsep in self.leaf):
            raise ValueError("probe path must end in one directory component")
        self.parent = str(target.parent.resolve(strict=True))
        self.parent_fd: int | None = None
        self.dfd: int | None = None
        self.created = False
        self.ident: tuple[int, int] | None = None
        self.files: dict[str, tuple[int, int]] = {}
        # Keeping file FDs open prevents inode reuse before cleanup verification.
        self.file_fds: dict[str, int] = {}
        self.errors: list[str] = []
        self.cleanup_complete: bool | None = None

    @staticmethod
    def _identity(st: os.stat_result) -> tuple[int, int]:
        return st.st_dev, st.st_ino

    def __enter__(self) -> "SafeProbeDir":
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
        self.parent_fd = os.open(self.parent, flags)
        try:
            os.mkdir(self.leaf, 0o700, dir_fd=self.parent_fd)
        except FileExistsError:
            os.close(self.parent_fd)
            self.parent_fd = None
            raise PreexistingPathAbort(self.path)
        except BaseException:
            os.close(self.parent_fd)
            self.parent_fd = None
            raise

        self.created = True
        try:
            self.dfd = os.open(
                self.leaf,
                flags | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=self.parent_fd,
            )
            opened = os.fstat(self.dfd)
            self.ident = self._identity(opened)
            named = os.stat(self.leaf, dir_fd=self.parent_fd, follow_symlinks=False)
            if not stat.S_ISDIR(opened.st_mode) or self._identity(opened) != self._identity(named):
                raise RuntimeError("probe directory identity changed during open")
            if opened.st_uid != os.geteuid() or (stat.S_IMODE(opened.st_mode) & 0o077):
                raise RuntimeError("probe directory ownership or permissions unsafe")
            self.add_file(".nonce", secrets.token_hex(16).encode())
            return self
        except BaseException:
            self._abort_enter()
            raise

    def _validate_child_name(self, name: str) -> None:
        if (
            not isinstance(name, str)
            or not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
            or "\x00" in name
        ):
            raise ValueError("file name must be a single safe path component")

    def add_file(self, name: str, data: bytes = b"") -> None:
        self._validate_child_name(name)
        if self.dfd is None:
            raise RuntimeError("probe directory is not open")
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(name, flags, 0o600, dir_fd=self.dfd)
        st = os.fstat(fd)
        self.files[name] = self._identity(st)
        self.file_fds[name] = fd
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
            raise RuntimeError("created probe file failed ownership/type checks")
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

    def _abort_enter(self) -> None:
        if self.dfd is not None:
            try:
                for name, ident in self.files.items():
                    try:
                        st = os.stat(name, dir_fd=self.dfd, follow_symlinks=False)
                        anchor = self.file_fds.get(name)
                        if anchor is not None and self._identity(st) == ident == self._identity(os.fstat(anchor)):
                            os.unlink(name, dir_fd=self.dfd)
                    except OSError:
                        pass
                for anchor in self.file_fds.values():
                    try:
                        os.close(anchor)
                    except OSError:
                        pass
                self.file_fds.clear()
            finally:
                os.close(self.dfd)
                self.dfd = None
        if self.parent_fd is not None and self.created and self.ident is not None:
            try:
                named = os.stat(self.leaf, dir_fd=self.parent_fd, follow_symlinks=False)
                if self._identity(named) == self.ident:
                    os.rmdir(self.leaf, dir_fd=self.parent_fd)
            except OSError:
                pass
        if self.parent_fd is not None:
            os.close(self.parent_fd)
            self.parent_fd = None

    def __exit__(self, *exc) -> bool:
        if self.dfd is None or self.parent_fd is None or self.ident is None:
            self.cleanup_complete = False
            return False

        for name, ident in self.files.items():
            try:
                st = os.stat(name, dir_fd=self.dfd, follow_symlinks=False)
                anchor = self.file_fds.get(name)
                if anchor is None or self._identity(st) != ident or self._identity(os.fstat(anchor)) != ident:
                    self.errors.append(f"identity_changed:{name}")
                    continue
                os.unlink(name, dir_fd=self.dfd)
            except FileNotFoundError:
                self.errors.append(f"missing:{name}")
            except OSError as error:
                self.errors.append(f"unlink:{name}:{error.errno}")

        try:
            named = os.stat(self.leaf, dir_fd=self.parent_fd, follow_symlinks=False)
            if self._identity(named) != self.ident:
                self.errors.append("path_identity_changed")
            else:
                os.rmdir(self.leaf, dir_fd=self.parent_fd)
        except FileNotFoundError:
            self.errors.append("path_missing_before_cleanup")
        except OSError as error:
            self.errors.append(f"rmdir:{error.errno}")

        try:
            os.stat(self.leaf, dir_fd=self.parent_fd, follow_symlinks=False)
            path_absent = False
        except FileNotFoundError:
            path_absent = True
        except OSError:
            path_absent = False

        for anchor in self.file_fds.values():
            try:
                os.close(anchor)
            except OSError:
                pass
        self.file_fds.clear()
        os.close(self.dfd)
        os.close(self.parent_fd)
        self.dfd = self.parent_fd = None
        self.cleanup_complete = path_absent and not self.errors
        return False
