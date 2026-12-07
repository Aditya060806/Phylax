"""System-call profile: which kernel services the program asks for.

Two routes lead to the same feature, so static and dynamic programs are
comparable:
  * statically linked code (typical for IoT malware): syscall sites recovered
    by lift.py, with each chip's numbering already mapped to a shared name;
  * dynamically linked code (typical for firmware packages): the libc
    functions it imports, mapped onto the same names.

Only presence is used, never counts: a static binary has many syscall sites
while a dynamic one imports each function once, and counts would let the
model learn "static vs dynamic" instead of behaviour (leakage guard).
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

# Variants that mean the same behaviour collapse to one name.
ALIASES = {
    "socketcall": "socket", "accept4": "accept", "exit_group": "exit", "_exit": "exit", "_Exit": "exit",
    "openat": "open", "open64": "open", "clone": "fork", "vfork": "fork", "dup3": "dup2", "dup": "dup2",
    "unlinkat": "unlink", "readlinkat": "readlink", "pselect6": "select", "getdents64": "getdents",
    "readdir": "getdents", "readdir64": "getdents", "execv": "execve", "execvp": "execve", "execl": "execve",
    "execlp": "execve", "system": "execve", "popen": "execve", "waitpid": "wait4", "wait": "wait4",
    "usleep": "nanosleep", "sleep": "nanosleep", "time": "gettimeofday", "clock_gettime": "gettimeofday",
    "send": "sendto", "recv": "recvfrom", "poll": "select",
}


def unify(name: str) -> str:
    return ALIASES.get(name, name)


@lru_cache(maxsize=None)
def vocabulary() -> tuple[str, ...]:
    data = json.loads(resources.files("phylax.data").joinpath("syscalls.json").read_text())
    names = {unify(n) for k, t in data.items() if not k.startswith("_") for n in t.values()}
    return tuple(sorted(names))


def names() -> list[str]:
    return [f"sys.{n}" for n in vocabulary()] + ["sys.distinct"]


def profile(syscalls: list[str], imports: set[str] | frozenset = frozenset()) -> set[str]:
    vocab = set(vocabulary())
    seen = {unify(s) for s in syscalls}
    seen |= {unify(i) for i in imports if unify(i) in vocab}
    return seen & vocab


def extract(syscalls: list[str], imports: set[str] | frozenset = frozenset()) -> list[float]:
    p = profile(syscalls, imports)
    return [1.0 if n in p else 0.0 for n in vocabulary()] + [float(len(p))]
