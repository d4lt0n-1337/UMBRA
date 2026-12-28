# UMBRA

ftrace-based rootkit PoC for Linux x86_64 (kernel 7.2.15+kali-amd64).

Hooks `__x64_sys_kill` via ftrace. When signal **1337** is sent, execution is
redirected to `LPE()` which escalates the current task to root (uid/gid 0).
<img src="https://raw.githubusercontent.com/d4lt0n-1337/UMBRA/refs/heads/main/umbra.jpg" alt="cover">
## Files

- `hook.c`       — main module source (UMBRA)
- `ftrace_helper.h` — ftrace hooking helpers (`fh_install_hooks`, etc.)
- `Makefile`     — kernel module build

## Build

```sh
make
```

Produces `hook.ko`.

## Usage

```sh
sudo insmod hook.ko
kill -1337 <pid>   # triggers LPE -> root
sudo rmmod hook    # removes the hook
```

## Author

D4LT0N <resd4lt0n@gmail.com>

> **Warning:** This is malicious PoC code. It can crash the kernel and compromise
> the system. Only test in an isolated, disposable VM.
> project still in progress.
