#!/usr/bin/env python3
"""./honk — the Honk developer CLI (setup/doctor/new/dev/build/test).

Zero dependencies beyond Python 3. Run from anywhere; HONK_ROOT resolves to
this file's directory (override with $HONK_ROOT).
"""

import hashlib
import hmac
import os
import platform
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

HONK_ROOT = os.path.abspath(os.environ.get(
    "HONK_ROOT", os.path.dirname(os.path.realpath(__file__))))
IS_WIN = os.name == "nt"


def is_goose_compiler(path):
    """True only for aardappel's Goose compiler (`goose v... (runtime ...)`),
    rejecting unrelated `goose` CLIs on PATH (e.g. Block's AI agent or DB migrator)."""
    if not path or not os.path.isfile(path):
        return False
    try:
        r = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5)
        out = (r.stdout + " " + r.stderr).strip()
        return r.returncode == 0 and out.startswith("goose v") and "runtime " in out
    except (OSError, subprocess.TimeoutExpired):
        return False


def goose_bin():
    if IS_WIN:
        p = os.path.join(HONK_ROOT, "goose_repo", "build", "Release", "goose.exe")
    else:
        p = os.path.join(HONK_ROOT, "goose_repo", "build-linux", "goose")
    if os.path.isfile(p):
        return p
    cand = shutil.which("goose")
    return cand if is_goose_compiler(cand) else None


def run(cmd, cwd=None, capture=False, env=None):
    return subprocess.run(cmd, cwd=cwd or HONK_ROOT, capture_output=capture,
                          text=True, env=env or os.environ)


def toolchain_fingerprint():
    """Canonical toolchain record: goose version/HEAD, cc, honk HEAD."""
    gb = goose_bin()
    goose_ver, goose_head = "", ""
    if gb:
        r = run([gb, "--version"], capture=True)
        goose_ver = r.stdout.strip() or r.stderr.strip()
        goose_head = goose_rev(os.path.join(HONK_ROOT, "goose_repo"), goose_ver)
    cc = shutil.which("gcc") or shutil.which("cc") or ""
    gcc_ver = ""
    if cc:
        r = run([cc, "--version"], capture=True)
        gcc_ver = (r.stdout.strip().splitlines() or [""])[0]
    return {
        "goose": goose_ver,
        "goose_head": goose_head,
        "goose_pinned": PINNED_GOOSE,
        "cc": gcc_ver,
        "honk_head": git_head(HONK_ROOT),
    }


def write_build_info(out_bin, asan):
    """Stamp a `<binary>.build-info` audit sidecar next to build output."""
    try:
        fp = toolchain_fingerprint()
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with open(out_bin + ".build-info", "w") as f:
            f.write(f"honk: {fp['honk_head']}\n")
            f.write(f"goose: {fp['goose']}\n")
            f.write(f"goose-head: {fp['goose_head']}\n")
            f.write(f"cc: {fp['cc']}\n")
            f.write(f"asan: {asan}\n")
            f.write(f"built-at: {ts}\n")
    except OSError:
        pass


def cmd_doctor(_args):
    print(f"Honk root: {HONK_ROOT}")
    ok = True

    def check(name, found, hint):
        nonlocal ok
        print(f"  [{'OK' if found else 'MISS'}] {name}" + ("" if found else f" — {hint}"))
        ok = ok and found

    check("OS is Linux/WSL2", not IS_WIN, "Honk servers need Linux epoll (use WSL2 on Windows)")
    check("python3", bool(shutil.which("python3")), "install Python 3")
    check("gcc/cc", bool(shutil.which("gcc") or shutil.which("cc")), "apt install gcc")
    gb = goose_bin()
    path_goose = shutil.which("goose")
    hint = "run ./honk setup to clone and build the pinned Goose compiler"
    if not gb and path_goose:
        hint = f"found non-compiler 'goose' at {path_goose} (ignored) — run ./honk setup"
    check("goose compiler", bool(gb), hint)
    if gb:
        r = run([gb, "--version"], capture=True)
        print(f"        {r.stdout.strip() or r.stderr.strip()}")
        fp = toolchain_fingerprint()
        pinned = bool(fp["goose_head"]) and fp["goose_head"] == PINNED_GOOSE
        check(f"goose pinned ({PINNED_GOOSE[:9]})", pinned,
              f"got {(fp['goose_head'] or 'unknown')[:9]} — run ./honk setup")
        repo = os.path.join(HONK_ROOT, "goose_repo")
        if os.path.isdir(os.path.join(repo, ".git")):
            gclean = git_clean(repo)
            print(f"  [{'OK' if gclean else 'WARN'}] goose checkout clean"
                  + ("" if gclean else " — local mods make builds unreproducible"))
        elif os.path.isfile(os.path.join(repo, ".honk-goose-rev")):
            print("  [OK] goose prebuilt (verified)")
        print(f"        cc: {fp['cc'] or 'unknown'}")
        print(f"        honk: {(fp['honk_head'] or 'unknown')[:9]}")
    sys_sqlite = os.path.isfile("/usr/include/sqlite3.h")
    usr_sqlite = os.path.isfile(os.path.expanduser("~/.local/sqlite3/usr/include/sqlite3.h"))
    print(f"  [{'OK' if sys_sqlite or usr_sqlite else 'opt.'}] sqlite3 dev files"
          + (" (system)" if sys_sqlite else " (~/.local)" if usr_sqlite else
             " — needed only for SQLite apps (apt install libsqlite3-dev)"))
    return 0 if ok else 1


PINNED_GOOSE = "052dc6ff8d749decc0346ee1bb73dc2772385115"  # v2026.6
GOOSE_UPSTREAM = "https://github.com/aardappel/goose.git"
# No prebuilt bundle has been published for this pin yet: setup builds from
# source (a few minutes) until one is uploaded to the Honk releases.
GOOSE_PREBUILT_URL = ""
GOOSE_PREBUILT_SHA256 = ""
GOOSE_MAX_TARBALL_BYTES = 32 * 1024 * 1024


def git_head(repo):
    try:
        r = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def goose_rev(repo, ver_out=None):
    """Pinned revision for either a git checkout or a verified prebuilt bundle."""
    if os.path.isdir(os.path.join(repo, ".git")):
        return git_head(repo)
    marker = os.path.join(repo, ".honk-goose-rev")
    if not os.path.isfile(marker):
        return ""
    try:
        with open(marker) as f:
            rev = f.read().strip()
    except OSError:
        return ""
    if ver_out is None:
        gb = os.path.join(repo, "build-linux", "goose")
        try:
            r = subprocess.run([gb, "--version"], capture_output=True, text=True, timeout=5)
            ver_out = (r.stdout + " " + r.stderr).strip() if r.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            ver_out = ""
    return rev if rev and rev[:8] in ver_out else ""


def git_clean(repo):
    try:
        r = subprocess.run(["git", "-C", repo, "status", "--porcelain",
                            "--untracked-files=no"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and r.stdout.strip() == ""


def safe_extract_tar(tf, dest_dir):
    """Extract tar members strictly inside dest_dir (reject traversal, absolutes, special files)."""
    dest_real = os.path.realpath(dest_dir)
    for m in tf.getmembers():
        if m.name.startswith("/") or ".." in m.name.replace("\\", "/").split("/"):
            raise ValueError(f"unsafe tar path: {m.name}")
        if not (m.isfile() or m.isdir() or m.issym()):
            raise ValueError(f"unsupported tar member type: {m.name}")
        target = os.path.realpath(os.path.join(dest_real, m.name))
        if target != dest_real and not target.startswith(dest_real + os.sep):
            raise ValueError(f"tar member escapes dest: {m.name}")
        if m.issym():
            link_target = os.path.realpath(os.path.join(os.path.dirname(target), m.linkname))
            if link_target != dest_real and not link_target.startswith(dest_real + os.sep):
                raise ValueError(f"tar symlink escapes dest: {m.name} -> {m.linkname}")
    tf.extractall(dest_dir)


def install_prebuilt_goose(repo, url, want_sha256):
    """Download + SHA-256 verify + smoke-check prebuilt Goose Linux x86_64 bundle.
    Returns 'ok', 'fallback', or 'checksum_mismatch' (fail-closed)."""
    if not want_sha256:
        print("error: missing expected SHA-256 for prebuilt goose", file=sys.stderr)
        return "checksum_mismatch"
    print(f"downloading prebuilt goose ({PINNED_GOOSE[:9]}) ...")
    tmp_dir = tempfile.mkdtemp(prefix=".honk-setup-", dir=HONK_ROOT)
    tar_path = os.path.join(tmp_dir, "goose.tar.gz")
    try:
        h = hashlib.sha256()
        total = 0
        try:
            with urllib.request.urlopen(url, timeout=30) as resp, open(tar_path, "wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > GOOSE_MAX_TARBALL_BYTES:
                        raise ValueError("tarball exceeds size limit")
                    h.update(chunk)
                    out.write(chunk)
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"prebuilt download unavailable ({e}) — falling back to source build")
            return "fallback"

        got_sha = h.hexdigest()
        if not hmac.compare_digest(got_sha, want_sha256.lower()):
            print(f"error: SHA-256 mismatch for prebuilt goose!\n"
                  f"  expected: {want_sha256.lower()}\n"
                  f"  got:      {got_sha}\n"
                  f"refusing to install; run './honk setup --from-source' to build locally.",
                  file=sys.stderr)
            return "checksum_mismatch"

        stage = os.path.join(tmp_dir, "stage")
        os.makedirs(stage)
        try:
            with tarfile.open(tar_path, "r:gz") as tf:
                safe_extract_tar(tf, stage)
        except (tarfile.TarError, OSError, ValueError) as e:
            print(f"prebuilt archive error ({e}) — falling back to source build")
            return "fallback"

        staged_repo = os.path.join(stage, "goose_repo")
        cand = os.path.join(staged_repo, "build-linux", "goose")
        if not is_goose_compiler(cand) or goose_rev(staged_repo) != PINNED_GOOSE:
            print("prebuilt goose binary incompatible with this host — falling back to source build")
            return "fallback"

        if os.path.isdir(repo):
            shutil.rmtree(repo)
        os.replace(staged_repo, repo)
        print(f"installed prebuilt goose {PINNED_GOOSE[:9]} ({total / 1048576:.1f} MiB, SHA-256 verified)")
        return "ok"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def cmd_setup(args):
    """Fresh-clone bootstrap: fetch + verify prebuilt Goose (~3s) or build from source."""
    from_source = False
    for a in args:
        if a == "--from-source":
            from_source = True
        else:
            print(f"error: unknown flag {a} (supported: --from-source)", file=sys.stderr)
            return 2
    if IS_WIN:
        print("Windows native setup is not automated: install MSVC + CMake,",
              "build goose_repo/ manually, or (recommended) use WSL2 and re-run",
              "./honk setup there.", file=sys.stderr)
        return 1
    repo = os.path.join(HONK_ROOT, "goose_repo")
    want_bin = os.path.join(repo, "build-linux", "goose")
    if not from_source and os.path.isfile(want_bin) and goose_rev(repo) == PINNED_GOOSE:
        print("goose already installed at pinned commit; verifying...")
        return cmd_doctor([])
    is_linux_x64 = platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64")
    url = os.environ.get("HONK_GOOSE_URL", GOOSE_PREBUILT_URL)
    sha = os.environ.get("HONK_GOOSE_SHA256", GOOSE_PREBUILT_SHA256)
    if not from_source and is_linux_x64 and url and not os.path.isdir(os.path.join(repo, ".git")):
        res = install_prebuilt_goose(repo, url, sha)
        if res == "ok":
            return cmd_doctor([])
        if res == "checksum_mismatch":
            return 1
    for tool, pkg in (("git", "git"), ("cmake", "cmake"),
                      ("g++", "g++"), ("python3", "python3")):
        if not shutil.which(tool):
            print(f"missing {tool}: run",
                  "'sudo apt-get install -y git cmake g++ python3 make' first",
                  file=sys.stderr)
            return 1
    if os.path.isdir(repo) and not os.path.isdir(os.path.join(repo, ".git")):
        shutil.rmtree(repo)
    if not os.path.isdir(os.path.join(repo, ".git")):
        print(f"cloning {GOOSE_UPSTREAM} ...")
        r = run(["git", "clone", GOOSE_UPSTREAM, repo])
        if r.returncode != 0:
            return 1
    if git_head(repo) != PINNED_GOOSE:
        print(f"checking out pinned goose {PINNED_GOOSE[:9]} ...")
        if run(["git", "-C", repo, "fetch", "origin"]).returncode != 0:
            return 1
        if run(["git", "-C", repo, "checkout", PINNED_GOOSE]).returncode != 0:
            print("checkout failed (local changes in goose_repo?)",
                  file=sys.stderr)
            return 1
    jobs = str(os.cpu_count() or 4)
    print("configuring goose (cmake) ...")
    if run(["cmake", "-B", "build-linux", "-DCMAKE_BUILD_TYPE=Release"],
           cwd=repo, env=cc_env()).returncode != 0:
        return 1
    print(f"building goose (-j{jobs}, a few minutes) ...")
    if run(["cmake", "--build", "build-linux", "--config", "Release",
            "-j", jobs], cwd=repo, env=cc_env()).returncode != 0:
        return 1
    return cmd_doctor([])


HONK_GIT_SOURCE = "ZeDoExter/Honk@v1.5.0"

SCAFFOLD_MAIN = '''// {name} -- a Honk application (no .build file needed).
//
// Run:    ./honk dev {name}        (auto-reload on save)
// Build:  ./honk build {name} --release

import std;
import honk from "{source}";

fn main() {{
    let port = honk::arg_port(18080);
    print("{name} listening on port ", port);
    flush_stdout();
    honk::listen(port) {{ app =>
        app.get("/", "Hello from {name}!");
        app.get("/users/:id") {{
            app.json() {{ j => j.set("id", app.param("id")); }};
        }};
        app.post("/users") {{
            app.require_str("name") {{ n =>
                let age, has_age = app.body_int("age");
                if !has_age {{
                    app.json_error(400, "name (string) and age (int) are required");
                }} else {{
                    app.created_json() {{ j =>
                        j.set("created", true);
                        j.set("name", n);
                        j.set("age", age);
                    }};
                }}
            }};
        }};
    }};
}}
'''


def portable_source(dest_dir, use_git=False):
    if use_git:
        return HONK_GIT_SOURCE
    try:
        rel = os.path.relpath(HONK_ROOT, dest_dir).replace("\\", "/")
        if not rel.startswith("."):
            rel = "./" + rel
        return rel
    except ValueError:
        return HONK_ROOT.replace("\\", "/")


def cmd_new(args):
    use_git = False
    pos = []
    for a in args:
        if a == "--git":
            use_git = True
        elif a.startswith("-"):
            print(f"error: unknown flag {a} (supported: --git)", file=sys.stderr)
            return 2
        else:
            pos.append(a)
    if len(pos) != 1:
        print("usage: ./honk new <app-name> [--git]  (aliases: init)", file=sys.stderr)
        return 2
    dest = os.path.abspath(pos[0])
    if os.path.exists(dest):
        print(f"error: {dest} already exists", file=sys.stderr)
        return 1
    os.makedirs(dest)
    src = portable_source(dest, use_git=use_git)
    with open(os.path.join(dest, "main.goose"), "w") as f:
        f.write(SCAFFOLD_MAIN.format(name=os.path.basename(dest), source=src))
    print(f"scaffolded {dest}/main.goose (import honk from \"{src}\")")
    print(f"  ./honk dev {dest}     # run with auto-reload")
    print(f"  ./honk build {dest} --release")
    return 0


def resolve_app(path):
    """Return (app_dir, goose_file, app_name) for a path-or-cwd app."""
    if path and path.endswith(".goose"):
        app_dir = os.path.dirname(os.path.abspath(path)) or os.getcwd()
        goose_file = os.path.abspath(path)
    else:
        app_dir = os.path.abspath(path or os.getcwd())
        cands = [os.path.join(app_dir, n) for n in ("main.goose", "app.goose")]
        goose_file = next((c for c in cands if os.path.isfile(c)), None)
        if goose_file is None:
            print(f"error: no main.goose/app.goose in {app_dir}", file=sys.stderr)
            return None
    return app_dir, goose_file, os.path.splitext(os.path.basename(goose_file))[0]


def sqlite_env():
    """CPATH/LIBRARY_PATH for a user-space sqlite3 (no-op if system-wide)."""
    base = os.path.expanduser("~/.local/sqlite3/usr")
    inc = os.path.join(base, "include")
    lib = os.path.join(base, "lib", "x86_64-linux-gnu")
    env = {}
    if os.path.isfile(os.path.join(inc, "sqlite3.h")):
        prev = os.environ.get("CPATH")
        env["CPATH"] = inc + (":" + prev if prev else "")
    if os.path.lexists(os.path.join(lib, "libsqlite3.so")):
        prev = os.environ.get("LIBRARY_PATH")
        env["LIBRARY_PATH"] = lib + (":" + prev if prev else "")
    return env


def uses_sqlite(goose_file):
    try:
        with open(goose_file) as f:
            return "honk_sqlite" in f.read()
    except OSError:
        return False


def uses_gzip(goose_file):
    try:
        with open(goose_file) as f:
            return "honk_gzip" in f.read()
    except OSError:
        return False


def uses_sock(goose_file):
    try:
        with open(goose_file) as f:
            txt = f.read()
            return any(k in txt for k in (
                "honk_redis", "honk_pg", "honk_http", "honk_s3",
                "honk_nats", "honk_otlp",
            ))
    except OSError:
        return False


def uses_tls(goose_file):
    try:
        with open(goose_file) as f:
            return "honk_tls" in f.read()
    except OSError:
        return False


def uses_crypto(goose_file):
    try:
        with open(goose_file) as f:
            txt = f.read()
            return "honk_jwks" in txt or "honk_crypto" in txt
    except OSError:
        return False


def uses_proc(goose_file):
    try:
        with open(goose_file) as f:
            return "honk_proc" in f.read()
    except OSError:
        return False


def cc_env():
    """Compiler env: route C compiles through ccache when installed (same
    compiler/flags, just cached — zero effect on output binaries)."""
    env = dict(os.environ)
    env.update(sqlite_env())
    if shutil.which("ccache"):
        env.setdefault("CC", "ccache gcc")
        env.setdefault("CXX", "ccache g++")
    return env


def build_app(goose_file, out_bin, asan=False):
    gb = goose_bin()
    if not gb:
        return False, "goose compiler not found — run './honk setup' first (or check './honk doctor')"
    env = cc_env()
    if not asan:
        r = run([gb, "build", goose_file, "-o", out_bin], capture=True, env=env)
        ok = r.returncode == 0
        if ok:
            write_build_info(out_bin, asan=False)
        return ok, (r.stdout + r.stderr)[-3000:]
    stem = os.path.splitext(out_bin)[0]
    standalone = stem + ".standalone.c"
    r = run([gb, "-o", standalone, "--standalone", goose_file], capture=True, env=env)
    if r.returncode != 0:
        return False, (r.stdout + r.stderr)[-3000:]
    shim = os.path.join(HONK_ROOT, "src", "shim")
    rt = os.path.join(HONK_ROOT, "goose_repo", "src", "runtime")
    cc = env.get("CC", shutil.which("gcc") or "cc").split()
    srcs = [f"{shim}/honk_shim.c", f"{shim}/honk_supervisor.c", f"{shim}/picohttpparser.c"]
    libs = ["-lm", "-pthread", "-ldl"]
    if uses_sqlite(goose_file):
        srcs.append(f"{shim}/honk_sqlite_shim.c")
        libs.append("-lsqlite3")
    if uses_gzip(goose_file):
        srcs.append(f"{shim}/honk_gzip_shim.c")
        libs.append("-lz")
    if uses_sock(goose_file):
        srcs.append(f"{shim}/honk_sock_shim.c")
    if uses_tls(goose_file):
        srcs.append(f"{shim}/honk_tls_shim.c")
        srcs.append(f"{shim}/honk_h2.c")
    if uses_crypto(goose_file):
        srcs.append(f"{shim}/honk_crypto_shim.c")
    if uses_proc(goose_file):
        srcs.append(f"{shim}/honk_proc_shim.c")
    # One TU per cc call: ccache cannot cache multi-file compiles, and the
    # shim objects are identical across every ASan target (cache hits).
    objdir = stem + ".asan.d"
    os.makedirs(objdir, exist_ok=True)
    objs, log = [], ""
    for src in [standalone, *srcs]:
        obj = os.path.join(objdir, os.path.basename(src) + ".o")
        r = run([*cc, "-O1", "-g", "-fsanitize=address,undefined",
                 "-fno-sanitize-recover=all", f"-I{shim}", f"-I{rt}",
                 "-c", src, "-o", obj], capture=True, env=env)
        log += (r.stdout + r.stderr)[-1000:]
        if r.returncode != 0:
            shutil.rmtree(objdir, ignore_errors=True)
            try:
                os.remove(standalone)
            except OSError:
                pass
            return False, log[-3000:]
        objs.append(obj)
    r = run([*cc, *objs, "-o", out_bin, *libs,
             "-fsanitize=address,undefined"], capture=True, env=env)
    try:
        os.remove(standalone)
        shutil.rmtree(objdir, ignore_errors=True)
    except OSError:
        pass
    ok = r.returncode == 0
    if ok:
        write_build_info(out_bin, asan=True)
    return ok, (r.stdout + r.stderr + log)[-3000:]


def cmd_build(args):
    path, asan = None, False
    for a in args:
        if a == "--asan":
            asan = True
        elif a == "--release":
            pass
        elif a.startswith("-"):
            print(f"error: unknown flag {a}", file=sys.stderr)
            return 2
        else:
            path = a
    app = resolve_app(path)
    if app is None:
        return 2
    app_dir, goose_file, name = app
    dist = os.path.join(app_dir, "dist")
    os.makedirs(dist, exist_ok=True)
    out = os.path.join(dist, name + ("_asan" if asan else ""))
    print(f"building {goose_file} -> {out} ({'asan' if asan else 'release'}) ...")
    t0 = time.time()
    ok, log = build_app(goose_file, out, asan=asan)
    dt = time.time() - t0
    if not ok:
        print(log)
        print("BUILD FAILED", file=sys.stderr)
        return 1
    kb = os.path.getsize(out) / 1024
    print(f"built in {dt:.1f}s: {out} ({kb:.1f} KiB)")
    return 0


WATCH_EXTS = (".goose", ".c", ".h", ".sql", ".build")
COMPILED_EXTS = (".goose", ".c", ".h", ".build")
WATCH_SKIP_DIRS = {".git", "node_modules", "dist", "build", "goose_repo", "__pycache__"}


def watch_mtimes(dirs):
    out = {}
    for app_dir in dirs:
        for root, ds, files in os.walk(app_dir):
            ds[:] = [d for d in ds if d not in WATCH_SKIP_DIRS]
            for fn in files:
                if fn.endswith(WATCH_EXTS):
                    p = os.path.join(root, fn)
                    try:
                        out[p] = os.path.getmtime(p)
                    except OSError:
                        pass
    return out


def cmd_dev(args):
    sys.stdout.reconfigure(line_buffering=True)
    if not goose_bin():
        print("error: goose compiler not found — run './honk setup' first", file=sys.stderr)
        return 1
    rest = list(args)
    extra_watch = []
    while "--watch" in rest:
        wi = rest.index("--watch")
        if wi + 1 >= len(rest):
            print("error: --watch needs a directory", file=sys.stderr)
            return 2
        extra_watch.append(rest.pop(wi + 1))
        rest.pop(wi)
    path = rest[0] if rest and not rest[0].startswith("-") else None
    extra = [a for a in rest if a != path]
    app = resolve_app(path)
    if app is None:
        return 2
    app_dir, goose_file, name = app
    out = os.path.join(app_dir, f".honk-dev-{name}")
    watch_dirs = [app_dir] + [d if os.path.isabs(d) else os.path.abspath(d)
                              for d in extra_watch]
    print(f"dev {goose_file} (rebuild on save, Ctrl-C to stop)")
    proc = None
    stopping = False

    def kill_tree(p, sig):
        if IS_WIN:
            p.terminate() if sig == signal.SIGTERM else p.kill()
            return
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                p.send_signal(sig)
            except OSError:
                pass

    def spawn():
        nonlocal proc
        kw = {"cwd": app_dir}
        if not IS_WIN:
            kw["start_new_session"] = True
        proc = subprocess.Popen([out] + extra, **kw)
        print(f"[dev] up: {out} (pid {proc.pid})")

    def start():
        ok, log = build_app(goose_file, out)
        if not ok:
            print(log)
            print("[dev] build failed — fix and save to retry")
            return
        spawn()

    def stop():
        nonlocal proc
        p = proc
        proc = None
        if not p or p.poll() is not None:
            return
        kill_tree(p, signal.SIGTERM)
        try:
            p.wait(timeout=1.5)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            kill_tree(p, signal.SIGKILL)
            try:
                p.wait(timeout=1.0)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                pass

    def on_sig(_signum, _frame):
        nonlocal stopping
        if stopping:
            if proc and proc.poll() is None:
                kill_tree(proc, signal.SIGKILL)
            raise SystemExit(130)
        stopping = True
        raise KeyboardInterrupt

    prev_int = signal.signal(signal.SIGINT, on_sig)
    prev_term = signal.signal(signal.SIGTERM, on_sig)
    try:
        start()
        known = watch_mtimes(watch_dirs)
        while not stopping:
            time.sleep(0.25)
            if proc and proc.poll() is not None:
                print(f"[dev] process exited (code {proc.returncode}) — waiting for changes")
                proc = None
            now = watch_mtimes(watch_dirs)
            if now != known:
                changed = [p for p in set(now) | set(known) if now.get(p) != known.get(p)]
                known = now
                if any(p.endswith(COMPILED_EXTS) for p in changed):
                    print("[dev] change detected — rebuilding...")
                    stop()
                    start()
                else:
                    print("[dev] data-only change — restarting...")
                    stop()
                    if os.path.isfile(out):
                        spawn()
                    else:
                        start()
    except KeyboardInterrupt:
        print("\n[dev] stopping", flush=True)
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        stop()
        try:
            if os.path.exists(out):
                os.remove(out)
        except OSError:
            pass
    return 0


def cmd_test(_args):
    gb = goose_bin()
    if not gb:
        print("error: goose compiler not found (run ./honk doctor)", file=sys.stderr)
        return 1
    fails = []

    def gate(title, fn):
        print(f"\n### {title}")
        try:
            fn()
        except subprocess.CalledProcessError as e:
            print(f"FAILED (exit {e.returncode})")
            fails.append(title)
            return
        print("PASS")

    def build(goose_src, out):
        env = dict(os.environ)
        env.update(sqlite_env())
        r = run([gb, "build", goose_src, "-o", out], capture=True, env=env)
        if r.returncode != 0:
            print((r.stdout + r.stderr)[-2000:])
            raise subprocess.CalledProcessError(r.returncode, goose_src)

    def build_asan(goose_src, out):
        ok, log = build_app(goose_file=goose_src, out_bin=out, asan=True)
        if not ok:
            print(log[-2000:])
            raise subprocess.CalledProcessError(1, goose_src)

    def suite(cmd):
        r = run(cmd)
        if r.returncode != 0:
            raise subprocess.CalledProcessError(r.returncode, cmd)

    gate("build: servers + stack + unit + helpers + dsl + net + fullstack-test + quickstart + fullstack", lambda: [
        build("src/server_minimal.goose", "src/server_minimal"),
        build("src/server.goose", "src/server"),
        build("test/test_stack_discipline.goose", "test/test_stack_discipline"),
        build("test/test_unit_app.goose", "test/test_unit_app"),
        build("test/test_unit_extras.goose", "test/test_unit_extras"),
        build("test/test_redis.goose", "test/test_redis"),
        build("test/test_pg.goose", "test/test_pg"),
        build("test/test_http.goose", "test/test_http"),
        build("test/test_metrics_multi.goose", "test/test_metrics_multi"),
        build("test/test_jwks.goose", "test/test_jwks"),
        build("test/app_grpc.goose", "test/app_grpc"),
        build("test/test_nats.goose", "test/test_nats"),
        build("test/test_otlp.goose", "test/test_otlp"),
        build("examples/microservices/users_svc.goose", "examples/microservices/users_svc"),
        build("examples/microservices/gateway.goose", "examples/microservices/gateway"),
        build("test/helpers_app.goose", "test/helpers_app"),
        build("test/app_dsl.goose", "test/app_dsl"),
        build("test/app_net.goose", "test/app_net"),
        build("test/app_ws_pubsub.goose", "test/app_ws_pubsub"),
        build("test/app_tls.goose", "test/app_tls"),
        build("test/app_fullstack.goose", "test/app_fullstack"),
        build("test/test_cancel.goose", "test/test_cancel"),
        build("test/test_supervisor.goose", "test/test_supervisor"),
        build("test/test_async_stream.goose", "test/test_async_stream"),
        build("test/test_proc.goose", "test/test_proc"),
        build("test/test_util.goose", "test/test_util"),
        build("test/test_s3.goose", "test/test_s3"),
        build("test/test_crypto.goose", "test/test_crypto"),
        build("examples/quickstart/app.goose", "examples/quickstart/app"),
        build("examples/fullstack_todo/app.goose", "examples/fullstack_todo/app"),
        build("examples/auth_ssr/app.goose", "examples/auth_ssr/app"),
    ])
    gate("cli regression suite (goose_bin, new, build, dev Ctrl-C)",
         lambda: suite(["python3", "test/test_cli.py"]))
    gate("stack discipline 900k turns",
         lambda: suite(["./test/test_stack_discipline"]))
    gate("in-memory unit suite (Release)",
         lambda: suite(["./test/test_unit_app"]))
    gate("html + pw unit suite (Release)",
         lambda: suite(["./test/test_unit_extras"]))
    gate("redis RESP2 suite (Release)",
         lambda: suite(["python3", "test/test_redis.py", "./test/test_redis", "Release"]))
    gate("postgres Wire v3 + SCRAM suite (Release)",
         lambda: suite(["python3", "test/test_pg.py", "./test/test_pg", "Release"]))
    gate("outbound HTTP/1.1 suite (Release)",
         lambda: suite(["python3", "test/test_http.py", "./test/test_http", "Release"]))
    gate("multi-worker observability suite (Release)",
         lambda: suite(["python3", "test/test_metrics_multi.py", "./test/test_metrics_multi", "18510", "Release"]))
    gate("JWKS / asymmetric JWT suite (Release)",
         lambda: suite(["python3", "test/test_jwks.py", "./test/test_jwks", "18499", "Release"]))
    gate("gRPC + h2c suite (Release)",
         lambda: suite(["python3", "test/test_grpc.py", "./test/app_grpc", "18520", "Release"]))
    gate("NATS suite (Release)",
         lambda: suite(["python3", "test/test_nats.py", "./test/test_nats", "Release"]))
    gate("OTLP exporter suite (Release)",
         lambda: suite(["python3", "test/test_otlp.py", "./test/test_otlp", "Release"]))
    gate("microservices reference stack (Release)",
         lambda: suite(["python3", "test/test_microservices.py", "./examples/microservices/gateway", "./examples/microservices/users_svc", "Release"]))
    gate("transport suite (Release)",
         lambda: suite(["python3", "test/test_transport.py", "./src/server_minimal"]))
    gate("framework suite (Release)",
         lambda: suite(["python3", "test/test_framework.py", "./src/server", "18210", "Release"]))
    gate("web-helper suite (Release)",
         lambda: suite(["python3", "test/test_web.py", "./test/helpers_app", "18420", "Release"]))
    gate("app-dsl + runtime suite (Release)",
         lambda: suite(["python3", "test/test_dsl.py", "./test/app_dsl", "18430", "Release"]))
    gate("net suite (Release)",
         lambda: suite(["python3", "test/test_net.py", "./test/app_net", "18470", "Release"]))
    gate("cross-worker WS pub/sub suite (Release)",
         lambda: suite(["python3", "test/test_ws_pubsub.py", "./test/app_ws_pubsub", "18490", "Release"]))
    gate("native TLS HTTPS/WSS suite (Release)",
         lambda: suite(["python3", "test/test_tls.py", "./test/app_tls", "18495", "Release"]))
    gate("async SSE + chunked stream suite (Release)",
         lambda: suite(["python3", "test/test_async_stream.py", "./test/test_async_stream", "18492", "Release"]))
    gate("kernel cancel + deadline suite (Release)",
         lambda: suite(["python3", "test/test_cancel.py", "./test/test_cancel", "Release"]))
    gate("dedicated supervisor suite (Release)",
         lambda: suite(["python3", "test/test_supervisor.py", "./test/test_supervisor", "18530", "Release"]))
    gate("proc + fs suite (Release)",
         lambda: suite(["python3", "test/test_proc.py", "./test/test_proc", "Release"]))
    gate("stdlib util + on_tick suite (Release)",
         lambda: suite(["python3", "test/test_util.py", "./test/test_util", "Release"]))
    gate("S3 SigV4 + outbound multipart suite (Release)",
         lambda: suite(["python3", "test/test_s3.py", "./test/test_s3", "Release"]))
    gate("crypto AES-256-GCM + HKDF suite (Release)",
         lambda: suite(["python3", "test/test_crypto.py", "./test/test_crypto", "Release"]))
    gate("build: ASan server + unit + helpers + dsl + net + fullstack-test + fullstack", lambda: [
        build_asan("src/server.goose", "src/server_asan"),
        build_asan("test/test_unit_app.goose", "test/test_unit_app_asan"),
        build_asan("test/test_unit_extras.goose", "test/test_unit_extras_asan"),
        build_asan("test/test_redis.goose", "test/test_redis_asan"),
        build_asan("test/test_pg.goose", "test/test_pg_asan"),
        build_asan("test/test_http.goose", "test/test_http_asan"),
        build_asan("test/test_metrics_multi.goose", "test/test_metrics_multi_asan"),
        build_asan("test/test_jwks.goose", "test/test_jwks_asan"),
        build_asan("test/app_grpc.goose", "test/app_grpc_asan"),
        build_asan("test/test_nats.goose", "test/test_nats_asan"),
        build_asan("test/test_otlp.goose", "test/test_otlp_asan"),
        build_asan("examples/microservices/users_svc.goose", "examples/microservices/users_svc_asan"),
        build_asan("examples/microservices/gateway.goose", "examples/microservices/gateway_asan"),
        build_asan("test/helpers_app.goose", "test/helpers_app_asan"),
        build_asan("test/app_dsl.goose", "test/app_dsl_asan"),
        build_asan("test/app_net.goose", "test/app_net_asan"),
        build_asan("test/app_ws_pubsub.goose", "test/app_ws_pubsub_asan"),
        build_asan("test/app_tls.goose", "test/app_tls_asan"),
        build_asan("test/app_fullstack.goose", "test/app_fullstack_asan"),
        build_asan("test/test_cancel.goose", "test/test_cancel_asan"),
        build_asan("test/test_supervisor.goose", "test/test_supervisor_asan"),
        build_asan("test/test_async_stream.goose", "test/test_async_stream_asan"),
        build_asan("test/test_proc.goose", "test/test_proc_asan"),
        build_asan("test/test_util.goose", "test/test_util_asan"),
        build_asan("test/test_s3.goose", "test/test_s3_asan"),
        build_asan("test/test_crypto.goose", "test/test_crypto_asan"),
        build_asan("examples/fullstack_todo/app.goose", "examples/fullstack_todo/app_asan"),
    ])
    gate("in-memory unit suite (ASan+UBSan+LSan)",
         lambda: suite(["./test/test_unit_app_asan"]))
    gate("html + pw unit suite (ASan+UBSan+LSan)",
         lambda: suite(["./test/test_unit_extras_asan"]))
    gate("redis RESP2 suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_redis.py", "./test/test_redis_asan", "ASan"]))
    gate("postgres Wire v3 + SCRAM suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_pg.py", "./test/test_pg_asan", "ASan"]))
    gate("outbound HTTP/1.1 suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_http.py", "./test/test_http_asan", "ASan"]))
    gate("multi-worker observability suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_metrics_multi.py", "./test/test_metrics_multi_asan", "18511", "ASan"]))
    gate("JWKS / asymmetric JWT suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_jwks.py", "./test/test_jwks_asan", "18500", "ASan"]))
    gate("gRPC + h2c suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_grpc.py", "./test/app_grpc_asan", "18521", "ASan"]))
    gate("NATS suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_nats.py", "./test/test_nats_asan", "ASan"]))
    gate("OTLP exporter suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_otlp.py", "./test/test_otlp_asan", "ASan"]))
    gate("microservices reference stack (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_microservices.py", "./examples/microservices/gateway_asan", "./examples/microservices/users_svc_asan", "ASan"]))
    gate("framework suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_framework.py", "./src/server_asan", "18310", "ASan"]))
    gate("web-helper suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_web.py", "./test/helpers_app_asan", "18421", "ASan"]))
    gate("app-dsl + runtime suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_dsl.py", "./test/app_dsl_asan", "18460", "ASan"]))
    gate("net suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_net.py", "./test/app_net_asan", "18471", "ASan"]))
    gate("cross-worker WS pub/sub suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_ws_pubsub.py", "./test/app_ws_pubsub_asan", "18491", "ASan"]))
    gate("native TLS HTTPS/WSS suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_tls.py", "./test/app_tls_asan", "18496", "ASan"]))
    gate("async SSE + chunked stream suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_async_stream.py", "./test/test_async_stream_asan", "18540", "ASan"]))
    gate("kernel cancel + deadline suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_cancel.py", "./test/test_cancel_asan", "ASan"]))
    gate("dedicated supervisor suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_supervisor.py", "./test/test_supervisor_asan", "18535", "ASan"]))
    gate("proc + fs suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_proc.py", "./test/test_proc_asan", "ASan"]))
    gate("stdlib util + on_tick suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_util.py", "./test/test_util_asan", "ASan"]))
    gate("S3 SigV4 + outbound multipart suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_s3.py", "./test/test_s3_asan", "ASan"]))
    gate("crypto AES-256-GCM + HKDF suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_crypto.py", "./test/test_crypto_asan", "ASan"]))
    gate("fullstack suite (Release)",
         lambda: suite(["python3", "test/test_fullstack.py", "./test/app_fullstack", "18440", "Release"]))
    gate("fullstack suite (ASan+UBSan+LSan)",
         lambda: suite(["python3", "test/test_fullstack.py", "./test/app_fullstack_asan", "18450", "ASan"]))
    gate("auth+ssr starter suite (Release)",
         lambda: suite(["python3", "test/test_auth_ssr.py", "./examples/auth_ssr/app", "18498", "Release"]))

    print(f"\n{'ALL GREEN' if not fails else 'FAILURES: ' + ', '.join(fails)}")
    return 0 if not fails else 1


def main(argv):
    cmds = {"doctor": cmd_doctor, "setup": cmd_setup, "new": cmd_new, "init": cmd_new,
            "dev": cmd_dev, "build": cmd_build, "test": cmd_test}
    if len(argv) < 2 or argv[1] not in cmds:
        print("usage: ./honk {setup|doctor|new|dev|build|test} [...]", file=sys.stderr)
        return 2
    return cmds[argv[1]](argv[2:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
