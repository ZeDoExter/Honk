// honk_proc.goose -- opt-in zero-shell subprocess runner + OS filesystem ops.
//
// Declared beside honk_proc.build so apps need no .build file of their own:
//   import honk from "..";
//   import honk_proc from "../proc";
//
// Links zero external libraries (POSIX libc in src/shim/honk_proc_shim.c);
// apps that never import honk_proc compile 0 bytes of this module.

namespace honk_proc;

import std;

extern fn hproc_pipe(argc: i32, args_buf: const u8[:], stdin_data: const u8[:],
                     stdout_out: u8[>..]&, stderr_out: u8[>..]&,
                     timeout_ms: i32, max_out: i64, cwd: const u8[:],
                     meta_out: i64[:]) -> i32;
extern fn hproc_spawn(argc: i32, args_buf: const u8[:], cwd: const u8[:]) -> i32;
extern fn hproc_poll(pid: i32, meta_out: i64[:]) -> i32;
extern fn hproc_kill(pid: i32, sig: i32) -> i32;
extern fn hproc_wait(pid: i32, timeout_ms: i32, meta_out: i64[:]) -> i32;
extern fn hproc_temp_file(dir: const u8[:], prefix: const u8[:], suffix: const u8[:],
                          path_out: u8[>..]&) -> i64;
extern fn hproc_temp_dir(dir: const u8[:], prefix: const u8[:], path_out: u8[>..]&) -> i64;
extern fn hproc_mkdir_all(path: const u8[:], mode: i32) -> i32;
extern fn hproc_remove_all(path: const u8[:]) -> i32;
extern fn hproc_file_stat(path: const u8[:], meta_out: i64[:]) -> i32;
extern fn hproc_chmod_file(path: const u8[:], mode: i32) -> i32;

const PROC_MAX_ARGS: i32 = 64;
const PROC_ARGS_BUF: i64 = 32768;

struct ProcArgs {
    count: i32,
    len: i64,
    invalid: bool,
    buf: u8[32768],
}

struct ProcResult {
    exit_code: i32,
    term_sig: i32,
    timed_out: bool,
    cancelled: bool,
    overflow: bool,
    ok: bool,
}

struct FileStat {
    size: i64,
    mtime_sec: i64,
    mode: i32,
    is_file: bool,
    is_dir: bool,
    is_symlink: bool,
}

fn args_new() -> ProcArgs {
    return ProcArgs {
        count: 0,
        len: 0,
        invalid: false,
        buf: [0; 32768],
    };
}

fn add(a: ProcArgs&, arg: const u8[:]) -> bool {
    if a.invalid || a.count >= PROC_MAX_ARGS {
        a.invalid = true;
        return false;
    }
    if a.len + arg.len + 1 > PROC_ARGS_BUF {
        a.invalid = true;
        return false;
    }
    for ch in arg {
        if ch == 0 {
            a.invalid = true;
            return false;
        }
    }
    if a.count == 0 && arg.len == 0 {
        a.invalid = true;
        return false;
    }
    for i in arg.len {
        a.buf[a.len + i] = arg[i];
    }
    a.buf[a.len + arg.len] = 0;
    a.len = a.len + arg.len + 1;
    a.count++;
    return true;
}

fn proc_pipe(args: ProcArgs&, stdin_data: const u8[:], stdout_out: u8[>..]&,
             stderr_out: u8[>..]&, timeout_ms: i32 = 30000,
             max_out: i64 = 16777216, cwd: const u8[:] = "") -> ProcResult {
    if args.invalid || args.count <= 0 || args.count > PROC_MAX_ARGS {
        return ProcResult {
            exit_code: -1, term_sig: 0,
            timed_out: false, cancelled: false, overflow: false, ok: false,
        };
    }
    var meta: i64[6] = [0; 6];
    let _rc = hproc_pipe(
        args.count, args.buf[..args.len], stdin_data,
        stdout_out, stderr_out, timeout_ms, max_out, cwd, meta[..],
    );
    return ProcResult {
        exit_code: meta[0] as! i32,
        term_sig: meta[1] as! i32,
        timed_out: meta[2] != 0,
        cancelled: meta[3] != 0,
        overflow: meta[4] != 0,
        ok: meta[5] != 0,
    };
}

fn proc_run(args: ProcArgs&, stdout_out: u8[>..]&,
            timeout_ms: i32 = 30000) -> i32, bool {
    var err_buf: u8[>..] = [];
    let r = proc_pipe(args, "", stdout_out, err_buf, timeout_ms);
    return r.exit_code, r.ok;
}

fn proc_cmd2(a0: const u8[:], a1: const u8[:]) -> ProcArgs {
    var a = args_new();
    a.add(a0);
    a.add(a1);
    return a;
}

fn proc_cmd3(a0: const u8[:], a1: const u8[:], a2: const u8[:]) -> ProcArgs {
    var a = args_new();
    a.add(a0);
    a.add(a1);
    a.add(a2);
    return a;
}

fn proc_cmd4(a0: const u8[:], a1: const u8[:], a2: const u8[:], a3: const u8[:]) -> ProcArgs {
    var a = args_new();
    a.add(a0);
    a.add(a1);
    a.add(a2);
    a.add(a3);
    return a;
}

fn proc_cmd2(a0: const u8[:], a1: const u8[:], stdout_out: u8[>..]&,
             timeout_ms: i32 = 30000) -> i32, bool {
    var a = proc_cmd2(a0, a1);
    return proc_run(a, stdout_out, timeout_ms);
}

fn proc_cmd3(a0: const u8[:], a1: const u8[:], a2: const u8[:],
             stdout_out: u8[>..]&, timeout_ms: i32 = 30000) -> i32, bool {
    var a = proc_cmd3(a0, a1, a2);
    return proc_run(a, stdout_out, timeout_ms);
}

fn proc_cmd4(a0: const u8[:], a1: const u8[:], a2: const u8[:], a3: const u8[:],
             stdout_out: u8[>..]&, timeout_ms: i32 = 30000) -> i32, bool {
    var a = proc_cmd4(a0, a1, a2, a3);
    return proc_run(a, stdout_out, timeout_ms);
}

fn proc_spawn(args: ProcArgs&, cwd: const u8[:] = "") -> i32 {
    if args.invalid || args.count <= 0 || args.count > PROC_MAX_ARGS {
        return -1;
    }
    return hproc_spawn(args.count, args.buf[..args.len], cwd);
}

fn proc_poll(pid: i32) -> bool, i32 {
    var meta: i64[2] = [0; 2];
    let done = hproc_poll(pid, meta[..]);
    return done != 0, meta[1] as! i32;
}

fn proc_kill(pid: i32, sig: i32 = 15) -> bool {
    return hproc_kill(pid, sig) != 0;
}

fn proc_wait(pid: i32, timeout_ms: i32 = 5000) -> i32, bool {
    var meta: i64[2] = [0; 2];
    let ok = hproc_wait(pid, timeout_ms, meta[..]);
    return meta[0] as! i32, ok != 0;
}

// --- OS Filesystem Operations ---

fn temp_file(dir: const u8[:], prefix: const u8[:], suffix: const u8[:],
             path_out: u8[>..]&) -> const u8[:], bool {
    let start = path_out.len;
    let n = hproc_temp_file(dir, prefix, suffix, path_out);
    if n < 0 { return "", false; }
    return path_out[start..], true;
}

fn temp_dir(dir: const u8[:], prefix: const u8[:],
            path_out: u8[>..]&) -> const u8[:], bool {
    let start = path_out.len;
    let n = hproc_temp_dir(dir, prefix, path_out);
    if n < 0 { return "", false; }
    return path_out[start..], true;
}

fn mkdir_all(path: const u8[:], mode: i32 = 493) -> bool {
    return hproc_mkdir_all(path, mode) != 0;
}

fn remove_all(path: const u8[:]) -> bool {
    return hproc_remove_all(path) != 0;
}

fn file_stat(path: const u8[:]) -> FileStat, bool {
    var meta: i64[6] = [0; 6];
    let ok = hproc_file_stat(path, meta[..]) != 0;
    return FileStat {
        size: meta[0],
        mtime_sec: meta[1],
        mode: meta[2] as! i32,
        is_file: meta[3] != 0,
        is_dir: meta[4] != 0,
        is_symlink: meta[5] != 0,
    }, ok;
}

fn chmod_file(path: const u8[:], mode: i32) -> bool {
    return hproc_chmod_file(path, mode) != 0;
}
