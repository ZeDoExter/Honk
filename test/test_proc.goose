// test/test_proc.goose -- unit + HTTP cancel/disconnect tests for `proc/` package.
// Usage:
//   ./test_proc              (runs unit suite)
//   ./test_proc unit         (runs unit suite)
//   ./test_proc serve <port> (runs HTTP cancel/disconnect test server)

import std;
import os;
import honk from "..";
import honk_proc from "../proc";

struct LastProcState {
    elapsed_ms: i64,
    ok: bool,
    timed_out: bool,
    cancelled: bool,
    overflow: bool,
    term_sig: i64,
}

fn join_path(base: const u8[:], rel: const u8[:], out: u8[>..]&) -> const u8[:] {
    let s = out.len;
    out.append(base);
    out.append("/");
    out.append(rel);
    return out[s..];
}

fn run_unit_tests() {
    // 1. Bidirectional >512 KiB stdin -> stdout pipe (gzip -c / gzip -d)
    //    Pseudo-random LCG data ensures compressed output is ALSO > 64 KiB,
    //    proving simultaneous stdin/stdout pumping with zero 64 KiB pipe deadlock.
    let payload_len: i64 = 614400; // 600 KiB
    var payload: u8[>..] = [];
    var rng: u64 = 0x123456789abcdef1;
    for _ in payload_len {
        rng = rng * 6364136223846793005 + 1442695040888963407;
        payload.push(((rng >> 33) & 255) as! u8);
    }

    var gz_args = honk_proc::proc_cmd2("gzip", "-c");
    var gz_out: u8[>..] = [];
    var gz_err: u8[>..] = [];
    let r_gz = honk_proc::proc_pipe(gz_args, payload[..], gz_out, gz_err, 15000, 16777216);
    assert(r_gz.ok && r_gz.exit_code == 0 && r_gz.term_sig == 0);
    assert(!r_gz.timed_out && !r_gz.cancelled && !r_gz.overflow);
    assert(gz_out.len > 131072);
    assert(gz_err.len == 0);

    var dec_args = honk_proc::proc_cmd2("gzip", "-d");
    var dec_out: u8[>..] = [];
    var dec_err: u8[>..] = [];
    let r_dec = honk_proc::proc_pipe(dec_args, gz_out[..], dec_out, dec_err, 15000, 16777216);
    assert(r_dec.ok && r_dec.exit_code == 0 && r_dec.term_sig == 0);
    assert(!r_dec.timed_out && !r_dec.cancelled && !r_dec.overflow);
    assert(dec_out.len == payload.len);
    assert(dec_out[..] == payload[..]);
    print("[PASS] 1. Bidirectional >512 KiB stdin->stdout pipe (gzip -c / gzip -d, compressed=", gz_out.len, "B)");

    // 2. Shell-injection immunity, ProcArgs validation, cwd, EPIPE, non-zero exit
    var inj_out: u8[>..] = [];
    let inj_code, inj_ok = honk_proc::proc_cmd2("/bin/echo", "hello; echo INJECTED && id $(uname)", inj_out);
    assert(inj_ok && inj_code == 0);
    assert(inj_out[..] == "hello; echo INJECTED && id $(uname)\n");

    var cmd3_out: u8[>..] = [];
    let c3, ok3 = honk_proc::proc_cmd3("/bin/echo", "-n", "cmd3-ok", cmd3_out);
    assert(ok3 && c3 == 0 && cmd3_out[..] == "cmd3-ok");

    var cmd4_out: u8[>..] = [];
    let c4, ok4 = honk_proc::proc_cmd4("/bin/echo", "-n", "a", "b", cmd4_out);
    assert(ok4 && c4 == 0 && cmd4_out[..] == "a b");

    // Reject embedded NUL bytes
    var bad_nul = honk_proc::args_new();
    assert(bad_nul.add("/bin/echo"));
    assert(!bad_nul.add("bad\0arg"));
    var unused_out: u8[>..] = [];
    var unused_err: u8[>..] = [];
    let r_nul = honk_proc::proc_pipe(bad_nul, "", unused_out, unused_err);
    assert(!r_nul.ok && r_nul.exit_code == -1);

    // Reject > 64 args
    var full_args = honk_proc::args_new();
    for _ in 64 {
        assert(full_args.add("x"));
    }
    assert(!full_args.add("overflow-arg"));
    let r_65 = honk_proc::proc_pipe(full_args, "", unused_out, unused_err);
    assert(!r_65.ok && r_65.exit_code == -1);

    // Non-existent binary -> _exit(127)
    var no_bin = honk_proc::proc_cmd2("/nonexistent_honk_proc_binary_xyz", "a");
    let r_nobin = honk_proc::proc_pipe(no_bin, "", unused_out, unused_err);
    assert(!r_nobin.ok && r_nobin.exit_code == 127 && !r_nobin.timed_out && !r_nobin.cancelled);

    // Non-zero exit code
    var exit7 = honk_proc::proc_cmd3("/bin/sh", "-c", "exit 7");
    let r_e7 = honk_proc::proc_pipe(exit7, "", unused_out, unused_err);
    assert(!r_e7.ok && r_e7.exit_code == 7 && r_e7.term_sig == 0 && !r_e7.timed_out);

    // EPIPE ignored when child exits without reading large stdin
    var true_args = honk_proc::args_new();
    assert(true_args.add("/bin/true"));
    let r_epipe = honk_proc::proc_pipe(true_args, payload[..262144], unused_out, unused_err, 5000);
    assert(r_epipe.ok && r_epipe.exit_code == 0);
    print("[PASS] 2. Shell-injection immunity, ProcArgs validation, EPIPE, exit codes");

    // 3. Timeout SIGKILL (sleep 10 with timeout_ms = 120 -> <350ms, timed_out == true)
    var sleep_args = honk_proc::proc_cmd2("/bin/sleep", "10");
    var sl_out: u8[>..] = [];
    var sl_err: u8[>..] = [];
    let t0_ns = honk_now_ns();
    let r_to = honk_proc::proc_pipe(sleep_args, "", sl_out, sl_err, 120);
    let dt_ms = (honk_now_ns() - t0_ns) / 1000000;
    assert(!r_to.ok && r_to.timed_out && !r_to.cancelled && !r_to.overflow);
    assert(r_to.term_sig == 9);
    assert(dt_ms < 350);
    print("[PASS] 3. Timeout SIGKILL in ", dt_ms, "ms (timed_out=true, sig=9)");

    // 4. max_out cap (yes capped at 8192 -> overflow == true)
    var yes_args = honk_proc::args_new();
    assert(yes_args.add("yes"));
    var yes_out: u8[>..] = [];
    var yes_err: u8[>..] = [];
    let r_ov = honk_proc::proc_pipe(yes_args, "", yes_out, yes_err, 5000, 8192);
    assert(!r_ov.ok && r_ov.overflow && !r_ov.timed_out && !r_ov.cancelled);
    assert(yes_out.len <= 8192 && yes_out.len > 0);

    // stderr max_out cap
    var yes_err_args = honk_proc::proc_cmd3("/bin/sh", "-c", "yes >&2");
    var yo2: u8[>..] = [];
    var ye2: u8[>..] = [];
    let r_ove = honk_proc::proc_pipe(yes_err_args, "", yo2, ye2, 5000, 4096);
    assert(!r_ove.ok && r_ove.overflow && ye2.len <= 4096 && ye2.len > 0);
    print("[PASS] 4. max_out cap on stdout (8192) & stderr (4096)");

    // 5. proc_spawn + proc_poll + proc_kill + proc_wait
    let sp_pid = honk_proc::proc_spawn(sleep_args);
    assert(sp_pid > 0);
    let done1, _c1 = honk_proc::proc_poll(sp_pid);
    assert(!done1);
    assert(honk_proc::proc_kill(sp_pid, 15));
    let wcode1, wok1 = honk_proc::proc_wait(sp_pid, 2000);
    assert(!wok1 && wcode1 == -1);
    let done2, _c2 = honk_proc::proc_poll(sp_pid);
    assert(done2);

    let sp_ok = honk_proc::proc_spawn(true_args);
    assert(sp_ok > 0);
    let wcode2, wok2 = honk_proc::proc_wait(sp_ok, 2000);
    assert(wok2 && wcode2 == 0);

    let sp_e7 = honk_proc::proc_spawn(exit7);
    assert(sp_e7 > 0);
    let wcode3, wok3 = honk_proc::proc_wait(sp_e7, 2000);
    assert(!wok3 && wcode3 == 7);
    assert(!honk_proc::proc_kill(0, 15));
    assert(!honk_proc::proc_kill(-1, 15));
    print("[PASS] 5. proc_spawn + proc_poll + proc_kill + proc_wait");

    // 6. OS Filesystem ops: temp_file, temp_dir, mkdir_all, file_stat, chmod_file, symlink-safe remove_all
    var pbuf: u8[>..] = [];
    let root_tmp, tok = honk_proc::temp_dir("", "honk-proc-fs-", pbuf);
    assert(tok && root_tmp.len > 0);
    let st_root, ok_root = honk_proc::file_stat(root_tmp);
    assert(ok_root && st_root.is_dir && !st_root.is_file && !st_root.is_symlink);

    // cwd test using root_tmp
    var pwd_args = honk_proc::args_new();
    assert(pwd_args.add("/bin/pwd"));
    var pwd_out: u8[>..] = [];
    var pwd_err: u8[>..] = [];
    let r_pwd = honk_proc::proc_pipe(pwd_args, "", pwd_out, pwd_err, 5000, 4096, root_tmp);
    assert(r_pwd.ok && pwd_out.len == root_tmp.len + 1);
    assert(pwd_out[..root_tmp.len] == root_tmp);

    let outside_dir = join_path(root_tmp, "outside", pbuf);
    let inside_dir = join_path(root_tmp, "inside", pbuf);
    let nested_dir = join_path(inside_dir, "a/b/c", pbuf);
    assert(honk_proc::mkdir_all(outside_dir));
    assert(honk_proc::mkdir_all(nested_dir, 493));

    let sentinel, fok = honk_proc::temp_file(outside_dir, "keep-", ".dat", pbuf);
    assert(fok && sentinel.len > 0);
    let st_f0, ok_f0 = honk_proc::file_stat(sentinel);
    assert(ok_f0 && st_f0.is_file && !st_f0.is_dir && !st_f0.is_symlink);
    assert(st_f0.mode == 384); // 0600

    assert(write_file(sentinel, "SENTINEL"));
    assert(honk_proc::chmod_file(sentinel, 493)); // 0755
    let st_f1, ok_f1 = honk_proc::file_stat(sentinel);
    assert(ok_f1 && st_f1.size == 8 && st_f1.mode == 493);

    // Create symlink inside inside_dir/a/escape -> outside_dir
    let link_path = join_path(inside_dir, "a/escape", pbuf);
    var ln_out: u8[>..] = [];
    let ln_c, ln_ok = honk_proc::proc_cmd4("/bin/ln", "-s", outside_dir, link_path, ln_out);
    assert(ln_ok && ln_c == 0);

    let st_lnk, ok_lnk = honk_proc::file_stat(link_path);
    assert(ok_lnk && st_lnk.is_symlink && !st_lnk.is_dir && !st_lnk.is_file);

    // remove_all(inside_dir) MUST unlink the symlink without touching outside_dir/sentinel
    assert(honk_proc::remove_all(inside_dir));
    let _st_gone, ok_gone = honk_proc::file_stat(inside_dir);
    assert(!ok_gone);

    let st_sent, ok_sent = honk_proc::file_stat(sentinel);
    assert(ok_sent && st_sent.is_file && st_sent.size == 8);
    var sdata: u8[>..] = [];
    assert(read_file(sentinel, sdata));
    assert(sdata[..] == "SENTINEL");

    assert(honk_proc::remove_all(root_tmp));
    let _st_rgone, ok_rgone = honk_proc::file_stat(root_tmp);
    assert(!ok_rgone);
    print("[PASS] 6. temp_file, temp_dir, mkdir_all, file_stat, chmod_file, symlink-safe remove_all");
    print("ALL PROC UNIT TESTS PASSED");
}

fn run_server(port: i32) {
    var st = LastProcState {
        elapsed_ms: -1,
        ok: false,
        timed_out: false,
        cancelled: false,
        overflow: false,
        term_sig: 0,
    };

    print("test_proc listening on port ", port);
    flush_stdout();

    honk::listen(port) { app =>
        app.get("/health", "ok");

        app.get("/last") {
            app.json() { j =>
                j.set("elapsed_ms", st.elapsed_ms);
                j.set("ok", st.ok);
                j.set("timed_out", st.timed_out);
                j.set("cancelled", st.cancelled);
                j.set("overflow", st.overflow);
                j.set("term_sig", st.term_sig);
            };
        };

        app.get("/slow-disconnect") {
            let pidfile, has_pf = app.query("pidfile");
            var a = honk_proc::args_new();
            if has_pf && pidfile.len > 0 {
                a.add("/bin/sh");
                a.add("-c");
                a.add("echo $$ > \"$1\"; exec sleep 10");
                a.add("_");
                a.add(pidfile);
            } else {
                a.add("/bin/sleep");
                a.add("10");
            }
            var err_b: u8[>..] = [];
            let t0 = honk_now_ns();
            let r = honk_proc::proc_pipe(a, "", app.tmp, err_b, 10000);
            st.elapsed_ms = (honk_now_ns() - t0) / 1000000;
            st.ok = r.ok;
            st.timed_out = r.timed_out;
            st.cancelled = r.cancelled;
            st.overflow = r.overflow;
            st.term_sig = r.term_sig as! i64;
            if r.ok {
                app.ok("unexpected");
            } else {
                app.text(500, "cancelled");
            }
        };

        app.get("/slow-deadline") {
            app.deadline(120);
            var a = honk_proc::proc_cmd2("/bin/sleep", "10");
            var err_b: u8[>..] = [];
            let t0 = honk_now_ns();
            let r = honk_proc::proc_pipe(a, "", app.tmp, err_b, 10000);
            st.elapsed_ms = (honk_now_ns() - t0) / 1000000;
            st.ok = r.ok;
            st.timed_out = r.timed_out;
            st.cancelled = r.cancelled;
            st.overflow = r.overflow;
            st.term_sig = r.term_sig as! i64;
            if r.ok {
                app.ok("unexpected");
            }
            // Leave unstaged so resolve_unhandled emits 504 Gateway Timeout
        };

        app.post("/__shutdown") {
            honk_request_stop();
            app.ok("shutting down");
        };
    };
}

fn main() {
    let a = args();
    if a.len >= 2 && a[1] == "serve" {
        assert(a.len >= 3);
        let p_i, okp = parse_int(a[2]);
        assert(okp && p_i >= 1 && p_i <= 65535);
        run_server(p_i as! i32);
    } else {
        run_unit_tests();
    }
}
