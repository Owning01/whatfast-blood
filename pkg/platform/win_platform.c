#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
// Windows platform bridge for Whatfast (Blood 0.0.23).
// Every entry point is prefixed wf_win_ and is declared in pkg/platform/lib.blood.
// On non-Windows targets the same symbols exist as safe stubs so the package
// type-checks everywhere.

#include <stdint.h>
#include <stddef.h>

#ifdef _WIN32
#ifndef PROCESS_SYNCHRONIZE
#define PROCESS_SYNCHRONIZE 0x00100000u
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef _WIN32_IE
#define _WIN32_IE 0x0700
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <shellapi.h>
#include <commdlg.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <winhttp.h>
#include <mmsystem.h>
#include <wincodec.h>
#include <shobjidl.h>
#include <wchar.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <math.h>
#else
#include <string.h>
#endif

#if defined(_WIN32)
/* ------------------------------------------------------------------------- */
/* shared helpers                                                            */
/* ------------------------------------------------------------------------- */

static wchar_t *wf_w_from_utf8(const uint8_t *s, uint64_t len) {
    if (len > 0x7FFFFFF0ull) return NULL;
    int n = MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, NULL, 0);
    if (n <= 0) {
        if (len == 0) return (wchar_t *)calloc(1, sizeof(wchar_t));
        return NULL;
    }
    wchar_t *out = (wchar_t *)malloc(((size_t)n + 1u) * sizeof(wchar_t));
    if (!out) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, out, n);
    out[n] = 0;
    return out;
}

static int wf_utf8_from_w(const wchar_t *w, int wlen, uint8_t *out, uint64_t cap) {
    if (!w) return -1;
    if (wlen < 0) wlen = (int)wcslen(w);
    if (wlen <= 0) return 0;
    int n = WideCharToMultiByte(CP_UTF8, 0, w, wlen, NULL, 0, NULL, NULL);
    if (n <= 0) return -1;
    if ((uint64_t)n > cap) return -2;
    WideCharToMultiByte(CP_UTF8, 0, w, wlen, (char *)out, n, NULL, NULL);
    return n;
}

#define WF_EXE_W "\\\\.\\pipe\\"

/* Main application window subclassed for tray/notifications (set by tray_init). */
static HWND g_systray_hwnd = NULL;

/* ------------------------------------------------------------------------- */
/* child processes with piped stdin/stdout/stderr (background drains)        */
/* ------------------------------------------------------------------------- */

#define WF_MAX_PROCS 32
#define WF_BUF_LIMIT (64u * 1024u * 1024u)

typedef struct {
    volatile LONG used; /* 0 free, 1 active, 2 closing */
    HANDLE hProcess;
    DWORD pid;
    HANDLE hStdin;
    HANDLE hStdoutR;
    HANDLE hStderrR;
    CRITICAL_SECTION out_cs;
    CRITICAL_SECTION err_cs;
    CRITICAL_SECTION in_cs;
    char *out_buf;
    size_t out_len;
    size_t out_cap;
    int out_eof;
    char *err_buf;
    size_t err_len;
    size_t err_cap;
    int err_eof;
    char *in_buf;
    size_t in_len;
    size_t in_cap;
    volatile LONG in_closed;
    HANDLE in_ev;
    HANDLE in_thread;
    HANDLE out_thread;
    HANDLE err_thread;
} WfProc;

static WfProc g_procs[WF_MAX_PROCS];

static WfProc *wf_proc_get(int32_t id) {
    if (id < 0 || id >= WF_MAX_PROCS) return NULL;
    if (InterlockedCompareExchange(&g_procs[id].used, 1, 1) != 1) return NULL;
    return &g_procs[id];
}

static void wf_buf_append(char **buf, size_t *len, size_t *cap,
                          const char *data, size_t n) {
    if (!buf || !len || !cap || n == 0) return;
    if (*len >= WF_BUF_LIMIT) return;
    if (n > WF_BUF_LIMIT - *len) n = WF_BUF_LIMIT - *len;
    if (*len + n > *cap) {
        size_t nc = *cap ? *cap : 4096u;
        while (nc < *len + n) {
            if (nc > WF_BUF_LIMIT / 2u) { nc = WF_BUF_LIMIT; break; }
            nc *= 2u;
        }
        if (nc < *len + n) nc = *len + n;
        if (nc > WF_BUF_LIMIT) nc = WF_BUF_LIMIT;
        if (nc < *len + n) return;
        char *nb = (char *)realloc(*buf, nc);
        if (!nb) return;
        *buf = nb;
        *cap = nc;
    }
    memcpy(*buf + *len, data, n);
    *len += n;
}

typedef struct {
    int idx;
    int which; /* 0 stdout, 1 stderr */
} WfReaderArg;

static DWORD WINAPI wf_proc_reader_thread(LPVOID param) {
    WfReaderArg *a = (WfReaderArg *)param;
    int idx = a->idx;
    int which = a->which;
    free(a);
    WfProc *p = &g_procs[idx];
    HANDLE h = which == 0 ? p->hStdoutR : p->hStderrR;
    CRITICAL_SECTION *cs = which == 0 ? &p->out_cs : &p->err_cs;
    char **buf = which == 0 ? &p->out_buf : &p->err_buf;
    size_t *len = which == 0 ? &p->out_len : &p->err_len;
    size_t *cap = which == 0 ? &p->out_cap : &p->err_cap;
    char tmp[16384];
    for (;;) {
        DWORD got = 0;
        BOOL ok = ReadFile(h, tmp, (DWORD)sizeof(tmp), &got, NULL);
        if (!ok || got == 0) break;
        EnterCriticalSection(cs);
        wf_buf_append(buf, len, cap, tmp, (size_t)got);
        LeaveCriticalSection(cs);
    }
    EnterCriticalSection(cs);
    if (which == 0) p->out_eof = 1;
    else p->err_eof = 1;
    LeaveCriticalSection(cs);
    return 0;
}

static DWORD WINAPI wf_proc_writer_thread(LPVOID param) {
    int idx = (int)(intptr_t)param;
    WfProc *p = &g_procs[idx];
    char local[32768];
    for (;;) {
        size_t n = 0;
        int closed = 0;
        EnterCriticalSection(&p->in_cs);
        if (p->in_len > 0) {
            n = p->in_len > sizeof(local) ? sizeof(local) : p->in_len;
            memcpy(local, p->in_buf, n);
            memmove(p->in_buf, p->in_buf + n, p->in_len - n);
            p->in_len -= n;
        }
        closed = p->in_closed;
        LeaveCriticalSection(&p->in_cs);
        if (n > 0) {
            size_t off = 0;
            while (off < n) {
                DWORD wrote = 0;
                if (!WriteFile(p->hStdin, local + off, (DWORD)(n - off), &wrote, NULL) || wrote == 0) {
                    InterlockedExchange(&p->in_closed, 1);
                    return 0;
                }
                off += (size_t)wrote;
            }
            continue;
        }
        if (closed) return 0;
        WaitForSingleObject(p->in_ev, 200);
    }
}

int32_t wf_win_proc_spawn(const uint8_t *exe, uint64_t exe_len,
                          const uint8_t *args, uint64_t args_len,
                          const uint8_t *cwd, uint64_t cwd_len) {
    if (!exe || exe_len == 0) return -1;
    wchar_t *wexe = wf_w_from_utf8(exe, exe_len);
    if (!wexe) return -1;
    char *args_utf8 = (char *)malloc((size_t)args_len + 1u);
    if (!args_utf8) { free(wexe); return -1; }
    if (args_len > 0 && args) memcpy(args_utf8, args, (size_t)args_len);
    args_utf8[args_len] = 0;
    wchar_t *wargs = wf_w_from_utf8((const uint8_t *)args_utf8, args_len);
    free(args_utf8);
    if (!wargs) { free(wexe); return -1; }
    wchar_t *wcwd = NULL;
    if (cwd && cwd_len > 0) {
        wcwd = wf_w_from_utf8(cwd, cwd_len);
        if (!wcwd) { free(wexe); free(wargs); return -1; }
    }

    size_t cmd_chars = wcslen(wexe) + wcslen(wargs) + 8u;
    wchar_t *cmdline = (wchar_t *)malloc(cmd_chars * sizeof(wchar_t));
    if (!cmdline) { free(wexe); free(wargs); free(wcwd); return -1; }
    cmdline[0] = 0;
    wcscat(cmdline, L"\"");
    wcscat(cmdline, wexe);
    wcscat(cmdline, L"\"");
    if (wcslen(wargs) > 0) {
        wcscat(cmdline, L" ");
        wcscat(cmdline, wargs);
    }

    int slot = -1;
    for (int i = 0; i < WF_MAX_PROCS; i++) {
        if (InterlockedCompareExchange(&g_procs[i].used, 1, 0) == 0) { slot = i; break; }
    }
    if (slot < 0) { free(cmdline); free(wexe); free(wargs); free(wcwd); return -2; }
    WfProc *p = &g_procs[slot];
    memset(p, 0, sizeof(*p));
    p->used = 1;
    p->hStdin = INVALID_HANDLE_VALUE;
    p->hStdoutR = INVALID_HANDLE_VALUE;
    p->hStderrR = INVALID_HANDLE_VALUE;

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE in_r = INVALID_HANDLE_VALUE, in_w = INVALID_HANDLE_VALUE;
    HANDLE out_r = INVALID_HANDLE_VALUE, out_w = INVALID_HANDLE_VALUE;
    HANDLE err_r = INVALID_HANDLE_VALUE, err_w = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&in_r, &in_w, &sa, 0) ||
        !CreatePipe(&out_r, &out_w, &sa, 0) ||
        !CreatePipe(&err_r, &err_w, &sa, 0)) {
        goto fail;
    }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = err_w;

    BOOL ok = CreateProcessW(wexe, cmdline, NULL, NULL, TRUE,
                             CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                             NULL, wcwd, &si, &pi);
    CloseHandle(in_r);
    CloseHandle(out_w);
    CloseHandle(err_w);
    in_r = out_w = err_w = INVALID_HANDLE_VALUE;
    if (!ok) goto fail;

    p->hProcess = pi.hProcess;
    p->pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    p->hStdin = in_w;
    p->hStdoutR = out_r;
    p->hStderrR = err_r;
    in_w = out_r = err_r = INVALID_HANDLE_VALUE;

    InitializeCriticalSection(&p->out_cs);
    InitializeCriticalSection(&p->err_cs);
    InitializeCriticalSection(&p->in_cs);
    p->in_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!p->in_ev) goto fail_after_init;

    {
        WfReaderArg *a0 = (WfReaderArg *)malloc(sizeof(WfReaderArg));
        WfReaderArg *a1 = (WfReaderArg *)malloc(sizeof(WfReaderArg));
        if (!a0 || !a1) { free(a0); free(a1); goto fail_after_init; }
        a0->idx = slot; a0->which = 0;
        a1->idx = slot; a1->which = 1;
        p->out_thread = CreateThread(NULL, 0, wf_proc_reader_thread, a0, 0, NULL);
        if (!p->out_thread) { free(a0); free(a1); goto fail_after_init; }
        p->err_thread = CreateThread(NULL, 0, wf_proc_reader_thread, a1, 0, NULL);
        if (!p->err_thread) { free(a1); goto fail_after_init; }
    }
    p->in_thread = CreateThread(NULL, 0, wf_proc_writer_thread, (LPVOID)(intptr_t)slot, 0, NULL);
    if (!p->in_thread) goto fail_after_init;

    free(cmdline);
    free(wexe);
    free(wargs);
    free(wcwd);
    return slot;

fail_after_init:
    if (p->hProcess) { TerminateProcess(p->hProcess, 1); WaitForSingleObject(p->hProcess, 1000); CloseHandle(p->hProcess); p->hProcess = NULL; }
    if (p->in_thread) CloseHandle(p->in_thread);
    if (p->out_thread) CloseHandle(p->out_thread);
    if (p->err_thread) CloseHandle(p->err_thread);
    if (p->in_ev) CloseHandle(p->in_ev);
    if (p->hStdin != INVALID_HANDLE_VALUE) CloseHandle(p->hStdin);
    if (p->hStdoutR != INVALID_HANDLE_VALUE) CloseHandle(p->hStdoutR);
    if (p->hStderrR != INVALID_HANDLE_VALUE) CloseHandle(p->hStderrR);
    DeleteCriticalSection(&p->out_cs);
    DeleteCriticalSection(&p->err_cs);
    DeleteCriticalSection(&p->in_cs);
    free(p->out_buf); free(p->err_buf); free(p->in_buf);
    free(cmdline); free(wexe); free(wargs); free(wcwd);
    p->used = 0;
    return -1;

fail:
    if (in_r != INVALID_HANDLE_VALUE) CloseHandle(in_r);
    if (in_w != INVALID_HANDLE_VALUE) CloseHandle(in_w);
    if (out_r != INVALID_HANDLE_VALUE) CloseHandle(out_r);
    if (out_w != INVALID_HANDLE_VALUE) CloseHandle(out_w);
    if (err_r != INVALID_HANDLE_VALUE) CloseHandle(err_r);
    if (err_w != INVALID_HANDLE_VALUE) CloseHandle(err_w);
    free(cmdline); free(wexe); free(wargs); free(wcwd);
    p->used = 0;
    return -1;
}

int32_t wf_win_proc_write(int32_t id, const uint8_t *bytes, uint64_t len) {
    WfProc *p = wf_proc_get(id);
    if (!p) return -2;
    if (len == 0) return 0;
    if (!bytes) return -2;
    if (len > 16ull * 1024ull * 1024ull) return -3;
    EnterCriticalSection(&p->in_cs);
    if (p->in_closed) { LeaveCriticalSection(&p->in_cs); return -2; }
    if (p->in_len + (size_t)len > WF_BUF_LIMIT) {
        LeaveCriticalSection(&p->in_cs);
        return -3;
    }
    if (p->in_len + (size_t)len > p->in_cap) {
        size_t nc = p->in_cap ? p->in_cap : 4096u;
        while (nc < p->in_len + (size_t)len) {
            if (nc > WF_BUF_LIMIT / 2u) { nc = WF_BUF_LIMIT; break; }
            nc *= 2u;
        }
        if (nc < p->in_len + (size_t)len) nc = p->in_len + (size_t)len;
        if (nc > WF_BUF_LIMIT) nc = WF_BUF_LIMIT;
        char *nb = (char *)realloc(p->in_buf, nc);
        if (!nb) { LeaveCriticalSection(&p->in_cs); return -4; }
        p->in_buf = nb;
        p->in_cap = nc;
    }
    memcpy(p->in_buf + p->in_len, bytes, (size_t)len);
    p->in_len += (size_t)len;
    LeaveCriticalSection(&p->in_cs);
    SetEvent(p->in_ev);
    return (int32_t)len;
}

static int32_t wf_proc_read_stream(WfProc *p, int which, uint8_t *out, uint64_t cap) {
    CRITICAL_SECTION *cs = which == 0 ? &p->out_cs : &p->err_cs;
    char **buf = which == 0 ? &p->out_buf : &p->err_buf;
    size_t *len = which == 0 ? &p->out_len : &p->err_len;
    int *eof = which == 0 ? &p->out_eof : &p->err_eof;
    if (cap == 0) return 0;
    if (!out) return -2;
    EnterCriticalSection(cs);
    if (*len > 0) {
        size_t n = *len < (size_t)cap ? *len : (size_t)cap;
        memcpy(out, *buf, n);
        memmove(*buf, *buf + n, *len - n);
        *len -= n;
        LeaveCriticalSection(cs);
        return (int32_t)n;
    }
    int e = *eof;
    LeaveCriticalSection(cs);
    return e ? -1 : 0;
}

int32_t wf_win_proc_read(int32_t id, uint8_t *out, uint64_t cap) {
    WfProc *p = wf_proc_get(id);
    if (!p) return -2;
    return wf_proc_read_stream(p, 0, out, cap);
}

int32_t wf_win_proc_read_err(int32_t id, uint8_t *out, uint64_t cap) {
    WfProc *p = wf_proc_get(id);
    if (!p) return -2;
    return wf_proc_read_stream(p, 1, out, cap);
}

int32_t wf_win_proc_alive(int32_t id) {
    WfProc *p = wf_proc_get(id);
    if (!p || !p->hProcess) return 0;
    return WaitForSingleObject(p->hProcess, 0) == WAIT_TIMEOUT ? 1 : 0;
}

int32_t wf_win_proc_exit_code(int32_t id) {
    WfProc *p = wf_proc_get(id);
    if (!p || !p->hProcess) return -2;
    DWORD code = 0;
    if (!GetExitCodeProcess(p->hProcess, &code)) return -1;
    return (int32_t)code;
}

int32_t wf_win_proc_kill(int32_t id) {
    WfProc *p = wf_proc_get(id);
    if (!p || !p->hProcess) return 0;
    if (WaitForSingleObject(p->hProcess, 0) == WAIT_TIMEOUT) {
        TerminateProcess(p->hProcess, 1);
        WaitForSingleObject(p->hProcess, 1500);
    }
    return 1;
}

int32_t wf_win_proc_close(int32_t id) {
    if (id < 0 || id >= WF_MAX_PROCS) return 0;
    WfProc *p = &g_procs[id];
    if (InterlockedCompareExchange(&p->used, 2, 1) != 1) return 0;
    if (p->hProcess) {
        if (WaitForSingleObject(p->hProcess, 0) == WAIT_TIMEOUT) {
            TerminateProcess(p->hProcess, 1);
            WaitForSingleObject(p->hProcess, 1500);
        }
    }
    InterlockedExchange(&p->in_closed, 1);
    if (p->in_ev) SetEvent(p->in_ev);
    if (p->in_thread) { WaitForSingleObject(p->in_thread, 2000); CloseHandle(p->in_thread); }
    if (p->out_thread) { WaitForSingleObject(p->out_thread, 2000); CloseHandle(p->out_thread); }
    if (p->err_thread) { WaitForSingleObject(p->err_thread, 2000); CloseHandle(p->err_thread); }
    if (p->hProcess) CloseHandle(p->hProcess);
    if (p->hStdin != INVALID_HANDLE_VALUE) CloseHandle(p->hStdin);
    if (p->hStdoutR != INVALID_HANDLE_VALUE) CloseHandle(p->hStdoutR);
    if (p->hStderrR != INVALID_HANDLE_VALUE) CloseHandle(p->hStderrR);
    if (p->in_ev) CloseHandle(p->in_ev);
    DeleteCriticalSection(&p->out_cs);
    DeleteCriticalSection(&p->err_cs);
    DeleteCriticalSection(&p->in_cs);
    free(p->out_buf); free(p->err_buf); free(p->in_buf);
    memset(p, 0, sizeof(*p));
    InterlockedExchange(&p->used, 0);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* named pipe client                                                         */
/* ------------------------------------------------------------------------- */

#define WF_MAX_PIPES 32
static HANDLE g_pipes[WF_MAX_PIPES];
static SRWLOCK g_pipe_lock = SRWLOCK_INIT;

int32_t wf_win_pipe_connect(const uint8_t *name, uint64_t len, int32_t timeout_ms) {
    if (!name || len == 0) return -1;
    wchar_t *w = wf_w_from_utf8(name, len);
    if (!w) return -1;
    wchar_t path[512];
    const wchar_t *prefix = L"\\\\.\\pipe\\";
    if (wcsncmp(w, prefix, 9) == 0) {
        lstrcpynW(path, w, 512);
    } else {
        lstrcpynW(path, prefix, 512);
        size_t plen = wcslen(path);
        lstrcpynW(path + plen, w, (int)(512 - plen));
    }
    free(w);
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 2; attempt++) {
        h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                        OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY && timeout_ms > 0 && attempt == 0) {
            WaitNamedPipeW(path, (DWORD)timeout_ms);
            continue;
        }
        break;
    }
    if (h == INVALID_HANDLE_VALUE) return -1;
    AcquireSRWLockExclusive(&g_pipe_lock);
    int slot = -1;
    for (int i = 0; i < WF_MAX_PIPES; i++) {
        if (g_pipes[i] == NULL) { g_pipes[i] = h; slot = i; break; }
    }
    ReleaseSRWLockExclusive(&g_pipe_lock);
    if (slot < 0) {
        CloseHandle(h);
        return -2;
    }
    return slot;
}

static HANDLE wf_pipe_get(int32_t id) {
    if (id < 0 || id >= WF_MAX_PIPES) return NULL;
    AcquireSRWLockShared(&g_pipe_lock);
    HANDLE h = g_pipes[id];
    ReleaseSRWLockShared(&g_pipe_lock);
    return h;
}

int32_t wf_win_pipe_read(int32_t id, uint8_t *out, uint64_t cap) {
    HANDLE h = wf_pipe_get(id);
    if (!h) return -2;
    if (cap == 0) return 0;
    if (!out) return -2;
    DWORD avail = 0;
    if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) return -1;
    if (avail == 0) return 0;
    DWORD want = avail > (DWORD)cap ? (DWORD)cap : avail;
    DWORD got = 0;
    if (!ReadFile(h, out, want, &got, NULL)) return -1;
    return (int32_t)got;
}

int32_t wf_win_pipe_write(int32_t id, const uint8_t *bytes, uint64_t len) {
    HANDLE h = wf_pipe_get(id);
    if (!h) return -2;
    if (len == 0) return 0;
    if (!bytes) return -2;
    size_t off = 0;
    while (off < (size_t)len) {
        DWORD chunk = (DWORD)((len - off) > 0x1000000ull ? 0x1000000u : (len - off));
        DWORD wrote = 0;
        if (!WriteFile(h, bytes + off, chunk, &wrote, NULL) || wrote == 0) return -1;
        off += wrote;
    }
    return (int32_t)len;
}

int32_t wf_win_pipe_close(int32_t id) {
    if (id < 0 || id >= WF_MAX_PIPES) return 0;
    AcquireSRWLockExclusive(&g_pipe_lock);
    HANDLE h = g_pipes[id];
    g_pipes[id] = NULL;
    ReleaseSRWLockExclusive(&g_pipe_lock);
    if (!h) return 0;
    CloseHandle(h);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* named pipe server (local endpoint of agents, `--serve`)                   */
/* ------------------------------------------------------------------------- */

#define WF_MAX_PIPE_LISTENERS 8
#define WF_MAX_PIPE_SERVER_CONNS 32

typedef struct {
    int used;
    HANDLE h;
    HANDLE ev;
    OVERLAPPED ov;
    wchar_t name[256];
    int pending;
    int connected;
} WfPipeListener;

typedef struct {
    int used;
    HANDLE h;
    HANDLE ev_r;
    HANDLE ev_w;
    OVERLAPPED ov_r;
    OVERLAPPED ov_w;
    int broken;
} WfPipeServerConn;

static WfPipeListener g_pipe_listeners[WF_MAX_PIPE_LISTENERS];
static WfPipeServerConn g_pipe_conns[WF_MAX_PIPE_SERVER_CONNS];
static SRWLOCK g_pipe_server_lock = SRWLOCK_INIT;

static int wf_pipe_full_path(const uint8_t *name, uint64_t len, wchar_t *out, size_t cap) {
    if (!name || len == 0 || cap < 16) return -1;
    wchar_t *w = wf_w_from_utf8(name, len);
    if (!w) return -1;
    const wchar_t *prefix = L"\\\\.\\pipe\\";
    size_t need = wcslen(w);
    if (wcsncmp(w, prefix, 9) == 0) {
        if (need >= cap) { free(w); return -1; }
        lstrcpynW(out, w, (int)cap);
    } else {
        if (need + 10u >= cap) { free(w); return -1; }
        lstrcpynW(out, prefix, (int)cap);
        size_t plen = wcslen(out);
        lstrcpynW(out + plen, w, (int)(cap - plen));
    }
    free(w);
    return 0;
}

static int wf_pipe_listener_arm(WfPipeListener *slot) {
    if (!slot || slot->name[0] == 0) return -1;
    if (slot->h && slot->h != INVALID_HANDLE_VALUE) {
        CancelIoEx(slot->h, &slot->ov);
        CloseHandle(slot->h);
    }
    slot->h = INVALID_HANDLE_VALUE;
    slot->pending = 0;
    slot->connected = 0;
    if (!slot->ev) return -1;
    HANDLE h = CreateNamedPipeW(slot->name,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_UNLIMITED_INSTANCES,
        65536u, 65536u, 0u, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    ResetEvent(slot->ev);
    memset(&slot->ov, 0, sizeof(slot->ov));
    slot->ov.hEvent = slot->ev;
    BOOL ok = ConnectNamedPipe(h, &slot->ov);
    if (ok) {
        slot->h = h;
        slot->connected = 1;
        slot->pending = 0;
        return 0;
    }
    DWORD err = GetLastError();
    if (err == ERROR_IO_PENDING) {
        slot->h = h;
        slot->pending = 1;
        slot->connected = 0;
        return 0;
    }
    if (err == ERROR_PIPE_CONNECTED) {
        slot->h = h;
        slot->connected = 1;
        slot->pending = 0;
        return 0;
    }
    CloseHandle(h);
    return -2;
}

int32_t wf_win_pipe_server_open(const uint8_t *name, uint64_t len) {
    if (!name || len == 0) return -1;
    wchar_t full[256];
    if (wf_pipe_full_path(name, len, full, sizeof(full) / sizeof(full[0])) != 0) return -1;
    AcquireSRWLockExclusive(&g_pipe_server_lock);
    int slot = -1;
    for (int i = 0; i < WF_MAX_PIPE_LISTENERS; i++) {
        if (!g_pipe_listeners[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -2;
    }
    WfPipeListener *s = &g_pipe_listeners[slot];
    memset(s, 0, sizeof(*s));
    s->h = INVALID_HANDLE_VALUE;
    lstrcpynW(s->name, full, (int)(sizeof(s->name) / sizeof(s->name[0])));
    s->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!s->ev) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -1;
    }
    int rc = wf_pipe_listener_arm(s);
    if (rc != 0) {
        CloseHandle(s->ev);
        memset(s, 0, sizeof(*s));
        s->h = INVALID_HANDLE_VALUE;
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return rc;
    }
    s->used = 1;
    ReleaseSRWLockExclusive(&g_pipe_server_lock);
    return slot;
}

int32_t wf_win_pipe_server_accept(int32_t id) {
    if (id < 0 || id >= WF_MAX_PIPE_LISTENERS) return -2;
    AcquireSRWLockExclusive(&g_pipe_server_lock);
    WfPipeListener *s = &g_pipe_listeners[id];
    if (!s->used) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -2;
    }
    if (!s->h || s->h == INVALID_HANDLE_VALUE) {
        if (wf_pipe_listener_arm(s) != 0) {
            ReleaseSRWLockExclusive(&g_pipe_server_lock);
            return 0;
        }
    }
    if (!s->connected && s->pending) {
        DWORD got = 0;
        BOOL ok = GetOverlappedResult(s->h, &s->ov, &got, FALSE);
        if (ok) {
            s->connected = 1;
            s->pending = 0;
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_IO_INCOMPLETE) {
                ReleaseSRWLockExclusive(&g_pipe_server_lock);
                return 0;
            }
            if (err == ERROR_PIPE_CONNECTED) {
                s->connected = 1;
                s->pending = 0;
            } else {
                // A client that connected and vanished before accept leaves the
                // instance unusable: arm a fresh listener and poll again later.
                wf_pipe_listener_arm(s);
                ReleaseSRWLockExclusive(&g_pipe_server_lock);
                return 0;
            }
        }
    }
    if (!s->connected) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return 0;
    }
    int cid = -1;
    for (int i = 0; i < WF_MAX_PIPE_SERVER_CONNS; i++) {
        if (!g_pipe_conns[i].used) { cid = i; break; }
    }
    if (cid < 0) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -3;
    }
    WfPipeServerConn *c = &g_pipe_conns[cid];
    memset(c, 0, sizeof(*c));
    c->h = s->h;
    c->ev_r = CreateEventW(NULL, TRUE, FALSE, NULL);
    c->ev_w = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!c->ev_r || !c->ev_w) {
        if (c->ev_r) CloseHandle(c->ev_r);
        if (c->ev_w) CloseHandle(c->ev_w);
        c->h = INVALID_HANDLE_VALUE;
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -1;
    }
    c->used = 1;
    s->h = INVALID_HANDLE_VALUE;
    s->pending = 0;
    s->connected = 0;
    wf_pipe_listener_arm(s);
    ReleaseSRWLockExclusive(&g_pipe_server_lock);
    return cid;
}

int32_t wf_win_pipe_server_read(int32_t id, uint8_t *out, uint64_t cap) {
    if (id < 0 || id >= WF_MAX_PIPE_SERVER_CONNS) return -2;
    if (cap == 0) return 0;
    if (!out) return -2;
    AcquireSRWLockExclusive(&g_pipe_server_lock);
    WfPipeServerConn *c = &g_pipe_conns[id];
    if (!c->used) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -2;
    }
    if (c->broken) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -1;
    }
    DWORD avail = 0;
    if (!PeekNamedPipe(c->h, NULL, 0, NULL, &avail, NULL)) {
        c->broken = 1;
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -1;
    }
    if (avail == 0) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return 0;
    }
    uint64_t lim = cap > 0x7FFFFFFFull ? 0x7FFFFFFFull : cap;
    DWORD want = avail > (DWORD)lim ? (DWORD)lim : avail;
    ResetEvent(c->ev_r);
    memset(&c->ov_r, 0, sizeof(c->ov_r));
    c->ov_r.hEvent = c->ev_r;
    DWORD got = 0;
    BOOL ok = ReadFile(c->h, out, want, &got, &c->ov_r);
    if (!ok) {
        DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            DWORD w = WaitForSingleObject(c->ev_r, 1000u);
            if (w == WAIT_OBJECT_0) {
                if (!GetOverlappedResult(c->h, &c->ov_r, &got, FALSE)) {
                    c->broken = 1;
                    ReleaseSRWLockExclusive(&g_pipe_server_lock);
                    return -1;
                }
            } else {
                CancelIoEx(c->h, &c->ov_r);
                c->broken = 1;
                ReleaseSRWLockExclusive(&g_pipe_server_lock);
                return -1;
            }
        } else {
            c->broken = 1;
            ReleaseSRWLockExclusive(&g_pipe_server_lock);
            return -1;
        }
    }
    if (got == 0) {
        c->broken = 1;
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -1;
    }
    ReleaseSRWLockExclusive(&g_pipe_server_lock);
    return (int32_t)got;
}

int32_t wf_win_pipe_server_write(int32_t id, const uint8_t *bytes, uint64_t len) {
    if (id < 0 || id >= WF_MAX_PIPE_SERVER_CONNS) return -2;
    if (len == 0) return 0;
    if (!bytes) return -2;
    AcquireSRWLockExclusive(&g_pipe_server_lock);
    WfPipeServerConn *c = &g_pipe_conns[id];
    if (!c->used) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -2;
    }
    if (c->broken) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return -1;
    }
    size_t off = 0;
    while (off < (size_t)len) {
        size_t remain = (size_t)len - off;
        DWORD chunk = (DWORD)(remain > 0x100000ull ? 0x100000ull : remain);
        ResetEvent(c->ev_w);
        memset(&c->ov_w, 0, sizeof(c->ov_w));
        c->ov_w.hEvent = c->ev_w;
        DWORD wrote = 0;
        BOOL ok = WriteFile(c->h, bytes + off, chunk, &wrote, &c->ov_w);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                DWORD w = WaitForSingleObject(c->ev_w, 5000u);
                if (w == WAIT_OBJECT_0) {
                    if (!GetOverlappedResult(c->h, &c->ov_w, &wrote, FALSE)) {
                        c->broken = 1;
                        ReleaseSRWLockExclusive(&g_pipe_server_lock);
                        return -1;
                    }
                } else {
                    CancelIoEx(c->h, &c->ov_w);
                    c->broken = 1;
                    ReleaseSRWLockExclusive(&g_pipe_server_lock);
                    return -1;
                }
            } else {
                c->broken = 1;
                ReleaseSRWLockExclusive(&g_pipe_server_lock);
                return -1;
            }
        }
        if (wrote == 0) {
            c->broken = 1;
            ReleaseSRWLockExclusive(&g_pipe_server_lock);
            return -1;
        }
        off += (size_t)wrote;
    }
    ReleaseSRWLockExclusive(&g_pipe_server_lock);
    return (int32_t)(off > 0x7FFFFFFFull ? 0x7FFFFFFFull : off);
}

int32_t wf_win_pipe_server_close(int32_t id) {
    if (id < 0 || id >= WF_MAX_PIPE_SERVER_CONNS) return 0;
    AcquireSRWLockExclusive(&g_pipe_server_lock);
    WfPipeServerConn *c = &g_pipe_conns[id];
    if (!c->used) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return 0;
    }
    HANDLE h = c->h;
    if (h && h != INVALID_HANDLE_VALUE) {
        CancelIoEx(h, NULL);
        if (!c->broken) DisconnectNamedPipe(h);
        CloseHandle(h);
    }
    if (c->ev_r) CloseHandle(c->ev_r);
    if (c->ev_w) CloseHandle(c->ev_w);
    memset(c, 0, sizeof(*c));
    c->h = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&g_pipe_server_lock);
    return 1;
}

int32_t wf_win_pipe_server_listener_close(int32_t id) {
    if (id < 0 || id >= WF_MAX_PIPE_LISTENERS) return 0;
    AcquireSRWLockExclusive(&g_pipe_server_lock);
    WfPipeListener *s = &g_pipe_listeners[id];
    if (!s->used) {
        ReleaseSRWLockExclusive(&g_pipe_server_lock);
        return 0;
    }
    if (s->h && s->h != INVALID_HANDLE_VALUE) {
        CancelIoEx(s->h, &s->ov);
        CloseHandle(s->h);
    }
    if (s->ev) CloseHandle(s->ev);
    memset(s, 0, sizeof(*s));
    s->h = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&g_pipe_server_lock);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* stray whatfast-backend processes                                          */
/* ------------------------------------------------------------------------- */

int32_t wf_win_kill_stray_backends(void) {
    DWORD self = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W entry;
    memset(&entry, 0, sizeof(entry));
    entry.dwSize = sizeof(entry);
    int32_t killed = 0;
    if (Process32FirstW(snap, &entry)) {
        do {
            DWORD pid = entry.th32ProcessID;
            if (pid == 0 || pid == self) continue;
            if (_wcsnicmp(entry.szExeFile, L"whatfast-backend", 16) != 0) continue;
            HANDLE h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, FALSE, pid);
            if (!h) continue;
            if (TerminateProcess(h, 1)) {
                WaitForSingleObject(h, 1500);
                killed++;
            }
            CloseHandle(h);
        } while (Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    Sleep(killed > 0 ? 250u : 80u);
    return killed;
}

/* ------------------------------------------------------------------------- */
/* single instance lock                                                      */
/* ------------------------------------------------------------------------- */

uint32_t wf_win_current_pid(void) {
    return (uint32_t)GetCurrentProcessId();
}

static int wf_exe_basename_utf8(char *out, size_t cap) {
    wchar_t buf[2048];
    DWORD n = GetModuleFileNameW(NULL, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) {
        if (cap > 0) out[0] = 0;
        return 0;
    }
    buf[n] = 0;
    wchar_t *base = buf;
    for (wchar_t *p = buf; *p; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    int got = WideCharToMultiByte(CP_UTF8, 0, base, -1, out, (int)cap, NULL, NULL);
    if (got <= 0) { if (cap > 0) out[0] = 0; return 0; }
    return 1;
}

static int wf_read_owner(const wchar_t *path, uint32_t *pid, char *prog, size_t prog_cap) {
    HANDLE h = CreateFileW(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[1024];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)(sizeof(buf) - 1u), &got, NULL);
    CloseHandle(h);
    if (!ok || got == 0) return 0;
    buf[got] = 0;
    char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p < '0' || *p > '9') return 0;
    unsigned long v = strtoul(p, &p, 10);
    while (*p == ' ' || *p == '\t') p++;
    size_t i = 0;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && i + 1 < prog_cap) {
        prog[i++] = *p++;
    }
    prog[i] = 0;
    *pid = (uint32_t)v;
    return 1;
}

static int wf_owner_alive(uint32_t pid, const char *prog) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return GetLastError() == ERROR_ACCESS_DENIED;
    DWORD code = 0;
    int got = GetExitCodeProcess(h, &code) ? 1 : 0;
    wchar_t wpath[2048];
    DWORD wlen = (DWORD)(sizeof(wpath) / sizeof(wpath[0]));
    int named = QueryFullProcessImageNameW(h, 0, wpath, &wlen);
    CloseHandle(h);
    if (!got || code != STILL_ACTIVE) return 0;
    if (prog && prog[0] && named) {
        wchar_t *base = wpath;
        for (DWORD i = 0; i < wlen; ++i) {
            if (wpath[i] == L'\\' || wpath[i] == L'/') base = wpath + i + 1;
        }
        char name[512];
        int n = WideCharToMultiByte(CP_UTF8, 0, base, -1, name, (int)sizeof(name), NULL, NULL);
        if (n > 0) {
            if (_stricmp(name, prog) != 0) return 0;
        }
    }
    return 1;
}

int32_t wf_win_instance_lock(const uint8_t *path, uint64_t len) {
    if (!path || len == 0) return -1;
    wchar_t *wp = wf_w_from_utf8(path, len);
    if (!wp) return -1;
    uint32_t pid = 0;
    char prog[512];
    prog[0] = 0;
    if (wf_read_owner(wp, &pid, prog, sizeof(prog)) &&
        pid != GetCurrentProcessId() && wf_owner_alive(pid, prog)) {
        free(wp);
        return 0;
    }
    if (wf_read_owner(wp, &pid, prog, sizeof(prog))) {
        DeleteFileW(wp);
    }
    HANDLE h = CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        free(wp);
        return (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) ? 0 : -1;
    }
    char name[512];
    if (!wf_exe_basename_utf8(name, sizeof(name))) {
        strcpy(name, "whatfast.exe");
    }
    char line[768];
    int n = snprintf(line, sizeof(line), "%lu %s\n", (unsigned long)GetCurrentProcessId(), name);
    if (n > 0) {
        DWORD wrote = 0;
        WriteFile(h, line, (DWORD)n, &wrote, NULL);
        FlushFileBuffers(h);
    }
    CloseHandle(h);
    free(wp);
    return 1;
}

int32_t wf_win_instance_release(const uint8_t *path, uint64_t len) {
    if (!path || len == 0) return 0;
    wchar_t *wp = wf_w_from_utf8(path, len);
    if (!wp) return 0;
    uint32_t pid = 0;
    char prog[512];
    prog[0] = 0;
    int ok = 0;
    if (wf_read_owner(wp, &pid, prog, sizeof(prog)) && pid == GetCurrentProcessId()) {
        if (DeleteFileW(wp)) ok = 1;
    }
    free(wp);
    return ok;
}

int32_t wf_win_instance_is_running(const uint8_t *path, uint64_t len) {
    if (!path || len == 0) return 0;
    wchar_t *wp = wf_w_from_utf8(path, len);
    if (!wp) return 0;
    uint32_t pid = 0;
    char prog[512];
    prog[0] = 0;
    int running = 0;
    if (wf_read_owner(wp, &pid, prog, sizeof(prog)) &&
        pid != GetCurrentProcessId() && wf_owner_alive(pid, prog)) {
        running = 1;
    }
    free(wp);
    return running;
}

typedef struct {
    DWORD pid;
    HWND hwnd;
} WfWindowSearch;

static BOOL CALLBACK wf_find_window_cb(HWND hwnd, LPARAM lp) {
    WfWindowSearch *s = (WfWindowSearch *)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != s->pid) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;
    if (GetWindowTextLengthW(hwnd) <= 0) return TRUE;
    s->hwnd = hwnd;
    return FALSE;
}

int32_t wf_win_show_running_instance(const uint8_t *path, uint64_t len) {
    if (!path || len == 0) return 0;
    wchar_t *wp = wf_w_from_utf8(path, len);
    if (!wp) return 0;
    uint32_t pid = 0;
    char prog[512];
    prog[0] = 0;
    int found = 0;
    if (wf_read_owner(wp, &pid, prog, sizeof(prog))) {
        WfWindowSearch s;
        s.pid = pid;
        s.hwnd = NULL;
        EnumWindows(wf_find_window_cb, (LPARAM)&s);
        if (s.hwnd) {
            ShowWindow(s.hwnd, SW_SHOW);
            ShowWindow(s.hwnd, SW_RESTORE);
            SetForegroundWindow(s.hwnd);
            found = 1;
        }
    }
    free(wp);
    return found;
}

/* ------------------------------------------------------------------------- */
/* clipboard                                                                 */
/* ------------------------------------------------------------------------- */

static int wf_clip_open(void) {
    for (int i = 0; i < 20; i++) {
        if (OpenClipboard(NULL)) return 1;
        Sleep(10);
    }
    return 0;
}

int32_t wf_win_clipboard_set_text(const uint8_t *text, uint64_t len) {
    if (!text && len > 0) return 0;
    if (len > 16ull * 1024ull * 1024ull) return 0;
    int wlen = MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)len, NULL, 0);
    if (wlen <= 0 && len > 0) return 0;
    SIZE_T bytes = ((SIZE_T)wlen + 1u) * sizeof(wchar_t);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!h) return 0;
    wchar_t *p = (wchar_t *)GlobalLock(h);
    if (!p) { GlobalFree(h); return 0; }
    if (wlen > 0) MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)len, p, wlen);
    p[wlen] = 0;
    GlobalUnlock(h);
    if (!wf_clip_open()) { GlobalFree(h); return 0; }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, h)) {
        CloseClipboard();
        GlobalFree(h);
        return 0;
    }
    CloseClipboard();
    return 1;
}

int32_t wf_win_clipboard_get_text(uint8_t *out, uint64_t cap) {
    if (!wf_clip_open()) return -1;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (!h) { CloseClipboard(); return 0; }
    const wchar_t *w = (const wchar_t *)GlobalLock(h);
    if (!w) { CloseClipboard(); return -1; }
    int wlen = (int)wcslen(w);
    int n = -1;
    if (!out || cap == 0) {
        n = (wlen == 0) ? 0 : -2;
    } else {
        n = wf_utf8_from_w(w, wlen, out, cap);
    }
    GlobalUnlock(h);
    CloseClipboard();
    return (int32_t)n;
}

int32_t wf_win_clipboard_has_image(void) {
    if (!wf_clip_open()) return 0;
    BOOL has = IsClipboardFormatAvailable(CF_DIB) ||
               IsClipboardFormatAvailable(CF_DIBV5) ||
               IsClipboardFormatAvailable(CF_BITMAP);
    CloseClipboard();
    return has ? 1 : 0;
}

/* Copies a top-down BGRA bitmap to the clipboard as CF_DIB. */
int32_t wf_win_clipboard_set_dib(const uint8_t *bgra, uint64_t len, int32_t width, int32_t height) {
    if (!bgra || width <= 0 || height <= 0) return 0;
    if (width > 16384 || height > 16384) return 0;
    uint64_t pixels = (uint64_t)width * (uint64_t)height;
    if (len < pixels * 4u) return 0;
    SIZE_T stride = (SIZE_T)width * 4u;
    if (stride * (SIZE_T)height > 512ull * 1024ull * 1024ull) return 0;
    SIZE_T total = 40u + stride * (SIZE_T)height;
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, total);
    if (!h) return 0;
    uint8_t *dst = (uint8_t *)GlobalLock(h);
    if (!dst) { GlobalFree(h); return 0; }
    memset(dst, 0, 40u);
    uint32_t hdr_size = 40u;
    int32_t w = width;
    int32_t hh = height;
    uint16_t planes = 1u;
    uint16_t bpp = 32u;
    uint32_t comp = 0u;
    uint32_t size_image = (uint32_t)(stride * (SIZE_T)height);
    memcpy(dst + 0, &hdr_size, 4);
    memcpy(dst + 4, &w, 4);
    memcpy(dst + 8, &hh, 4);
    memcpy(dst + 12, &planes, 2);
    memcpy(dst + 14, &bpp, 2);
    memcpy(dst + 16, &comp, 4);
    memcpy(dst + 20, &size_image, 4);
    uint8_t *out = dst + 40u;
    for (int32_t y = 0; y < height; y++) {
        const uint8_t *src = bgra + (uint64_t)(height - 1 - y) * (uint64_t)width * 4u;
        uint8_t *row = out + (SIZE_T)y * stride;
        for (int32_t x = 0; x < width; x++) {
            const uint8_t *sp = src + (size_t)x * 4u;
            uint8_t *dp = row + (size_t)x * 4u;
            dp[0] = sp[0];
            dp[1] = sp[1];
            dp[2] = sp[2];
            dp[3] = 0xFFu;
        }
    }
    GlobalUnlock(h);
    if (!wf_clip_open()) { GlobalFree(h); return 0; }
    EmptyClipboard();
    if (!SetClipboardData(CF_DIB, h)) { CloseClipboard(); GlobalFree(h); return 0; }
    CloseClipboard();
    return 1;
}

/* ---- minimal PNG encoder (stored zlib blocks, no external dependency) ---- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    int failed;
} WfBuf;

static void wf_buf_put(WfBuf *b, const void *src, size_t n) {
    if (b->failed || n == 0) return;
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap : 4096u;
        while (nc < b->len + n) nc *= 2u;
        uint8_t *nb = (uint8_t *)realloc(b->data, nc);
        if (!nb) { b->failed = 1; return; }
        b->data = nb;
        b->cap = nc;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static void wf_buf_byte(WfBuf *b, uint8_t v) { wf_buf_put(b, &v, 1); }

static void wf_buf_u32be(WfBuf *b, uint32_t v) {
    uint8_t x[4];
    x[0] = (uint8_t)(v >> 24);
    x[1] = (uint8_t)(v >> 16);
    x[2] = (uint8_t)(v >> 8);
    x[3] = (uint8_t)v;
    wf_buf_put(b, x, 4);
}

static uint32_t wf_crc32_update(uint32_t crc, const uint8_t *d, size_t n) {
    crc = ~crc;
    for (size_t i = 0; i < n; i++) {
        crc ^= d[i];
        for (int k = 0; k < 8; k++) {
            uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static uint32_t wf_adler32(const uint8_t *d, size_t n) {
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < n; i++) {
        a = (a + d[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

static void wf_png_chunk(WfBuf *out, const char type[4], const uint8_t *data, size_t len) {
    wf_buf_u32be(out, (uint32_t)len);
    size_t start = out->len;
    wf_buf_put(out, type, 4);
    if (len > 0) wf_buf_put(out, data, len);
    uint32_t crc = wf_crc32_update(0, out->data + start, 4u + len);
    wf_buf_u32be(out, crc);
}

static int wf_write_file_bytes(const wchar_t *path, const uint8_t *data, size_t len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    size_t off = 0;
    int ok = 1;
    while (off < len) {
        DWORD chunk = (DWORD)((len - off) > 0x100000u ? 0x100000u : (len - off));
        DWORD wrote = 0;
        if (!WriteFile(h, data + off, chunk, &wrote, NULL) || wrote == 0) { ok = 0; break; }
        off += wrote;
    }
    CloseHandle(h);
    if (!ok) DeleteFileW(path);
    return ok;
}

static int wf_encode_png(const uint8_t *rgba, int width, int height,
                         uint8_t **out_png, size_t *out_len) {
    size_t stride = (size_t)width * 4u;
    size_t row = stride + 1u;
    if ((size_t)height > (size_t)-1 / row) return 0;
    size_t raw_len = row * (size_t)height;
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return 0;
    for (int y = 0; y < height; y++) {
        uint8_t *dst = raw + (size_t)y * row;
        dst[0] = 0; /* filter None */
        memcpy(dst + 1, rgba + (size_t)y * stride, stride);
    }

    WfBuf z = {0};
    wf_buf_byte(&z, 0x78);
    wf_buf_byte(&z, 0x01);
    size_t off = 0;
    while (off < raw_len) {
        size_t chunk = raw_len - off;
        if (chunk > 65535u) chunk = 65535u;
        uint8_t header = (off + chunk == raw_len) ? 1u : 0u;
        wf_buf_byte(&z, header);
        uint8_t lens[4];
        uint16_t len16 = (uint16_t)chunk;
        uint16_t nlen16 = (uint16_t)(~len16);
        lens[0] = (uint8_t)(len16 & 0xFF);
        lens[1] = (uint8_t)(len16 >> 8);
        lens[2] = (uint8_t)(nlen16 & 0xFF);
        lens[3] = (uint8_t)(nlen16 >> 8);
        wf_buf_put(&z, lens, 4);
        wf_buf_put(&z, raw + off, chunk);
        off += chunk;
    }
    uint32_t adler = wf_adler32(raw, raw_len);
    uint8_t ad[4];
    ad[0] = (uint8_t)(adler >> 24);
    ad[1] = (uint8_t)(adler >> 16);
    ad[2] = (uint8_t)(adler >> 8);
    ad[3] = (uint8_t)adler;
    wf_buf_put(&z, ad, 4);
    free(raw);
    if (z.failed) { free(z.data); return 0; }

    WfBuf png = {0};
    static const uint8_t sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    wf_buf_put(&png, sig, 8);
    uint8_t ihdr[13];
    ihdr[0] = (uint8_t)((uint32_t)width >> 24);
    ihdr[1] = (uint8_t)((uint32_t)width >> 16);
    ihdr[2] = (uint8_t)((uint32_t)width >> 8);
    ihdr[3] = (uint8_t)(uint32_t)width;
    ihdr[4] = (uint8_t)((uint32_t)height >> 24);
    ihdr[5] = (uint8_t)((uint32_t)height >> 16);
    ihdr[6] = (uint8_t)((uint32_t)height >> 8);
    ihdr[7] = (uint8_t)(uint32_t)height;
    ihdr[8] = 8;  /* bit depth */
    ihdr[9] = 6;  /* RGBA */
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    wf_png_chunk(&png, "IHDR", ihdr, 13);
    wf_png_chunk(&png, "IDAT", z.data, z.len);
    wf_png_chunk(&png, "IEND", NULL, 0);
    free(z.data);
    if (png.failed) { free(png.data); return 0; }
    *out_png = png.data;
    *out_len = png.len;
    return 1;
}

int32_t wf_win_clipboard_save_png(const uint8_t *path, uint64_t len) {
    if (!path || len == 0) return -1;
    if (!wf_clip_open()) return -1;
    HANDLE h = GetClipboardData(CF_DIB);
    int is_v5 = 0;
    if (!h) { h = GetClipboardData(CF_DIBV5); is_v5 = 1; }
    if (!h) { CloseClipboard(); return 0; }
    const uint8_t *base = (const uint8_t *)GlobalLock(h);
    SIZE_T total = base ? GlobalSize(h) : 0;
    if (!base || total < 40) {
        if (base) GlobalUnlock(h);
        CloseClipboard();
        return -1;
    }
    uint32_t hdr = 0;
    int32_t w = 0, hraw = 0;
    uint16_t bpp = 0;
    uint32_t comp = 0;
    memcpy(&hdr, base + 0, 4);
    memcpy(&w, base + 4, 4);
    memcpy(&hraw, base + 8, 4);
    memcpy(&bpp, base + 14, 2);
    memcpy(&comp, base + 16, 4);
    if (is_v5 && hdr < 124) hdr = 124;
    int height = hraw < 0 ? -hraw : hraw;
    if (w <= 0 || height <= 0 || w > 16384 || height > 16384 ||
        !(bpp == 24 || bpp == 32) ||
        !(comp == 0 || (bpp == 32 && comp == 3))) {
        GlobalUnlock(h);
        CloseClipboard();
        return -1;
    }
    size_t offset = hdr;
    if (comp == 3 && hdr == 40) offset += 12;
    size_t row_stride = (((size_t)w * (size_t)bpp) + 31u) / 32u * 4u;
    if (offset > total || row_stride * (size_t)height > total - offset) {
        GlobalUnlock(h);
        CloseClipboard();
        return -1;
    }
    uint8_t *rgba = (uint8_t *)malloc((size_t)w * (size_t)height * 4u);
    if (!rgba) {
        GlobalUnlock(h);
        CloseClipboard();
        return -1;
    }
    const uint8_t *pixels = base + offset;
    for (int y = 0; y < height; y++) {
        int src_row = hraw > 0 ? (height - 1 - y) : y;
        const uint8_t *src = pixels + (size_t)src_row * row_stride;
        uint8_t *dst = rgba + (size_t)y * (size_t)w * 4u;
        for (int x = 0; x < w; x++) {
            if (bpp == 32) {
                dst[x * 4 + 0] = src[x * 4 + 2];
                dst[x * 4 + 1] = src[x * 4 + 1];
                dst[x * 4 + 2] = src[x * 4 + 0];
                dst[x * 4 + 3] = 255;
            } else {
                dst[x * 4 + 0] = src[x * 3 + 2];
                dst[x * 4 + 1] = src[x * 3 + 1];
                dst[x * 4 + 2] = src[x * 3 + 0];
                dst[x * 4 + 3] = 255;
            }
        }
    }
    GlobalUnlock(h);
    CloseClipboard();

    wchar_t *wp = wf_w_from_utf8(path, len);
    if (!wp) { free(rgba); return -1; }
    uint8_t *png = NULL;
    size_t png_len = 0;
    int ok = wf_encode_png(rgba, w, height, &png, &png_len);
    free(rgba);
    if (!ok || !png) { free(wp); return -1; }
    int wrote = wf_write_file_bytes(wp, png, png_len);
    free(png);
    free(wp);
    return wrote ? 1 : -1;
}

/* ------------------------------------------------------------------------- */
/* native dialogs / shell                                                    */
/* ------------------------------------------------------------------------- */

static HWND wf_dialog_owner(void) {
    if (g_systray_hwnd && IsWindow(g_systray_hwnd)) return g_systray_hwnd;
    return GetActiveWindow();
}

static wchar_t *wf_build_filter(const uint8_t *filter, uint64_t len) {
    static const wchar_t all_desc[] = L"All files";
    static const wchar_t all_pat[] = L"*.*";
    static const wchar_t any_desc[] = L"Files";
    wchar_t *raw = NULL;
    if (filter && len > 0) raw = wf_w_from_utf8(filter, len);
    if (!raw || raw[0] == 0) {
        free(raw);
        size_t total = (sizeof(all_desc) / sizeof(wchar_t)) + (sizeof(all_pat) / sizeof(wchar_t)) + 2u;
        wchar_t *out = (wchar_t *)calloc(total, sizeof(wchar_t));
        if (!out) return NULL;
        wchar_t *p = out;
        wcscpy(p, all_desc);
        p += wcslen(p) + 1;
        wcscpy(p, all_pat);
        return out;
    }
    size_t rawlen = wcslen(raw);
    size_t total = (sizeof(any_desc) / sizeof(wchar_t)) + rawlen +
                   (sizeof(all_desc) / sizeof(wchar_t)) + (sizeof(all_pat) / sizeof(wchar_t)) + 6u;
    wchar_t *out = (wchar_t *)calloc(total, sizeof(wchar_t));
    if (!out) { free(raw); return NULL; }
    wchar_t *p = out;
    wcscpy(p, any_desc);
    p += wcslen(p) + 1;
    wcscpy(p, raw);
    p += wcslen(p) + 1;
    wcscpy(p, all_desc);
    p += wcslen(p) + 1;
    wcscpy(p, all_pat);
    free(raw);
    return out;
}

int32_t wf_win_open_file_dialog(const uint8_t *title, uint64_t tlen,
                                const uint8_t *filter, uint64_t flen,
                                uint8_t *out, uint64_t cap) {
    wchar_t *wt = (title && tlen) ? wf_w_from_utf8(title, tlen) : NULL;
    wchar_t *wf = wf_build_filter(filter, flen);
    wchar_t *file = (wchar_t *)calloc(32768, sizeof(wchar_t));
    if (!wf || !file) { free(wt); free(wf); free(file); return -1; }
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = wf_dialog_owner();
    ofn.lpstrFilter = wf;
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file;
    ofn.nMaxFile = 32768;
    ofn.lpstrTitle = (wt && wt[0]) ? wt : NULL;
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    BOOL ok = GetOpenFileNameW(&ofn);
    int32_t result = 0;
    if (!ok) {
        result = CommDlgExtendedError() ? -1 : 0;
    } else {
        int n = wf_utf8_from_w(file, -1, out, cap);
        result = n > 0 ? n : (n == -2 ? -2 : -1);
    }
    free(wt); free(wf); free(file);
    return result;
}

/* Folder picker using SHBrowseForFolderW (shell32 only, no COM objects). */
int32_t wf_win_pick_folder_dialog(const uint8_t *title, uint64_t tlen,
                                  uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return -1;
    wchar_t *wt = (title && tlen) ? wf_w_from_utf8(title, tlen) : NULL;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    int com_ok = SUCCEEDED(hr);
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.hwndOwner = wf_dialog_owner();
    bi.lpszTitle = (wt && wt[0]) ? wt : NULL;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_DONTGOBELOWDOMAIN;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    int32_t result = 0;
    if (!pidl) {
        result = 0;
    } else {
        wchar_t folder[32768];
        folder[0] = 0;
        if (!SHGetPathFromIDListW(pidl, folder)) {
            result = -1;
        } else {
            int n = wf_utf8_from_w(folder, -1, out, cap);
            result = n > 0 ? n : (n == -2 ? -2 : -1);
        }
        CoTaskMemFree((void *)pidl);
    }
    if (com_ok) CoUninitialize();
    free(wt);
    return result;
}

/* Multi-select open dialog: returns the chosen paths, one per line UTF-8. */
int32_t wf_win_open_files_dialog(const uint8_t *title, uint64_t tlen,
                                 const uint8_t *filter, uint64_t flen,
                                 uint8_t *out, uint64_t cap) {
    wchar_t *wt = (title && tlen) ? wf_w_from_utf8(title, tlen) : NULL;
    wchar_t *wf = wf_build_filter(filter, flen);
    const size_t wcap = 65536u;
    wchar_t *file = (wchar_t *)calloc(wcap, sizeof(wchar_t));
    if (!wf || !file) { free(wt); free(wf); free(file); return -1; }
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = wf_dialog_owner();
    ofn.lpstrFilter = wf;
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file;
    ofn.nMaxFile = (DWORD)wcap;
    ofn.lpstrTitle = (wt && wt[0]) ? wt : NULL;
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST |
                OFN_NOCHANGEDIR | OFN_ALLOWMULTISELECT;
    BOOL ok = GetOpenFileNameW(&ofn);
    int32_t result = 0;
    if (!ok) {
        result = CommDlgExtendedError() ? -1 : 0;
    } else if (out && cap > 0) {
        size_t jcap = wcap * 2u + 8u;
        wchar_t *joined = (wchar_t *)calloc(jcap, sizeof(wchar_t));
        if (!joined) {
            result = -1;
        } else {
            size_t first = wcslen(file);
            wchar_t *second = file + first + 1;
            if (second[0] == 0u) {
                wcsncpy(joined, file, jcap - 1u);
            } else {
                size_t pos = 0;
                const wchar_t *name = second;
                int count = 0;
                while (name[0] && (size_t)(name - file) < wcap) {
                    size_t nlen = wcslen(name);
                    if (pos + first + nlen + 4u >= jcap) break;
                    if (count > 0) joined[pos++] = L'\n';
                    memcpy(joined + pos, file, first * sizeof(wchar_t));
                    pos += first;
                    if (first > 0 && file[first - 1] != L'\\' && file[first - 1] != L'/') {
                        joined[pos++] = L'\\';
                    }
                    memcpy(joined + pos, name, nlen * sizeof(wchar_t));
                    pos += nlen;
                    joined[pos] = 0;
                    count++;
                    name += nlen + 1u;
                }
            }
            int n = wf_utf8_from_w(joined, -1, out, cap);
            result = n > 0 ? n : (n == -2 ? -2 : -1);
            free(joined);
        }
    }
    free(wt); free(wf); free(file);
    return result;
}

int32_t wf_win_save_file_dialog(const uint8_t *title, uint64_t tlen,
                                const uint8_t *default_name, uint64_t nlen,
                                const uint8_t *filter, uint64_t flen,
                                uint8_t *out, uint64_t cap) {
    wchar_t *wt = (title && tlen) ? wf_w_from_utf8(title, tlen) : NULL;
    wchar_t *wn = (default_name && nlen) ? wf_w_from_utf8(default_name, nlen) : NULL;
    wchar_t *wf = wf_build_filter(filter, flen);
    wchar_t *file = (wchar_t *)calloc(32768, sizeof(wchar_t));
    if (!wf || !file) { free(wt); free(wn); free(wf); free(file); return -1; }
    if (wn) lstrcpynW(file, wn, 32767);
    wchar_t defext[16];
    defext[0] = 0;
    if (wf && wf[0]) {
        const wchar_t *pat = wf + wcslen(wf) + 1;
        const wchar_t *dot = wcschr(pat, L'.');
        if (dot && dot[1] && dot[1] != L'*') {
            int i = 0;
            dot++;
            while (*dot && *dot != L';' && *dot != L' ' && i < 15) defext[i++] = *dot++;
            defext[i] = 0;
        }
    }
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = wf_dialog_owner();
    ofn.lpstrFilter = wf;
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file;
    ofn.nMaxFile = 32768;
    ofn.lpstrTitle = (wt && wt[0]) ? wt : NULL;
    if (defext[0]) ofn.lpstrDefExt = defext;
    ofn.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    BOOL ok = GetSaveFileNameW(&ofn);
    int32_t result = 0;
    if (!ok) {
        result = CommDlgExtendedError() ? -1 : 0;
    } else {
        int n = wf_utf8_from_w(file, -1, out, cap);
        result = n > 0 ? n : (n == -2 ? -2 : -1);
    }
    free(wt); free(wn); free(wf); free(file);
    return result;
}

int32_t wf_win_open_url(const uint8_t *url, uint64_t len) {
    if (!url || len == 0) return 0;
    wchar_t *w = wf_w_from_utf8(url, len);
    if (!w) return 0;
    INT_PTR r = (INT_PTR)ShellExecuteW(NULL, L"open", w, NULL, NULL, SW_SHOWNORMAL);
    free(w);
    return r > 32 ? 1 : 0;
}

int32_t wf_win_reveal_file(const uint8_t *path, uint64_t len) {
    if (!path || len == 0) return 0;
    wchar_t *w = wf_w_from_utf8(path, len);
    if (!w) return 0;
    size_t need = wcslen(w) + 32u;
    wchar_t *args = (wchar_t *)malloc(need * sizeof(wchar_t));
    if (!args) { free(w); return 0; }
    args[0] = 0;
    wcscat(args, L"/select,\"");
    wcscat(args, w);
    wcscat(args, L"\"");
    INT_PTR r = (INT_PTR)ShellExecuteW(NULL, L"open", L"explorer.exe", args, NULL, SW_SHOWNORMAL);
    free(args);
    free(w);
    return r > 32 ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* tray notifications, local UTC offset, taskbar flash                       */
/* ------------------------------------------------------------------------- */

#define WF_SYSTRAY_ICON_ID 1u
#define WF_SYSTRAY_CALLBACK (WM_APP + 1)
#define WF_NOTIFY_ICON_ID 2u
#define WF_SYSTRAY_QUEUE_CAP 32
#define WF_NOTIFY_TIMER_ID 1u

static int g_systray_icon_added = 0;
static int g_systray_close_to_tray = 0;
static int g_systray_quitting = 0;
static wchar_t g_systray_open_label[64] = L"Open Whatfast";
static wchar_t g_systray_quit_label[64] = L"Quit";

static void wf_systray_enqueue(int32_t action);

static HWND g_notify_hwnd = NULL;
static int g_notify_temp_added = 0;

static void wf_notify_delete_temp(void) {
    if (!g_notify_temp_added || !g_notify_hwnd) {
        g_notify_temp_added = 0;
        return;
    }
    NOTIFYICONDATAW nid;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_notify_hwnd;
    nid.uID = WF_NOTIFY_ICON_ID;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    g_notify_temp_added = 0;
}

static void wf_notify_cleanup_temp(void) {
    if (g_notify_hwnd) KillTimer(g_notify_hwnd, WF_NOTIFY_TIMER_ID);
    wf_notify_delete_temp();
}

static LRESULT CALLBACK wf_notify_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_TIMER && wp == WF_NOTIFY_TIMER_ID) {
        KillTimer(hwnd, WF_NOTIFY_TIMER_ID);
        wf_notify_delete_temp();
        return 0;
    }
    if (msg == WF_SYSTRAY_CALLBACK && hwnd == g_notify_hwnd) {
        UINT ev = (UINT)lp;
        if (ev == NIN_BALLOONUSERCLICK) {
            wf_systray_enqueue(1);
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HWND wf_notify_ensure_window(void) {
    if (g_notify_hwnd) return g_notify_hwnd;
    static const wchar_t cls[] = L"WhatfastNotifyWindow";
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    if (!GetClassInfoW(inst, cls, &wc)) {
        wc.lpfnWndProc = wf_notify_wndproc;
        wc.hInstance = inst;
        wc.lpszClassName = cls;
        RegisterClassW(&wc);
    }
    g_notify_hwnd = CreateWindowExW(0, cls, L"", WS_OVERLAPPED,
                                    0, 0, 0, 0, NULL, NULL, inst, NULL);
    return g_notify_hwnd;
}

int32_t wf_win_notify_balloon(const uint8_t *title, uint64_t tlen,
                              const uint8_t *body, uint64_t blen) {
    wchar_t *wt = (title && tlen) ? wf_w_from_utf8(title, tlen) : NULL;
    wchar_t *wb = (body && blen) ? wf_w_from_utf8(body, blen) : NULL;
    NOTIFYICONDATAW info;
    memset(&info, 0, sizeof(info));
    info.cbSize = sizeof(info);
    int temp_icon = 0;
    HWND hwnd;
    if (g_systray_icon_added && g_systray_hwnd && IsWindow(g_systray_hwnd)) {
        hwnd = g_systray_hwnd;
        info.hWnd = hwnd;
        info.uID = WF_SYSTRAY_ICON_ID;
    } else {
        hwnd = wf_notify_ensure_window();
        if (!hwnd) {
            free(wt);
            free(wb);
            return 0;
        }
        info.hWnd = hwnd;
        info.uID = WF_NOTIFY_ICON_ID;
        if (!g_notify_temp_added) {
            NOTIFYICONDATAW add;
            memset(&add, 0, sizeof(add));
            add.cbSize = sizeof(add);
            add.hWnd = hwnd;
            add.uID = WF_NOTIFY_ICON_ID;
            add.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            add.uCallbackMessage = WF_SYSTRAY_CALLBACK;
            add.hIcon = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
            lstrcpynW(add.szTip, L"Whatfast", (int)(sizeof(add.szTip) / sizeof(wchar_t)));
            if (!Shell_NotifyIconW(NIM_ADD, &add)) {
                free(wt);
                free(wb);
                return 0;
            }
            g_notify_temp_added = 1;
        }
        temp_icon = 1;
        SetTimer(hwnd, WF_NOTIFY_TIMER_ID, 6000u, NULL);
    }
    info.uFlags = NIF_INFO;
    info.uCallbackMessage = WF_SYSTRAY_CALLBACK;
    lstrcpynW(info.szInfoTitle, (wt && wt[0]) ? wt : L"Whatfast",
              (int)(sizeof(info.szInfoTitle) / sizeof(wchar_t)));
    lstrcpynW(info.szInfo, wb ? wb : L"",
              (int)(sizeof(info.szInfo) / sizeof(wchar_t)));
    info.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
    info.uTimeout = 5000;
    BOOL ok = Shell_NotifyIconW(NIM_MODIFY, &info);
    free(wt);
    free(wb);
    if (temp_icon) {
        MSG msg;
        while (PeekMessageW(&msg, hwnd, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return ok ? 1 : 0;
}

static SRWLOCK g_tz_lock = SRWLOCK_INIT;
typedef struct {
    int64_t bucket;
    int32_t offset;
    int used;
} WfTzEntry;
static WfTzEntry g_tz_cache[1024];

static int32_t wf_compute_tz_offset(int64_t epoch_ms) {
    const int64_t EPOCH_DIFF = 11644473600000LL;
    int64_t ms = epoch_ms + EPOCH_DIFF;
    if (ms < 0) return 0;
    uint64_t ticks = (uint64_t)ms * 10000ULL;
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(ticks & 0xFFFFFFFFu);
    ft.dwHighDateTime = (DWORD)(ticks >> 32);
    SYSTEMTIME utc;
    if (!FileTimeToSystemTime(&ft, &utc)) return 0;
    SYSTEMTIME local;
    memset(&local, 0, sizeof(local));
    int ok = 0;
    DYNAMIC_TIME_ZONE_INFORMATION dyn;
    memset(&dyn, 0, sizeof(dyn));
    if (GetDynamicTimeZoneInformation(&dyn) != TIME_ZONE_ID_INVALID) {
        TIME_ZONE_INFORMATION zone;
        memset(&zone, 0, sizeof(zone));
        if (GetTimeZoneInformationForYear(utc.wYear, &dyn, &zone)) {
            ok = SystemTimeToTzSpecificLocalTime(&zone, &utc, &local);
        }
    }
    if (!ok) ok = SystemTimeToTzSpecificLocalTime(NULL, &utc, &local);
    if (!ok) return 0;
    FILETIME lft;
    if (!SystemTimeToFileTime(&local, &lft)) return 0;
    uint64_t lticks = ((uint64_t)lft.dwHighDateTime << 32) | (uint64_t)lft.dwLowDateTime;
    int64_t diff = (int64_t)lticks - (int64_t)ticks;
    return (int32_t)(diff / 600000000LL);
}

int32_t wf_win_local_utc_offset_min(int64_t epoch_ms) {
    int64_t bucket = epoch_ms / 3600000LL;
    if (epoch_ms < 0 && epoch_ms % 3600000LL != 0) bucket -= 1;
    AcquireSRWLockShared(&g_tz_lock);
    int32_t found = 0;
    int has = 0;
    for (int i = 0; i < 1024; i++) {
        if (g_tz_cache[i].used && g_tz_cache[i].bucket == bucket) {
            found = g_tz_cache[i].offset;
            has = 1;
            break;
        }
    }
    ReleaseSRWLockShared(&g_tz_lock);
    if (has) return found;
    int32_t offset = wf_compute_tz_offset(epoch_ms);
    AcquireSRWLockExclusive(&g_tz_lock);
    int slot = -1;
    for (int i = 0; i < 1024; i++) {
        if (!g_tz_cache[i].used) { slot = i; break; }
    }
    if (slot < 0) slot = (int)((uint64_t)bucket & 1023u);
    g_tz_cache[slot].bucket = bucket;
    g_tz_cache[slot].offset = offset;
    g_tz_cache[slot].used = 1;
    ReleaseSRWLockExclusive(&g_tz_lock);
    return offset;
}

static int g_flash_count = 0;

static void wf_flash_hwnd(HWND hwnd) {
    FLASHWINFO fi;
    memset(&fi, 0, sizeof(fi));
    fi.cbSize = sizeof(fi);
    fi.hwnd = hwnd;
    fi.dwFlags = FLASHW_ALL | FLASHW_TIMERNOFG;
    fi.uCount = 5;
    fi.dwTimeout = 0;
    FlashWindowEx(&fi);
    g_flash_count++;
}

static BOOL CALLBACK wf_flash_cb(HWND hwnd, LPARAM lp) {
    (void)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;
    if (GetWindowTextLengthW(hwnd) <= 0) return TRUE;
    wf_flash_hwnd(hwnd);
    return TRUE;
}

int32_t wf_win_window_flash(void) {
    g_flash_count = 0;
    if (g_systray_hwnd && IsWindow(g_systray_hwnd)) {
        DWORD pid = 0;
        GetWindowThreadProcessId(g_systray_hwnd, &pid);
        if (pid == GetCurrentProcessId()) wf_flash_hwnd(g_systray_hwnd);
        return g_flash_count;
    }
    EnumWindows(wf_flash_cb, 0);
    return g_flash_count;
}

typedef UINT (WINAPI *WfGetDpiForWindowFn)(HWND);

int32_t wf_win_middle_mouse_state(uint8_t *out, uint64_t cap) {
    if (!out || cap < 8u) return 0;
    HWND fg = GetForegroundWindow();
    if (!fg) return 0;
    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    if (pid != GetCurrentProcessId()) return 0;
    POINT pt;
    if (!GetCursorPos(&pt) || !ScreenToClient(fg, &pt)) return 0;
    UINT dpi = 96u;
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        WfGetDpiForWindowFn fn = (WfGetDpiForWindowFn)GetProcAddress(u32, "GetDpiForWindow");
        if (fn) {
            UINT d = fn(fg);
            if (d > 0u) dpi = d;
        }
    }
    int32_t x_pt = (int32_t)(((int64_t)pt.x * 96) / (int64_t)dpi);
    int32_t y_pt = (int32_t)(((int64_t)pt.y * 96) / (int64_t)dpi);
    uint32_t ux = (uint32_t)x_pt;
    uint32_t uy = (uint32_t)y_pt;
    out[0] = (uint8_t)(ux & 0xFFu);
    out[1] = (uint8_t)((ux >> 8) & 0xFFu);
    out[2] = (uint8_t)((ux >> 16) & 0xFFu);
    out[3] = (uint8_t)((ux >> 24) & 0xFFu);
    out[4] = (uint8_t)(uy & 0xFFu);
    out[5] = (uint8_t)((uy >> 8) & 0xFFu);
    out[6] = (uint8_t)((uy >> 16) & 0xFFu);
    out[7] = (uint8_t)((uy >> 24) & 0xFFu);
    int32_t flags = 1;
    SHORT ms = GetAsyncKeyState(VK_MBUTTON);
    if ((ms & 0x8000) != 0) flags |= 2;
    if ((ms & 0x0001) != 0) flags |= 8;
    if (((GetAsyncKeyState(VK_LBUTTON) | GetAsyncKeyState(VK_RBUTTON)) & 0x8000) != 0) flags |= 4;
    return flags;
}

/* ------------------------------------------------------------------------- */
/* WinHTTP GET                                                               */
/* ------------------------------------------------------------------------- */

static char g_http_error[512] = "";

static void wf_http_err(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_http_error, sizeof(g_http_error), fmt, ap);
    va_end(ap);
}

typedef struct {
    HINTERNET session;
    HINTERNET connect;
    HINTERNET request;
    DWORD status;
} WfHttp;

static void wf_http_close(WfHttp *h) {
    if (h->request) WinHttpCloseHandle(h->request);
    if (h->connect) WinHttpCloseHandle(h->connect);
    if (h->session) WinHttpCloseHandle(h->session);
    memset(h, 0, sizeof(*h));
}

static int wf_http_open(const uint8_t *url, uint64_t len, int download, WfHttp *h) {
    memset(h, 0, sizeof(*h));
    g_http_error[0] = 0;
    if (!url || len == 0 || len > 8192) { wf_http_err("invalid url"); return -1; }
    wchar_t *wurl = wf_w_from_utf8(url, len);
    if (!wurl) { wf_http_err("invalid url"); return -1; }
    URL_COMPONENTS uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    wchar_t host[512];
    wchar_t path[4096];
    wchar_t extra[4096];
    uc.lpszHostName = host;
    uc.dwHostNameLength = (DWORD)(sizeof(host) / sizeof(wchar_t));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = (DWORD)(sizeof(path) / sizeof(wchar_t));
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = (DWORD)(sizeof(extra) / sizeof(wchar_t));
    if (!WinHttpCrackUrl(wurl, (DWORD)wcslen(wurl), 0, &uc)) {
        free(wurl);
        wf_http_err("invalid url");
        return -1;
    }
    free(wurl);
    int secure = uc.nScheme == INTERNET_SCHEME_HTTPS;
    if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS) {
        wf_http_err("unsupported url scheme");
        return -1;
    }
    h->session = WinHttpOpen(L"Whatfast/0.2.32", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h->session) { wf_http_err("winhttp open failed (%lu)", GetLastError()); return -1; }
    DWORD protos = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
    protos |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
    WinHttpSetOption(h->session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protos, sizeof(protos));
    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(h->session, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));
    if (download) WinHttpSetTimeouts(h->session, 30000, 30000, 60000, 300000);
    else WinHttpSetTimeouts(h->session, 10000, 10000, 20000, 60000);
    h->connect = WinHttpConnect(h->session, host, uc.nPort, 0);
    if (!h->connect) { wf_http_err("connect failed (%lu)", GetLastError()); wf_http_close(h); return -1; }
    wchar_t full[8200];
    full[0] = 0;
    if (!path[0]) wcscat(full, L"/");
    lstrcpynW(full, path[0] ? path : L"/", 8192);
    if (extra[0]) lstrcatW(full, extra);
    DWORD flags = secure ? WINHTTP_FLAG_SECURE : 0;
    h->request = WinHttpOpenRequest(h->connect, L"GET", full, NULL, WINHTTP_NO_REFERER,
                                    WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!h->request) { wf_http_err("request failed (%lu)", GetLastError()); wf_http_close(h); return -1; }
    if (!WinHttpSendRequest(h->request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(h->request, NULL)) {
        wf_http_err("http request failed (%lu)", GetLastError());
        wf_http_close(h);
        return -1;
    }
    DWORD status = 0, slen = sizeof(status);
    if (!WinHttpQueryHeaders(h->request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &slen, WINHTTP_NO_HEADER_INDEX)) {
        wf_http_err("status query failed (%lu)", GetLastError());
        wf_http_close(h);
        return -1;
    }
    h->status = status;
    if (status < 200 || status >= 300) {
        wf_http_err("HTTP %lu", (unsigned long)status);
        wf_http_close(h);
        return -2;
    }
    return 0;
}

int32_t wf_win_http_get(const uint8_t *url, uint64_t ulen, uint8_t *out, uint64_t cap) {
    WfHttp h;
    int rc = wf_http_open(url, ulen, 0, &h);
    if (rc != 0) return rc;
    if (!out && cap > 0) { wf_http_close(&h); wf_http_err("invalid buffer"); return -1; }
    uint64_t total = 0;
    int32_t result = 0;
    uint8_t chunk[16384];
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(h.request, &avail)) {
            wf_http_err("read failed (%lu)", GetLastError());
            result = -1;
            break;
        }
        if (avail == 0) { result = (int32_t)total; break; }
        DWORD want = avail > (DWORD)sizeof(chunk) ? (DWORD)sizeof(chunk) : avail;
        DWORD got = 0;
        if (!WinHttpReadData(h.request, chunk, want, &got)) {
            wf_http_err("read failed (%lu)", GetLastError());
            result = -1;
            break;
        }
        if (got == 0) { result = (int32_t)total; break; }
        if (total + (uint64_t)got > cap) {
            wf_http_err("response too large");
            result = -3;
            break;
        }
        if (out) memcpy(out + total, chunk, got);
        total += (uint64_t)got;
    }
    wf_http_close(&h);
    return result;
}

int32_t wf_win_http_to_file(const uint8_t *url, uint64_t ulen,
                            const uint8_t *path, uint64_t plen, int64_t max_bytes) {
    if (!path || plen == 0) return -1;
    if (max_bytes <= 0) max_bytes = 256ll * 1024ll * 1024ll;
    WfHttp h;
    int rc = wf_http_open(url, ulen, 1, &h);
    if (rc != 0) return rc;
    wchar_t *wp = wf_w_from_utf8(path, plen);
    if (!wp) { wf_http_close(&h); wf_http_err("invalid path"); return -1; }
    HANDLE f = CreateFileW(wp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        wf_http_err("cannot create file (%lu)", GetLastError());
        free(wp);
        wf_http_close(&h);
        return -1;
    }
    uint64_t total = 0;
    int32_t result = 0;
    uint8_t chunk[65536];
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(h.request, &avail)) {
            wf_http_err("read failed (%lu)", GetLastError());
            result = -1;
            break;
        }
        if (avail == 0) { result = (int32_t)total; break; }
        DWORD want = avail > (DWORD)sizeof(chunk) ? (DWORD)sizeof(chunk) : avail;
        DWORD got = 0;
        if (!WinHttpReadData(h.request, chunk, want, &got)) {
            wf_http_err("read failed (%lu)", GetLastError());
            result = -1;
            break;
        }
        if (got == 0) { result = (int32_t)total; break; }
        if (total + (uint64_t)got > (uint64_t)max_bytes) {
            wf_http_err("file too large");
            result = -3;
            break;
        }
        size_t off = 0;
        while (off < got) {
            DWORD wrote = 0;
            if (!WriteFile(f, chunk + off, got - (DWORD)off, &wrote, NULL) || wrote == 0) {
                wf_http_err("write failed (%lu)", GetLastError());
                result = -1;
                break;
            }
            off += wrote;
        }
        if (result < 0) break;
        total += (uint64_t)got;
    }
    CloseHandle(f);
    if (result < 0) DeleteFileW(wp);
    free(wp);
    wf_http_close(&h);
    return result;
}

int32_t wf_win_http_last_error(uint8_t *out, uint64_t cap) {
    size_t n = strlen(g_http_error);
    if (n == 0) return 0;
    if (!out || n > cap) return -2;
    memcpy(out, g_http_error, n);
    return (int32_t)n;
}

/* ------------------------------------------------------------------------- */
/* simple WAV playback via winmm PlaySound                                   */
/* ------------------------------------------------------------------------- */

int32_t wf_win_play_sound(const uint8_t *path, uint64_t len, int32_t mode) {
    /* mode: 0 sync, 1 async, 2 stop */
    if (mode == 2) {
        PlaySoundW(NULL, NULL, 0);
        return 1;
    }
    if (!path || len == 0) return 0;
    wchar_t *w = wf_w_from_utf8(path, len);
    if (!w) return 0;
    DWORD flags = SND_FILENAME | SND_NODEFAULT | (mode == 1 ? SND_ASYNC : 0u);
    BOOL ok = PlaySoundW(w, NULL, flags);
    free(w);
    return ok ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* call audio playback via winmm waveOut (16-bit PCM stream)                 */
/* ------------------------------------------------------------------------- */

#define WF_AUDIO_OUT_SLOTS 16
#define WF_AUDIO_OUT_BUF_BYTES 8192
static HWAVEOUT g_audio_out = NULL;
static WAVEHDR g_audio_hdr[WF_AUDIO_OUT_SLOTS];
static BYTE *g_audio_buf[WF_AUDIO_OUT_SLOTS];
static int g_audio_next = 0;

static void wf_audio_out_free_slot(int i) {
    if (g_audio_out && (g_audio_hdr[i].dwFlags & WHDR_PREPARED)) {
        waveOutUnprepareHeader(g_audio_out, &g_audio_hdr[i], sizeof(WAVEHDR));
    }
    if (g_audio_buf[i]) {
        free(g_audio_buf[i]);
        g_audio_buf[i] = NULL;
    }
    memset(&g_audio_hdr[i], 0, sizeof(WAVEHDR));
}

int32_t wf_win_audio_out_close(void);

int32_t wf_win_audio_out_open(uint32_t rate, uint32_t channels) {
    if (g_audio_out) {
        wf_win_audio_out_close();
    }
    if (rate < 4000u || rate > 48000u || channels < 1u || channels > 2u) return -1;
    WAVEFORMATEX fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = (WORD)channels;
    fmt.nSamplesPerSec = rate;
    fmt.wBitsPerSample = 16;
    fmt.nBlockAlign = (WORD)(channels * 2u);
    fmt.nAvgBytesPerSec = rate * (DWORD)fmt.nBlockAlign;
    MMRESULT r = waveOutOpen(&g_audio_out, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL);
    if (r != MMSYSERR_NOERROR) {
        g_audio_out = NULL;
        return -1;
    }
    memset(g_audio_hdr, 0, sizeof(g_audio_hdr));
    memset(g_audio_buf, 0, sizeof(g_audio_buf));
    g_audio_next = 0;
    return 0;
}

int32_t wf_win_audio_out_write(const uint8_t *pcm, uint64_t len) {
    if (!g_audio_out || !pcm || len == 0) return -1;
    if (len > WF_AUDIO_OUT_BUF_BYTES) len = WF_AUDIO_OUT_BUF_BYTES;
    int slot = -1;
    for (int k = 0; k < WF_AUDIO_OUT_SLOTS; k++) {
        int i = (g_audio_next + k) % WF_AUDIO_OUT_SLOTS;
        if (g_audio_buf[i] == NULL) {
            slot = i;
            break;
        }
        if (g_audio_hdr[i].dwFlags & WHDR_DONE) {
            wf_audio_out_free_slot(i);
            slot = i;
            break;
        }
    }
    if (slot < 0) return 0;
    BYTE *buf = (BYTE *)malloc((size_t)len);
    if (!buf) return -1;
    memcpy(buf, pcm, (size_t)len);
    g_audio_buf[slot] = buf;
    memset(&g_audio_hdr[slot], 0, sizeof(WAVEHDR));
    g_audio_hdr[slot].lpData = (LPSTR)buf;
    g_audio_hdr[slot].dwBufferLength = (DWORD)len;
    if (waveOutPrepareHeader(g_audio_out, &g_audio_hdr[slot], sizeof(WAVEHDR)) != MMSYSERR_NOERROR) {
        free(buf);
        g_audio_buf[slot] = NULL;
        return -1;
    }
    if (waveOutWrite(g_audio_out, &g_audio_hdr[slot], sizeof(WAVEHDR)) != MMSYSERR_NOERROR) {
        waveOutUnprepareHeader(g_audio_out, &g_audio_hdr[slot], sizeof(WAVEHDR));
        free(buf);
        g_audio_buf[slot] = NULL;
        return -1;
    }
    g_audio_next = (slot + 1) % WF_AUDIO_OUT_SLOTS;
    return 1;
}

int32_t wf_win_audio_out_pending(void) {
    if (!g_audio_out) return 0;
    int count = 0;
    for (int i = 0; i < WF_AUDIO_OUT_SLOTS; i++) {
        if (g_audio_buf[i] == NULL) continue;
        if (g_audio_hdr[i].dwFlags & WHDR_DONE) continue;
        count++;
    }
    return count;
}

int32_t wf_win_audio_out_flush(void) {
    if (!g_audio_out) return 0;
    waveOutReset(g_audio_out);
    for (int k = 0; k < WF_AUDIO_OUT_SLOTS; k++) {
        int i = (g_audio_next + k) % WF_AUDIO_OUT_SLOTS;
        if (g_audio_buf[i] != NULL) wf_audio_out_free_slot(i);
    }
    g_audio_next = 0;
    return 1;
}

int32_t wf_win_audio_out_close(void) {
    if (!g_audio_out) return 0;
    waveOutReset(g_audio_out);
    for (int k = 0; k < WF_AUDIO_OUT_SLOTS; k++) {
        int i = (g_audio_next + k) % WF_AUDIO_OUT_SLOTS;
        if (g_audio_buf[i] != NULL) wf_audio_out_free_slot(i);
    }
    waveOutClose(g_audio_out);
    g_audio_out = NULL;
    g_audio_next = 0;
    return 1;
}

/* ------------------------------------------------------------------------- */
/* deeplink protocol registration in HKCU\Software\Classes                  */
/* ------------------------------------------------------------------------- */

static int wf_reg_set(const wchar_t *key, const wchar_t *name_opt,
                      const char *data_utf8, size_t data_len) {
    HKEY h = NULL;
    LONG st = RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0,
                              KEY_SET_VALUE, NULL, &h, NULL);
    if (st != ERROR_SUCCESS) return 0;
    wchar_t *wd = wf_w_from_utf8((const uint8_t *)data_utf8, (uint64_t)data_len);
    if (!wd) { RegCloseKey(h); return 0; }
    size_t nlen = name_opt ? wcslen(name_opt) : 0;
    wchar_t *wn = name_opt ? (wchar_t *)malloc((nlen + 1u) * sizeof(wchar_t)) : NULL;
    if (name_opt && !wn) { free(wd); RegCloseKey(h); return 0; }
    if (wn) wcscpy(wn, name_opt);
    DWORD bytes = (DWORD)((wcslen(wd) + 1u) * sizeof(wchar_t));
    st = RegSetValueExW(h, wn, 0, REG_SZ, (const BYTE *)wd, bytes);
    free(wd);
    free(wn);
    RegCloseKey(h);
    return st == ERROR_SUCCESS ? 1 : 0;
}

static int wf_reg_get_utf8(const wchar_t *key, const wchar_t *name_opt,
                           char *out, size_t cap) {
    HKEY h = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, KEY_QUERY_VALUE, &h) != ERROR_SUCCESS) {
        if (cap) out[0] = 0;
        return 0;
    }
    wchar_t buf[4096];
    DWORD type = 0;
    DWORD bytes = (DWORD)(sizeof(buf));
    LONG st = RegQueryValueExW(h, name_opt, NULL, &type, (LPBYTE)buf, &bytes);
    RegCloseKey(h);
    if (st != ERROR_SUCCESS || type != REG_SZ || bytes == 0) {
        if (cap) out[0] = 0;
        return 0;
    }
    size_t units = (size_t)bytes / sizeof(wchar_t);
    if (units > 0 && buf[units - 1] == 0) units--;
    buf[units] = 0;
    if (units == 0) { if (cap) out[0] = 0; return 1; }
    int n = wf_utf8_from_w(buf, (int)units, (uint8_t *)out, cap);
    if (n < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

int32_t wf_win_register_scheme(const uint8_t *exe, uint64_t len) {
    if (!exe || len == 0 || len > 4096) return 0;
    char exe_utf8[4200];
    memcpy(exe_utf8, exe, (size_t)len);
    exe_utf8[len] = 0;
    wchar_t *wexe = wf_w_from_utf8(exe, len);
    if (!wexe) return 0;

    char command[4300];
    snprintf(command, sizeof(command), "\"%s\" \"%%1\"", exe_utf8);
    char icon[4300];
    snprintf(icon, sizeof(icon), "%s,0", exe_utf8);

    static const wchar_t *keys[2] = {
        L"Software\\Classes\\whatfast",
        L"Software\\Classes\\whatsapp",
    };
    for (int k = 0; k < 2; k++) {
        wchar_t cmdkey[256];
        swprintf(cmdkey, 256, L"%ls\\shell\\open\\command", keys[k]);
        char existing[4300];
        if (wf_reg_get_utf8(cmdkey, NULL, existing, sizeof(existing)) &&
            strcmp(existing, command) == 0) {
            continue;
        }
        wf_reg_set(keys[k], NULL, "URL:WhatsApp protocol", 21);
        wf_reg_set(keys[k], L"URL Protocol", "", 0);
        wchar_t iconkey[256];
        swprintf(iconkey, 256, L"%ls\\DefaultIcon", keys[k]);
        wf_reg_set(iconkey, NULL, icon, strlen(icon));
        wf_reg_set(cmdkey, NULL, command, strlen(command));
    }

    static const char cap_desc[] = "Los mensajes de WhatsApp en una ventana nativa.";
    static const char cap_key[] = "Software\\Whatfast\\Capabilities";
    wchar_t cap_key_w[64];
    MultiByteToWideChar(CP_UTF8, 0, cap_key, -1, cap_key_w, 64);
    wf_reg_set(cap_key_w, L"ApplicationName", "Whatfast", 8);
    wf_reg_set(cap_key_w, L"ApplicationDescription", cap_desc, sizeof(cap_desc) - 1u);
    wchar_t cap_name[128];
    swprintf(cap_name, 128, L"%ls\\URLAssociations", cap_key_w);
    wf_reg_set(cap_name, L"whatsapp", "whatfast", 8);
    wf_reg_set(L"Software\\RegisteredApplications", L"Whatfast", cap_key, strlen(cap_key));
    wf_reg_set(L"Software\\Classes\\whatsapp\\OpenWithProgids", L"whatfast", "", 0);

    free(wexe);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* per-user autostart (HKCU\Software\Microsoft\Windows\CurrentVersion\Run) */
/* ------------------------------------------------------------------------- */

#define WF_AUTOSTART_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define WF_AUTOSTART_VALUE L"Whatfast"

int32_t wf_win_set_autostart(int32_t enabled, const uint8_t *exe_path, uint64_t len) {
    if (!enabled) {
        HKEY h = NULL;
        LONG st = RegOpenKeyExW(HKEY_CURRENT_USER, WF_AUTOSTART_KEY, 0, KEY_SET_VALUE, &h);
        if (st != ERROR_SUCCESS) return st == ERROR_FILE_NOT_FOUND ? 1 : 0;
        st = RegDeleteValueW(h, WF_AUTOSTART_VALUE);
        RegCloseKey(h);
        return (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) ? 1 : 0;
    }
    if (!exe_path || len == 0 || len > 4096) return 0;
    wchar_t *wexe = wf_w_from_utf8(exe_path, len);
    if (!wexe || wexe[0] == 0) { free(wexe); return 0; }
    size_t n = wcslen(wexe);
    if (n + 4u >= 4100u) { free(wexe); return 0; }
    wchar_t quoted[4100];
    quoted[0] = L'"';
    memcpy(quoted + 1, wexe, (n + 1u) * sizeof(wchar_t));
    quoted[n + 1] = L'"';
    quoted[n + 2] = 0;
    free(wexe);
    HKEY h = NULL;
    LONG st = RegCreateKeyExW(HKEY_CURRENT_USER, WF_AUTOSTART_KEY, 0, NULL, 0,
                              KEY_SET_VALUE, NULL, &h, NULL);
    if (st != ERROR_SUCCESS) return 0;
    DWORD bytes = (DWORD)((n + 3u) * sizeof(wchar_t));
    st = RegSetValueExW(h, WF_AUTOSTART_VALUE, 0, REG_SZ, (const BYTE *)quoted, bytes);
    RegCloseKey(h);
    return st == ERROR_SUCCESS ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* WIC native image decoder (RGBA8) + async Shell video poster worker        */
/* ------------------------------------------------------------------------- */

static const GUID WF_CLSID_WICImagingFactory =
    {0xcacaf262, 0x9370, 0x4615, {0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a}};
static const GUID WF_IID_IWICImagingFactory =
    {0xec5ec8a9, 0xc395, 0x4314, {0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70}};
static const GUID WF_GUID_WICPixelFormat32bppRGBA =
    {0xf5c7ad2d, 0x6a8d, 0x43dd, {0xa7, 0xa8, 0xa2, 0x99, 0x35, 0x26, 0x1a, 0xe9}};
static const GUID WF_IID_IShellItemImageFactory =
    {0xbcc18b79, 0xba16, 0x442f, {0x80, 0xc4, 0x8a, 0x59, 0xc3, 0x0c, 0x46, 0x3b}};

static int wf_is_gif_header(const uint8_t *bytes, uint64_t len) {
    return bytes && len >= 6u &&
           bytes[0] == 'G' && bytes[1] == 'I' && bytes[2] == 'F' && bytes[3] == '8' &&
           (bytes[4] == '7' || bytes[4] == '9') && bytes[5] == 'a';
}

static int wf_path_ends_gif(const uint8_t *path, uint64_t len) {
    if (!path || len < 4u) return 0;
    uint8_t a = path[len - 4u];
    uint8_t b = path[len - 3u];
    uint8_t c = path[len - 2u];
    uint8_t d = path[len - 1u];
    if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32u);
    if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32u);
    if (d >= 'A' && d <= 'Z') d = (uint8_t)(d + 32u);
    return a == '.' && b == 'g' && c == 'i' && d == 'f';
}

static void wf_put_u32_le(uint8_t *out, uint32_t v) {
    out[0] = (uint8_t)(v & 0xffu);
    out[1] = (uint8_t)((v >> 8) & 0xffu);
    out[2] = (uint8_t)((v >> 16) & 0xffu);
    out[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wf_ensure_wic_dll(void) {
    static volatile LONG g_wic_loaded = 0;
    if (InterlockedCompareExchange(&g_wic_loaded, 1, 0) == 0) {
        (void)LoadLibraryW(L"windowscodecs.dll");
    }
}

static int32_t wf_wic_finish_frame(
    IWICImagingFactory *factory,
    IWICBitmapDecoder *decoder,
    uint32_t max_edge,
    uint8_t *out,
    uint64_t cap
) {
    IWICBitmapFrameDecode *frame = NULL;
    IWICBitmapScaler *scaler = NULL;
    IWICFormatConverter *conv = NULL;
    IWICBitmapSource *src = NULL;
    int32_t ret = -1;

    HRESULT hr = IWICBitmapDecoder_GetFrame(decoder, 0, &frame);
    if (FAILED(hr) || !frame) goto done;

    UINT sw = 0, sh = 0;
    hr = IWICBitmapFrameDecode_GetSize(frame, &sw, &sh);
    if (FAILED(hr) || sw == 0 || sh == 0) goto done;

    UINT dw = sw, dh = sh;
    UINT longest = (sw > sh) ? sw : sh;
    if (max_edge > 0u && longest > max_edge) {
        double scale = (double)max_edge / (double)longest;
        dw = (UINT)((double)sw * scale + 0.5);
        dh = (UINT)((double)sh * scale + 0.5);
        if (dw < 1u) dw = 1u;
        if (dh < 1u) dh = 1u;
    }

    if ((uint64_t)dw * (uint64_t)dh > (64u * 1024u * 1024u)) {
        ret = -3;
        goto done;
    }
    uint64_t pixel_bytes = (uint64_t)dw * (uint64_t)dh * 4u;
    uint64_t total_bytes = 8u + pixel_bytes;
    if (cap < total_bytes) {
        if (out && cap >= 8u) {
            wf_put_u32_le(out, (uint32_t)dw);
            wf_put_u32_le(out + 4, (uint32_t)dh);
        }
        ret = -2;
        goto done;
    }

    src = (IWICBitmapSource *)frame;
    if (dw != sw || dh != sh) {
        hr = IWICImagingFactory_CreateBitmapScaler(factory, &scaler);
        if (FAILED(hr) || !scaler) goto done;
        hr = IWICBitmapScaler_Initialize(
            scaler, src, dw, dh, WICBitmapInterpolationModeLinear
        );
        if (FAILED(hr)) goto done;
        src = (IWICBitmapSource *)scaler;
    }

    hr = IWICImagingFactory_CreateFormatConverter(factory, &conv);
    if (FAILED(hr) || !conv) goto done;
    hr = IWICFormatConverter_Initialize(
        conv, src, &WF_GUID_WICPixelFormat32bppRGBA,
        WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom
    );
    if (FAILED(hr)) goto done;

    UINT stride = dw * 4u;
    hr = IWICFormatConverter_CopyPixels(conv, NULL, stride, (UINT)pixel_bytes, out + 8);
    if (FAILED(hr)) goto done;

    wf_put_u32_le(out, (uint32_t)dw);
    wf_put_u32_le(out + 4, (uint32_t)dh);
    ret = (int32_t)total_bytes;

done:
    if (conv) IWICFormatConverter_Release(conv);
    if (scaler) IWICBitmapScaler_Release(scaler);
    if (frame) IWICBitmapFrameDecode_Release(frame);
    return ret;
}

int32_t wf_win_decode_image_file_rgba(
    const uint8_t *path, uint64_t path_len, uint32_t max_edge,
    uint8_t *out, uint64_t cap
) {
    if (!path || path_len == 0u || !out) return -1;
    if (wf_path_ends_gif(path, path_len)) return -10;
    wf_ensure_wic_dll();

    wchar_t *wpath = wf_w_from_utf8(path, path_len);
    if (!wpath) return -1;

    HRESULT hrc = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    int uninit = (hrc == S_OK || hrc == S_FALSE);

    IWICImagingFactory *factory = NULL;
    IWICBitmapDecoder *decoder = NULL;
    int32_t ret = -1;

    HRESULT hr = CoCreateInstance(
        &WF_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
        &WF_IID_IWICImagingFactory, (void **)&factory
    );
    if (FAILED(hr) || !factory) goto done;

    hr = IWICImagingFactory_CreateDecoderFromFilename(
        factory, wpath, NULL, GENERIC_READ,
        WICDecodeMetadataCacheOnDemand, &decoder
    );
    if (FAILED(hr) || !decoder) goto done;

    ret = wf_wic_finish_frame(factory, decoder, max_edge, out, cap);

done:
    if (decoder) IWICBitmapDecoder_Release(decoder);
    if (factory) IWICImagingFactory_Release(factory);
    if (uninit) CoUninitialize();
    free(wpath);
    return ret;
}

int32_t wf_win_decode_image_mem_rgba(
    const uint8_t *bytes, uint64_t bytes_len, uint32_t max_edge,
    uint8_t *out, uint64_t cap
) {
    if (!bytes || bytes_len == 0u || !out) return -1;
    if (wf_is_gif_header(bytes, bytes_len)) return -10;
    wf_ensure_wic_dll();

    HRESULT hrc = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    int uninit = (hrc == S_OK || hrc == S_FALSE);

    IWICImagingFactory *factory = NULL;
    IWICStream *stream = NULL;
    IWICBitmapDecoder *decoder = NULL;
    int32_t ret = -1;

    HRESULT hr = CoCreateInstance(
        &WF_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
        &WF_IID_IWICImagingFactory, (void **)&factory
    );
    if (FAILED(hr) || !factory) goto done;

    hr = IWICImagingFactory_CreateStream(factory, &stream);
    if (FAILED(hr) || !stream) goto done;

    hr = IWICStream_InitializeFromMemory(stream, (WICInProcPointer)bytes, (DWORD)bytes_len);
    if (FAILED(hr)) goto done;

    hr = IWICImagingFactory_CreateDecoderFromStream(
        factory, (IStream *)stream, NULL,
        WICDecodeMetadataCacheOnDemand, &decoder
    );
    if (FAILED(hr) || !decoder) goto done;

    ret = wf_wic_finish_frame(factory, decoder, max_edge, out, cap);

done:
    if (decoder) IWICBitmapDecoder_Release(decoder);
    if (stream) IWICStream_Release(stream);
    if (factory) IWICImagingFactory_Release(factory);
    if (uninit) CoUninitialize();
    return ret;
}

/* ---- Background video poster worker (IShellItemImageFactory) ---- */

#define WF_VPOSTER_REQ_CAP 48
#define WF_VPOSTER_RES_CAP 32

typedef struct {
    char *path;
    uint32_t path_len;
    uint32_t max_edge;
} WfVposterReq;

typedef struct {
    char *path;
    uint32_t path_len;
    uint32_t width;
    uint32_t height;
    int32_t ok;
    uint8_t *rgba;
    uint32_t rgba_len;
} WfVposterRes;

static CRITICAL_SECTION g_vp_cs;
static CONDITION_VARIABLE g_vp_cv;
static volatile LONG g_vp_init = 0;
static WfVposterReq g_vp_req[WF_VPOSTER_REQ_CAP];
static int g_vp_req_count = 0;
static WfVposterRes g_vp_res[WF_VPOSTER_RES_CAP];
static int g_vp_res_head = 0;
static int g_vp_res_count = 0;

static void wf_vp_extract_one(const char *path, uint32_t path_len, uint32_t max_edge, WfVposterRes *out_res) {
    memset(out_res, 0, sizeof(*out_res));
    out_res->path = (char *)malloc((size_t)path_len + 1u);
    if (!out_res->path) return;
    memcpy(out_res->path, path, path_len);
    out_res->path[path_len] = '\0';
    out_res->path_len = path_len;
    out_res->ok = 0;

    wchar_t *wpath = wf_w_from_utf8((const uint8_t *)path, (uint64_t)path_len);
    if (!wpath) return;

    IShellItemImageFactory *factory = NULL;
    HBITMAP hbm = NULL;
    HRESULT hr = SHCreateItemFromParsingName(
        wpath, NULL, &WF_IID_IShellItemImageFactory, (void **)&factory
    );
    free(wpath);
    if (FAILED(hr) || !factory) return;

    SIZE sz;
    sz.cx = (LONG)(max_edge > 0u ? max_edge : 320u);
    sz.cy = (LONG)(max_edge > 0u ? max_edge : 320u);
    hr = IShellItemImageFactory_GetImage(
        factory, sz, SIIGBF_BIGGERSIZEOK | SIIGBF_THUMBNAILONLY, &hbm
    );
    if (FAILED(hr) || !hbm) {
        hr = IShellItemImageFactory_GetImage(
            factory, sz, SIIGBF_BIGGERSIZEOK, &hbm
        );
    }
    IShellItemImageFactory_Release(factory);
    if (FAILED(hr) || !hbm) return;

    BITMAP bm;
    memset(&bm, 0, sizeof(bm));
    if (GetObjectW(hbm, sizeof(bm), &bm) == sizeof(bm) && bm.bmWidth > 0 && bm.bmHeight > 0) {
        uint32_t w = (uint32_t)bm.bmWidth;
        uint32_t h = (uint32_t)bm.bmHeight;
        uint64_t total = (uint64_t)w * (uint64_t)h * 4u;
        if (total <= 16u * 1024u * 1024u) {
            uint8_t *rgba = (uint8_t *)malloc((size_t)total);
            if (rgba) {
                BITMAPINFO bi;
                memset(&bi, 0, sizeof(bi));
                bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bi.bmiHeader.biWidth = (LONG)w;
                bi.bmiHeader.biHeight = -(LONG)h; /* top-down */
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 32;
                bi.bmiHeader.biCompression = BI_RGB;
                HDC hdc = GetDC(NULL);
                int lines = hdc ? GetDIBits(hdc, hbm, 0, h, rgba, &bi, DIB_RGB_COLORS) : 0;
                if (hdc) ReleaseDC(NULL, hdc);
                if (lines > 0) {
                    /* BGRA -> RGBA, force opaque alpha for video poster frames. */
                    uint64_t i = 0;
                    while (i + 3u < total) {
                        uint8_t b = rgba[i];
                        uint8_t g = rgba[i + 1u];
                        uint8_t r = rgba[i + 2u];
                        rgba[i] = r;
                        rgba[i + 1u] = g;
                        rgba[i + 2u] = b;
                        rgba[i + 3u] = 255u;
                        i += 4u;
                    }
                    out_res->width = w;
                    out_res->height = h;
                    out_res->rgba = rgba;
                    out_res->rgba_len = (uint32_t)total;
                    out_res->ok = 1;
                } else {
                    free(rgba);
                }
            }
        }
    }
    DeleteObject(hbm);
}

static DWORD WINAPI wf_vp_worker_thread(LPVOID unused) {
    (void)unused;
    (void)CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (;;) {
        WfVposterReq req;
        memset(&req, 0, sizeof(req));
        EnterCriticalSection(&g_vp_cs);
        while (g_vp_req_count == 0) {
            SleepConditionVariableCS(&g_vp_cv, &g_vp_cs, INFINITE);
        }
        /* Pop LIFO so newly scrolled-in videos are extracted first. */
        g_vp_req_count -= 1;
        req = g_vp_req[g_vp_req_count];
        LeaveCriticalSection(&g_vp_cs);

        WfVposterRes res;
        wf_vp_extract_one(req.path, req.path_len, req.max_edge, &res);
        free(req.path);

        EnterCriticalSection(&g_vp_cs);
        if (g_vp_res_count >= WF_VPOSTER_RES_CAP) {
            /* Drop oldest result to keep queue bounded. */
            WfVposterRes *old = &g_vp_res[g_vp_res_head];
            free(old->path);
            free(old->rgba);
            g_vp_res_head = (g_vp_res_head + 1) % WF_VPOSTER_RES_CAP;
            g_vp_res_count -= 1;
        }
        int tail = (g_vp_res_head + g_vp_res_count) % WF_VPOSTER_RES_CAP;
        g_vp_res[tail] = res;
        g_vp_res_count += 1;
        LeaveCriticalSection(&g_vp_cs);
    }
    return 0;
}

static void wf_vp_ensure_init(void) {
    if (InterlockedCompareExchange(&g_vp_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_vp_cs);
        InitializeConditionVariable(&g_vp_cv);
        for (int i = 0; i < 2; i++) {
            HANDLE th = CreateThread(NULL, 0, wf_vp_worker_thread, NULL, 0, NULL);
            if (th) {
                SetThreadPriority(th, THREAD_PRIORITY_BELOW_NORMAL);
                CloseHandle(th);
            }
        }
        InterlockedExchange(&g_vp_init, 2);
    } else {
        while (InterlockedCompareExchange(&g_vp_init, 2, 2) != 2) {
            Sleep(1);
        }
    }
}

int32_t wf_win_vposter_request(const uint8_t *path, uint64_t path_len, uint32_t max_edge) {
    if (!path || path_len == 0u || path_len > 4096u) return -1;
    wf_vp_ensure_init();
    char *copy = (char *)malloc((size_t)path_len + 1u);
    if (!copy) return -1;
    memcpy(copy, path, (size_t)path_len);
    copy[path_len] = '\0';

    EnterCriticalSection(&g_vp_cs);
    for (int i = 0; i < g_vp_req_count; i++) {
        if (g_vp_req[i].path_len == (uint32_t)path_len &&
            memcmp(g_vp_req[i].path, copy, (size_t)path_len) == 0) {
            LeaveCriticalSection(&g_vp_cs);
            free(copy);
            return 0;
        }
    }
    if (g_vp_req_count >= WF_VPOSTER_REQ_CAP) {
        /* Drop oldest unstarted request (index 0) and shift left. */
        free(g_vp_req[0].path);
        memmove(&g_vp_req[0], &g_vp_req[1], (size_t)(WF_VPOSTER_REQ_CAP - 1) * sizeof(WfVposterReq));
        g_vp_req_count -= 1;
    }
    g_vp_req[g_vp_req_count].path = copy;
    g_vp_req[g_vp_req_count].path_len = (uint32_t)path_len;
    g_vp_req[g_vp_req_count].max_edge = max_edge > 0u ? max_edge : 320u;
    g_vp_req_count += 1;
    WakeConditionVariable(&g_vp_cv);
    LeaveCriticalSection(&g_vp_cs);
    return 1;
}

int32_t wf_win_vposter_poll(uint8_t *out, uint64_t cap) {
    if (!out || cap < 16u) return -1;
    if (InterlockedCompareExchange(&g_vp_init, 2, 2) != 2) return 0;

    EnterCriticalSection(&g_vp_cs);
    if (g_vp_res_count == 0) {
        LeaveCriticalSection(&g_vp_cs);
        return 0;
    }
    WfVposterRes *r = &g_vp_res[g_vp_res_head];
    uint64_t need = 16u + (uint64_t)r->path_len + (uint64_t)(r->ok ? r->rgba_len : 0u);
    if (cap < need) {
        wf_put_u32_le(out, (uint32_t)need);
        LeaveCriticalSection(&g_vp_cs);
        return -2;
    }
    WfVposterRes item = *r;
    memset(r, 0, sizeof(*r));
    g_vp_res_head = (g_vp_res_head + 1) % WF_VPOSTER_RES_CAP;
    g_vp_res_count -= 1;
    LeaveCriticalSection(&g_vp_cs);

    wf_put_u32_le(out, item.path_len);
    wf_put_u32_le(out + 4, item.ok ? item.width : 0u);
    wf_put_u32_le(out + 8, item.ok ? item.height : 0u);
    wf_put_u32_le(out + 12, item.ok ? 1u : 0u);
    if (item.path_len > 0u && item.path) {
        memcpy(out + 16, item.path, item.path_len);
    }
    if (item.ok && item.rgba_len > 0u && item.rgba) {
        memcpy(out + 16 + item.path_len, item.rgba, item.rgba_len);
    }
    free(item.path);
    free(item.rgba);
    return (int32_t)need;
}

/* ------------------------------------------------------------------------- */
/* window subclass registry (shared by tray and drag & drop)                 */
/* ------------------------------------------------------------------------- */

#define WF_SUBCLASS_MAX 8
#define WF_SUBCLASS_TRAY 1
#define WF_SUBCLASS_DROP 2

typedef struct {
    HWND hwnd;
    WNDPROC old_proc;
    int kind;
} WfSubclassEntry;

static WfSubclassEntry g_subclasses[WF_SUBCLASS_MAX];

static WNDPROC wf_subclass_old_proc(HWND hwnd, int kind) {
    for (int i = 0; i < WF_SUBCLASS_MAX; i++) {
        if (g_subclasses[i].hwnd == hwnd && g_subclasses[i].kind == kind) {
            return g_subclasses[i].old_proc;
        }
    }
    return NULL;
}

static int wf_subclass_install(HWND hwnd, int kind, WNDPROC proc) {
    for (int i = 0; i < WF_SUBCLASS_MAX; i++) {
        if (g_subclasses[i].hwnd == hwnd && g_subclasses[i].kind == kind) return 1;
    }
    int slot = -1;
    for (int i = 0; i < WF_SUBCLASS_MAX; i++) {
        if (g_subclasses[i].hwnd == NULL) { slot = i; break; }
    }
    if (slot < 0) return 0;
    SetLastError(0);
    LONG_PTR old = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)proc);
    if (old == 0 && GetLastError() != 0) return 0;
    g_subclasses[slot].hwnd = hwnd;
    g_subclasses[slot].old_proc = (WNDPROC)old;
    g_subclasses[slot].kind = kind;
    return 1;
}

static void wf_subclass_remove(HWND hwnd, int kind, WNDPROC proc) {
    for (int i = 0; i < WF_SUBCLASS_MAX; i++) {
        if (g_subclasses[i].hwnd != hwnd || g_subclasses[i].kind != kind) continue;
        WNDPROC old = g_subclasses[i].old_proc;
        g_subclasses[i].hwnd = NULL;
        g_subclasses[i].old_proc = NULL;
        g_subclasses[i].kind = 0;
        // Any subclass chained on top of the removed one now points to its old proc.
        for (int j = 0; j < WF_SUBCLASS_MAX; j++) {
            if (g_subclasses[j].hwnd == hwnd && g_subclasses[j].old_proc == proc) {
                g_subclasses[j].old_proc = old;
            }
        }
        if (!hwnd || !IsWindow(hwnd)) return;
        if ((WNDPROC)GetWindowLongPtrW(hwnd, GWLP_WNDPROC) == proc) {
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)old);
        }
        return;
    }
}

/* ------------------------------------------------------------------------- */
/* microphone capture via winmm waveIn (16 kHz mono 16-bit PCM)              */
/* ------------------------------------------------------------------------- */

#define WF_MIC_RATE 16000u
#define WF_MIC_CHANNELS 1u
#define WF_MIC_BITS 16u
#define WF_MIC_SLOTS 8
#define WF_MIC_SLOT_BYTES 3200u /* 100 ms per buffer at 32 KB/s */
#define WF_MIC_MAX_BYTES (16u * 1024u * 1024u)

static SRWLOCK g_mic_lock = SRWLOCK_INIT;
static HWAVEIN g_mic_wavein = NULL;
static HANDLE g_mic_event = NULL;
static HANDLE g_mic_thread = NULL;
static WAVEHDR g_mic_hdr[WF_MIC_SLOTS];
static uint8_t *g_mic_slot_data[WF_MIC_SLOTS];
static volatile LONG g_mic_active = 0;
static volatile LONG g_mic_stop = 0;
static volatile LONG g_mic_paused = 0;
static volatile LONG g_mic_level = 0;
static uint8_t *g_mic_pcm = NULL;
static size_t g_mic_len = 0;
static size_t g_mic_cap = 0;

static void wf_mic_append(const uint8_t *data, size_t bytes) {
    if (!data || bytes == 0) return;
    if (g_mic_len >= WF_MIC_MAX_BYTES) return;
    if (bytes > WF_MIC_MAX_BYTES - g_mic_len) bytes = WF_MIC_MAX_BYTES - g_mic_len;
    if (g_mic_len + bytes > g_mic_cap) {
        size_t nc = g_mic_cap ? g_mic_cap : 65536u;
        while (nc < g_mic_len + bytes) nc *= 2u;
        if (nc > WF_MIC_MAX_BYTES) nc = WF_MIC_MAX_BYTES;
        uint8_t *nb = (uint8_t *)realloc(g_mic_pcm, nc);
        if (!nb) return;
        g_mic_pcm = nb;
        g_mic_cap = nc;
    }
    memcpy(g_mic_pcm + g_mic_len, data, bytes);
    g_mic_len += bytes;
}

/* RMS of the latest PCM chunk mapped to 0..100. */
static int32_t wf_mic_rms_level(const uint8_t *data, size_t bytes) {
    size_t samples = bytes / 2u;
    if (!data || samples == 0) return 0;
    double sum = 0.0;
    for (size_t i = 0; i < samples; i++) {
        int16_t s = (int16_t)((uint16_t)data[i * 2u] | ((uint16_t)data[i * 2u + 1u] << 8));
        double v = (double)s / 32768.0;
        sum += v * v;
    }
    double rms = sqrt(sum / (double)samples);
    if (rms < 0.0) rms = 0.0;
    if (rms > 1.0) rms = 1.0;
    int32_t lvl = (int32_t)(rms * 100.0 + 0.5);
    if (lvl < 0) lvl = 0;
    if (lvl > 100) lvl = 100;
    return lvl;
}

static DWORD WINAPI wf_mic_worker(LPVOID unused) {
    (void)unused;
    while (InterlockedCompareExchange(&g_mic_stop, 0, 0) == 0) {
        if (g_mic_event) WaitForSingleObject(g_mic_event, 10);
        AcquireSRWLockExclusive(&g_mic_lock);
        if (g_mic_wavein) {
            for (int i = 0; i < WF_MIC_SLOTS; i++) {
                WAVEHDR *h = &g_mic_hdr[i];
                if (g_mic_slot_data[i] == NULL) continue;
                if ((h->dwFlags & WHDR_DONE) == 0) continue;
                DWORD got = h->dwBytesRecorded;
                if (got > WF_MIC_SLOT_BYTES) got = WF_MIC_SLOT_BYTES;
                if (got > 0) {
                    if (InterlockedCompareExchange(&g_mic_paused, 0, 0) == 0) {
                        wf_mic_append((const uint8_t *)h->lpData, (size_t)got);
                        int32_t lvl = wf_mic_rms_level((const uint8_t *)h->lpData, (size_t)got);
                        InterlockedExchange(&g_mic_level, lvl);
                    } else {
                        InterlockedExchange(&g_mic_level, 0);
                    }
                }
                if (InterlockedCompareExchange(&g_mic_stop, 0, 0) == 0) {
                    waveInUnprepareHeader(g_mic_wavein, h, sizeof(WAVEHDR));
                    memset(h, 0, sizeof(WAVEHDR));
                    h->lpData = (LPSTR)g_mic_slot_data[i];
                    h->dwBufferLength = WF_MIC_SLOT_BYTES;
                    if (waveInPrepareHeader(g_mic_wavein, h, sizeof(WAVEHDR)) != MMSYSERR_NOERROR ||
                        waveInAddBuffer(g_mic_wavein, h, sizeof(WAVEHDR)) != MMSYSERR_NOERROR) {
                        memset(h, 0, sizeof(WAVEHDR));
                    }
                }
            }
        }
        ReleaseSRWLockExclusive(&g_mic_lock);
    }
    return 0;
}

static void wf_mic_teardown(void) {
    InterlockedExchange(&g_mic_stop, 1);
    if (g_mic_thread) {
        WaitForSingleObject(g_mic_thread, 5000);
        CloseHandle(g_mic_thread);
        g_mic_thread = NULL;
    }
    if (g_mic_wavein) {
        waveInReset(g_mic_wavein);
        for (int i = 0; i < WF_MIC_SLOTS; i++) {
            if (g_mic_hdr[i].dwFlags & WHDR_PREPARED) {
                waveInUnprepareHeader(g_mic_wavein, &g_mic_hdr[i], sizeof(WAVEHDR));
            }
            memset(&g_mic_hdr[i], 0, sizeof(WAVEHDR));
        }
        waveInClose(g_mic_wavein);
        g_mic_wavein = NULL;
    }
    for (int i = 0; i < WF_MIC_SLOTS; i++) {
        if (g_mic_slot_data[i]) {
            free(g_mic_slot_data[i]);
            g_mic_slot_data[i] = NULL;
        }
    }
    if (g_mic_event) {
        CloseHandle(g_mic_event);
        g_mic_event = NULL;
    }
    InterlockedExchange(&g_mic_active, 0);
    InterlockedExchange(&g_mic_paused, 0);
    InterlockedExchange(&g_mic_level, 0);
}

/* Stops and closes any running capture, then frees the slot buffers. */
int32_t wf_win_mic_start(void) {
    if (InterlockedCompareExchange(&g_mic_active, 0, 0) != 0) return 0;
    if (g_mic_wavein || g_mic_thread || g_mic_event) wf_mic_teardown();
    AcquireSRWLockExclusive(&g_mic_lock);
    if (g_mic_pcm) {
        free(g_mic_pcm);
        g_mic_pcm = NULL;
    }
    g_mic_len = 0;
    g_mic_cap = 0;
    ReleaseSRWLockExclusive(&g_mic_lock);
    InterlockedExchange(&g_mic_paused, 0);
    InterlockedExchange(&g_mic_level, 0);

    WAVEFORMATEX fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = (WORD)WF_MIC_CHANNELS;
    fmt.nSamplesPerSec = WF_MIC_RATE;
    fmt.wBitsPerSample = (WORD)WF_MIC_BITS;
    fmt.nBlockAlign = (WORD)(WF_MIC_CHANNELS * (WF_MIC_BITS / 8u));
    fmt.nAvgBytesPerSec = WF_MIC_RATE * (DWORD)fmt.nBlockAlign;
    fmt.cbSize = 0;

    g_mic_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!g_mic_event) return 0;
    MMRESULT mr = waveInOpen(&g_mic_wavein, WAVE_MAPPER, &fmt, (DWORD_PTR)g_mic_event, 0, CALLBACK_EVENT);
    if (mr != MMSYSERR_NOERROR) {
        g_mic_wavein = NULL;
        CloseHandle(g_mic_event);
        g_mic_event = NULL;
        return 0;
    }
    memset(g_mic_hdr, 0, sizeof(g_mic_hdr));
    int ok = 1;
    for (int i = 0; i < WF_MIC_SLOTS; i++) {
        g_mic_slot_data[i] = (uint8_t *)malloc(WF_MIC_SLOT_BYTES);
        if (!g_mic_slot_data[i]) { ok = 0; break; }
        g_mic_hdr[i].lpData = (LPSTR)g_mic_slot_data[i];
        g_mic_hdr[i].dwBufferLength = WF_MIC_SLOT_BYTES;
        if (waveInPrepareHeader(g_mic_wavein, &g_mic_hdr[i], sizeof(WAVEHDR)) != MMSYSERR_NOERROR) { ok = 0; break; }
        if (waveInAddBuffer(g_mic_wavein, &g_mic_hdr[i], sizeof(WAVEHDR)) != MMSYSERR_NOERROR) { ok = 0; break; }
    }
    if (!ok) {
        wf_mic_teardown();
        return 0;
    }
    InterlockedExchange(&g_mic_stop, 0);
    g_mic_thread = CreateThread(NULL, 0, wf_mic_worker, NULL, 0, NULL);
    if (!g_mic_thread) {
        wf_mic_teardown();
        return 0;
    }
    mr = waveInStart(g_mic_wavein);
    if (mr != MMSYSERR_NOERROR) {
        wf_mic_teardown();
        return 0;
    }
    InterlockedExchange(&g_mic_active, 1);
    return 1;
}

int32_t wf_win_mic_level(void) {
    if (InterlockedCompareExchange(&g_mic_active, 0, 0) == 0) return 0;
    if (InterlockedCompareExchange(&g_mic_paused, 0, 0) != 0) return 0;
    LONG lvl = InterlockedCompareExchange(&g_mic_level, 0, 0);
    if (lvl < 0) lvl = 0;
    if (lvl > 100) lvl = 100;
    return (int32_t)lvl;
}

/* Pauses capture: stops the device and skips any queued buffers so level is 0
   and no samples are appended while paused. */
int32_t wf_win_mic_pause(void) {
    if (InterlockedCompareExchange(&g_mic_active, 0, 0) == 0) return 0;
    if (InterlockedCompareExchange(&g_mic_paused, 0, 0) != 0) return 1;
    AcquireSRWLockExclusive(&g_mic_lock);
    if (!g_mic_wavein) {
        ReleaseSRWLockExclusive(&g_mic_lock);
        return 0;
    }
    InterlockedExchange(&g_mic_paused, 1);
    InterlockedExchange(&g_mic_level, 0);
    MMRESULT mr = waveInStop(g_mic_wavein);
    ReleaseSRWLockExclusive(&g_mic_lock);
    if (mr != MMSYSERR_NOERROR) {
        InterlockedExchange(&g_mic_paused, 0);
        return 0;
    }
    return 1;
}

int32_t wf_win_mic_resume(void) {
    if (InterlockedCompareExchange(&g_mic_active, 0, 0) == 0) return 0;
    if (InterlockedCompareExchange(&g_mic_paused, 0, 0) == 0) return 0;
    AcquireSRWLockExclusive(&g_mic_lock);
    if (!g_mic_wavein) {
        ReleaseSRWLockExclusive(&g_mic_lock);
        return 0;
    }
    MMRESULT mr = waveInStart(g_mic_wavein);
    if (mr == MMSYSERR_NOERROR) InterlockedExchange(&g_mic_paused, 0);
    ReleaseSRWLockExclusive(&g_mic_lock);
    return mr == MMSYSERR_NOERROR ? 1 : 0;
}

static void wf_put_u16_le(uint8_t *out, uint16_t v) {
    out[0] = (uint8_t)(v & 0xffu);
    out[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wf_make_wav_header(uint8_t *h, uint32_t rate, uint16_t channels, uint16_t bits, uint32_t data_bytes) {
    uint16_t block_align = (uint16_t)(channels * (uint16_t)(bits / 8u));
    uint32_t byte_rate = rate * (uint32_t)block_align;
    memcpy(h, "RIFF", 4);
    wf_put_u32_le(h + 4, 36u + data_bytes);
    memcpy(h + 8, "WAVE", 4);
    memcpy(h + 12, "fmt ", 4);
    wf_put_u32_le(h + 16, 16u);
    wf_put_u16_le(h + 20, 1u); /* WAVE_FORMAT_PCM */
    wf_put_u16_le(h + 22, channels);
    wf_put_u32_le(h + 24, rate);
    wf_put_u32_le(h + 28, byte_rate);
    wf_put_u16_le(h + 32, block_align);
    wf_put_u16_le(h + 34, bits);
    memcpy(h + 36, "data", 4);
    wf_put_u32_le(h + 40, data_bytes);
}

static int wf_mic_write_wav(const wchar_t *path, const uint8_t *pcm, size_t pcm_len) {
    if (pcm_len > 0xFFFFFFF0u) pcm_len = 0xFFFFFFF0u;
    if (pcm_len & 1u) pcm_len -= 1u;
    uint8_t header[44];
    wf_make_wav_header(header, WF_MIC_RATE, WF_MIC_CHANNELS, WF_MIC_BITS, (uint32_t)pcm_len);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int ok = 1;
    const uint8_t *parts[2];
    size_t lens[2];
    parts[0] = header;
    lens[0] = 44u;
    parts[1] = pcm;
    lens[1] = pcm_len;
    for (int p = 0; p < 2 && ok; p++) {
        size_t off = 0;
        while (off < lens[p]) {
            DWORD chunk = (DWORD)((lens[p] - off) > 0x100000u ? 0x100000u : (lens[p] - off));
            DWORD wrote = 0;
            if (!WriteFile(h, parts[p] + off, chunk, &wrote, NULL) || wrote == 0) { ok = 0; break; }
            off += (size_t)wrote;
        }
    }
    CloseHandle(h);
    if (!ok) DeleteFileW(path);
    return ok;
}

/* Stops the capture and writes a 44-byte RIFF/WAVE header plus PCM.
   An empty path cancels and discards the recording. */
int32_t wf_win_mic_stop_wav(const uint8_t *path, uint64_t len) {
    wf_mic_teardown();
    uint8_t *pcm = NULL;
    size_t pcm_len = 0;
    AcquireSRWLockExclusive(&g_mic_lock);
    pcm = g_mic_pcm;
    pcm_len = g_mic_len;
    g_mic_pcm = NULL;
    g_mic_len = 0;
    g_mic_cap = 0;
    ReleaseSRWLockExclusive(&g_mic_lock);
    if (!path || len == 0) {
        free(pcm);
        return 1;
    }
    wchar_t *wpath = wf_w_from_utf8(path, len);
    if (!wpath) {
        free(pcm);
        return 0;
    }
    int ok = wf_mic_write_wav(wpath, pcm, pcm_len);
    free(wpath);
    free(pcm);
    return ok ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* system tray icon via Shell_NotifyIconW                                    */
/* ------------------------------------------------------------------------- */

/* Tray constants and shared state live above the notification section. */
static SRWLOCK g_systray_lock = SRWLOCK_INIT;
static int32_t g_systray_queue[WF_SYSTRAY_QUEUE_CAP];
static int g_systray_q_head = 0;
static int g_systray_q_count = 0;

static void wf_systray_enqueue(int32_t action) {
    AcquireSRWLockExclusive(&g_systray_lock);
    if (g_systray_q_count < WF_SYSTRAY_QUEUE_CAP) {
        int idx = (g_systray_q_head + g_systray_q_count) % WF_SYSTRAY_QUEUE_CAP;
        g_systray_queue[idx] = action;
        g_systray_q_count++;
    }
    ReleaseSRWLockExclusive(&g_systray_lock);
}

static LRESULT CALLBACK wf_systray_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WF_SYSTRAY_CALLBACK && hwnd == g_systray_hwnd && (UINT)wp == WF_SYSTRAY_ICON_ID) {
        UINT ev = (UINT)lp;
        if (ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK) {
            wf_systray_enqueue(1);
        } else if (ev == NIN_BALLOONUSERCLICK) {
            wf_systray_enqueue(1);
        } else if (ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU) {
            HMENU menu = CreatePopupMenu();
            if (menu) {
                AppendMenuW(menu, MF_STRING, 1u, g_systray_open_label);
                AppendMenuW(menu, MF_STRING, 2u, g_systray_quit_label);
                POINT pt;
                GetCursorPos(&pt);
                SetForegroundWindow(hwnd);
                int cmd = (int)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                                              pt.x, pt.y, 0, hwnd, NULL);
                PostMessageW(hwnd, WM_NULL, 0, 0);
                DestroyMenu(menu);
                if (cmd == 1) wf_systray_enqueue(1);
                else if (cmd == 2) wf_systray_enqueue(2);
            }
        }
        return 0;
    }
    if (msg == WM_CLOSE && hwnd == g_systray_hwnd && g_systray_close_to_tray && !g_systray_quitting) {
        ShowWindow(hwnd, SW_HIDE);
        return 0;
    }
    WNDPROC old = wf_subclass_old_proc(hwnd, WF_SUBCLASS_TRAY);
    if (old) return CallWindowProcW(old, hwnd, msg, wp, lp);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int32_t wf_win_tray_init(int64_t hwnd_val, const uint8_t *tooltip, uint64_t len) {
    HWND hwnd = (HWND)(intptr_t)hwnd_val;
    if (!hwnd || !IsWindow(hwnd)) return 0;
    if (g_systray_icon_added && g_systray_hwnd != hwnd) return 0;
    wchar_t *wt = (tooltip && len) ? wf_w_from_utf8(tooltip, len) : NULL;
    NOTIFYICONDATAW nid;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = WF_SYSTRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WF_SYSTRAY_CALLBACK;
    nid.hIcon = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    lstrcpynW(nid.szTip, (wt && wt[0]) ? wt : L"Whatfast", (int)(sizeof(nid.szTip) / sizeof(wchar_t)));
    free(wt);
    if (g_systray_icon_added) {
        return Shell_NotifyIconW(NIM_MODIFY, &nid) ? 1 : 0;
    }
    if (!wf_subclass_install(hwnd, WF_SUBCLASS_TRAY, wf_systray_wndproc)) return 0;
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
        wf_subclass_remove(hwnd, WF_SUBCLASS_TRAY, wf_systray_wndproc);
        return 0;
    }
    g_systray_hwnd = hwnd;
    g_systray_icon_added = 1;
    wf_notify_cleanup_temp();
    return 1;
}

/* Updates the tooltip. A positive unread count is appended as " (N)". */
int32_t wf_win_tray_update(const uint8_t *tooltip, uint64_t len, int32_t unread) {
    if (!g_systray_icon_added || !g_systray_hwnd) return 0;
    wchar_t *wt = (tooltip && len) ? wf_w_from_utf8(tooltip, len) : NULL;
    NOTIFYICONDATAW nid;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_systray_hwnd;
    nid.uID = WF_SYSTRAY_ICON_ID;
    nid.uFlags = NIF_TIP;
    wchar_t suffix[24];
    suffix[0] = 0;
    if (unread > 0) wsprintfW(suffix, L" (%d)", (int)unread);
    size_t suf_len = wcslen(suffix);
    size_t base_cap = (sizeof(nid.szTip) / sizeof(wchar_t)) - suf_len;
    lstrcpynW(nid.szTip, (wt && wt[0]) ? wt : L"Whatfast", (int)base_cap);
    free(wt);
    if (suf_len > 0) lstrcatW(nid.szTip, suffix);
    return Shell_NotifyIconW(NIM_MODIFY, &nid) ? 1 : 0;
}

/* When enabled, WM_CLOSE hides the main window instead of exiting. */
int32_t wf_win_tray_set_close_to_tray(int32_t enabled) {
    g_systray_close_to_tray = enabled ? 1 : 0;
    return 1;
}

/* Sets the context-menu labels; empty labels restore the English defaults. */
int32_t wf_win_tray_set_labels(const uint8_t *open_label, uint64_t olen,
                               const uint8_t *quit_label, uint64_t qlen) {
    wchar_t *wo = (open_label && olen) ? wf_w_from_utf8(open_label, olen) : NULL;
    if (wo && wo[0]) lstrcpynW(g_systray_open_label, wo, (int)(sizeof(g_systray_open_label) / sizeof(wchar_t)));
    else lstrcpynW(g_systray_open_label, L"Open Whatfast", (int)(sizeof(g_systray_open_label) / sizeof(wchar_t)));
    free(wo);
    wchar_t *wq = (quit_label && qlen) ? wf_w_from_utf8(quit_label, qlen) : NULL;
    if (wq && wq[0]) lstrcpynW(g_systray_quit_label, wq, (int)(sizeof(g_systray_quit_label) / sizeof(wchar_t)));
    else lstrcpynW(g_systray_quit_label, L"Quit", (int)(sizeof(g_systray_quit_label) / sizeof(wchar_t)));
    free(wq);
    return 1;
}

/* Shows and focuses the main window directly on g_systray_hwnd. */
int32_t wf_win_tray_show_main(void) {
    if (!g_systray_hwnd || !IsWindow(g_systray_hwnd)) return 0;
    ShowWindow(g_systray_hwnd, SW_RESTORE);
    ShowWindow(g_systray_hwnd, SW_SHOW);
    SetForegroundWindow(g_systray_hwnd);
    return 1;
}

/* Allows WM_CLOSE to reach the real close path when quitting. */
int32_t wf_win_tray_set_quitting(int32_t quitting) {
    g_systray_quitting = quitting ? 1 : 0;
    return 1;
}

/* Pops one queued tray action: 0 none, 1 show/focus, 2 quit. */
int32_t wf_win_tray_poll(void) {
    int32_t action = 0;
    AcquireSRWLockExclusive(&g_systray_lock);
    if (g_systray_q_count > 0) {
        action = g_systray_queue[g_systray_q_head];
        g_systray_q_head = (g_systray_q_head + 1) % WF_SYSTRAY_QUEUE_CAP;
        g_systray_q_count--;
    }
    ReleaseSRWLockExclusive(&g_systray_lock);
    return action;
}

int32_t wf_win_tray_remove(void) {
    int ok = 0;
    if (g_systray_icon_added && g_systray_hwnd) {
        NOTIFYICONDATAW nid;
        memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid);
        nid.hWnd = g_systray_hwnd;
        nid.uID = WF_SYSTRAY_ICON_ID;
        ok = Shell_NotifyIconW(NIM_DELETE, &nid) ? 1 : 0;
        wf_subclass_remove(g_systray_hwnd, WF_SUBCLASS_TRAY, wf_systray_wndproc);
    }
    g_systray_icon_added = 0;
    g_systray_hwnd = NULL;
    AcquireSRWLockExclusive(&g_systray_lock);
    g_systray_q_head = 0;
    g_systray_q_count = 0;
    ReleaseSRWLockExclusive(&g_systray_lock);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* file drag & drop via DragAcceptFiles + subclassed WM_DROPFILES            */
/* ------------------------------------------------------------------------- */

#define WF_DROP_QUEUE_CAP 128

static HWND g_drop_hwnd = NULL;
static SRWLOCK g_drop_lock = SRWLOCK_INIT;
static char *g_drop_paths[WF_DROP_QUEUE_CAP];
static int g_drop_head = 0;
static int g_drop_count = 0;

static void wf_drop_enqueue(const char *path) {
    size_t n = strlen(path);
    if (n == 0) return;
    char *copy = (char *)malloc(n + 1u);
    if (!copy) return;
    memcpy(copy, path, n + 1u);
    AcquireSRWLockExclusive(&g_drop_lock);
    if (g_drop_count >= WF_DROP_QUEUE_CAP) {
        char *old = g_drop_paths[g_drop_head];
        g_drop_paths[g_drop_head] = NULL;
        g_drop_head = (g_drop_head + 1) % WF_DROP_QUEUE_CAP;
        g_drop_count--;
        free(old);
    }
    int idx = (g_drop_head + g_drop_count) % WF_DROP_QUEUE_CAP;
    g_drop_paths[idx] = copy;
    g_drop_count++;
    ReleaseSRWLockExclusive(&g_drop_lock);
}

static void wf_drop_handle_hdrop(HDROP drop) {
    UINT count = DragQueryFileW(drop, 0xFFFFFFFFu, NULL, 0);
    for (UINT i = 0; i < count; i++) {
        UINT len = DragQueryFileW(drop, i, NULL, 0);
        if (len == 0) continue;
        wchar_t *wbuf = (wchar_t *)malloc(((size_t)len + 1u) * sizeof(wchar_t));
        if (!wbuf) continue;
        UINT got = DragQueryFileW(drop, i, wbuf, len + 1u);
        if (got > 0) {
            wbuf[got] = 0;
            int need = WideCharToMultiByte(CP_UTF8, 0, wbuf, (int)got, NULL, 0, NULL, NULL);
            if (need > 0) {
                char *ubuf = (char *)malloc((size_t)need + 1u);
                if (ubuf) {
                    WideCharToMultiByte(CP_UTF8, 0, wbuf, (int)got, ubuf, need, NULL, NULL);
                    ubuf[need] = 0;
                    wf_drop_enqueue(ubuf);
                    free(ubuf);
                }
            }
        }
        free(wbuf);
    }
    DragFinish(drop);
}

static LRESULT CALLBACK wf_drop_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DROPFILES && hwnd == g_drop_hwnd) {
        wf_drop_handle_hdrop((HDROP)wp);
        return 0;
    }
    WNDPROC old = wf_subclass_old_proc(hwnd, WF_SUBCLASS_DROP);
    if (old) return CallWindowProcW(old, hwnd, msg, wp, lp);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int32_t wf_win_drop_enable(int64_t hwnd_val) {
    HWND hwnd = (HWND)(intptr_t)hwnd_val;
    if (!hwnd || !IsWindow(hwnd)) return 0;
    if (g_drop_hwnd && g_drop_hwnd != hwnd) return 0;
    if (!wf_subclass_install(hwnd, WF_SUBCLASS_DROP, wf_drop_wndproc)) return 0;
    DragAcceptFiles(hwnd, TRUE);
    g_drop_hwnd = hwnd;
    return 1;
}

/* Pops one dropped path as UTF-8: 0 empty, >0 length, -2 buffer too small. */
int32_t wf_win_drop_poll(uint8_t *out, uint64_t cap) {
    char *item = NULL;
    int32_t rc = 0;
    AcquireSRWLockExclusive(&g_drop_lock);
    if (g_drop_count > 0) {
        char *front = g_drop_paths[g_drop_head];
        if (front) {
            size_t n = strlen(front);
            if ((uint64_t)n > cap) {
                rc = -2;
            } else {
                if (out && n > 0) memcpy(out, front, n);
                rc = (int32_t)n;
                g_drop_paths[g_drop_head] = NULL;
                g_drop_head = (g_drop_head + 1) % WF_DROP_QUEUE_CAP;
                g_drop_count--;
                item = front;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_drop_lock);
    free(item);
    return rc;
}

#else /* !_WIN32 */

/* Safe stubs so non-Windows hosts type-check and link the package. */
uint32_t wf_win_current_pid(void) { return 0; }
int32_t wf_win_proc_spawn(const uint8_t *e, uint64_t el, const uint8_t *a, uint64_t al, const uint8_t *c, uint64_t cl) { (void)e;(void)el;(void)a;(void)al;(void)c;(void)cl; return -1; }
int32_t wf_win_proc_write(int32_t id, const uint8_t *b, uint64_t l) { (void)id;(void)b;(void)l; return -2; }
int32_t wf_win_proc_read(int32_t id, uint8_t *o, uint64_t c) { (void)id;(void)o;(void)c; return -1; }
int32_t wf_win_proc_read_err(int32_t id, uint8_t *o, uint64_t c) { (void)id;(void)o;(void)c; return -1; }
int32_t wf_win_proc_alive(int32_t id) { (void)id; return 0; }
int32_t wf_win_proc_exit_code(int32_t id) { (void)id; return -1; }
int32_t wf_win_proc_kill(int32_t id) { (void)id; return 0; }
int32_t wf_win_proc_close(int32_t id) { (void)id; return 0; }
int32_t wf_win_pipe_connect(const uint8_t *n, uint64_t l, int32_t t) { (void)n;(void)l;(void)t; return -1; }
int32_t wf_win_pipe_server_open(const uint8_t *n, uint64_t l) { (void)n;(void)l; return -1; }
int32_t wf_win_pipe_server_accept(int32_t id) { (void)id; return 0; }
int32_t wf_win_pipe_server_read(int32_t id, uint8_t *o, uint64_t c) { (void)id;(void)o;(void)c; return -1; }
int32_t wf_win_pipe_server_write(int32_t id, const uint8_t *b, uint64_t l) { (void)id;(void)b;(void)l; return -1; }
int32_t wf_win_pipe_server_close(int32_t id) { (void)id; return 0; }
int32_t wf_win_pipe_server_listener_close(int32_t id) { (void)id; return 0; }
int32_t wf_win_pipe_read(int32_t id, uint8_t *o, uint64_t c) { (void)id;(void)o;(void)c; return -1; }
int32_t wf_win_pipe_write(int32_t id, const uint8_t *b, uint64_t l) { (void)id;(void)b;(void)l; return -1; }
int32_t wf_win_pipe_close(int32_t id) { (void)id; return 0; }
int32_t wf_win_kill_stray_backends(void) { return 0; }
int32_t wf_win_instance_lock(const uint8_t *p, uint64_t l) { (void)p;(void)l; return -1; }
int32_t wf_win_instance_release(const uint8_t *p, uint64_t l) { (void)p;(void)l; return 0; }
int32_t wf_win_instance_is_running(const uint8_t *p, uint64_t l) { (void)p;(void)l; return 0; }
int32_t wf_win_show_running_instance(const uint8_t *p, uint64_t l) { (void)p;(void)l; return 0; }
int32_t wf_win_clipboard_set_text(const uint8_t *t, uint64_t l) { (void)t;(void)l; return 0; }
int32_t wf_win_clipboard_get_text(uint8_t *o, uint64_t c) { (void)o;(void)c; return -1; }
int32_t wf_win_clipboard_has_image(void) { return 0; }
int32_t wf_win_clipboard_save_png(const uint8_t *p, uint64_t l) { (void)p;(void)l; return -1; }
int32_t wf_win_clipboard_set_dib(const uint8_t *b, uint64_t l, int32_t w, int32_t h) { (void)b;(void)l;(void)w;(void)h; return 0; }
int32_t wf_win_open_file_dialog(const uint8_t *t, uint64_t tl, const uint8_t *f, uint64_t fl, uint8_t *o, uint64_t c) { (void)t;(void)tl;(void)f;(void)fl;(void)o;(void)c; return 0; }
int32_t wf_win_open_files_dialog(const uint8_t *t, uint64_t tl, const uint8_t *f, uint64_t fl, uint8_t *o, uint64_t c) { (void)t;(void)tl;(void)f;(void)fl;(void)o;(void)c; return 0; }
int32_t wf_win_save_file_dialog(const uint8_t *t, uint64_t tl, const uint8_t *n, uint64_t nl, const uint8_t *f, uint64_t fl, uint8_t *o, uint64_t c) { (void)t;(void)tl;(void)n;(void)nl;(void)f;(void)fl;(void)o;(void)c; return 0; }
int32_t wf_win_open_url(const uint8_t *u, uint64_t l) { (void)u;(void)l; return 0; }
int32_t wf_win_reveal_file(const uint8_t *p, uint64_t l) { (void)p;(void)l; return 0; }
int32_t wf_win_notify_balloon(const uint8_t *t, uint64_t tl, const uint8_t *b, uint64_t bl) { (void)t;(void)tl;(void)b;(void)bl; return 0; }
int32_t wf_win_local_utc_offset_min(int64_t ms) { (void)ms; return 0; }
int32_t wf_win_window_flash(void) { return 0; }
int32_t wf_win_middle_mouse_state(uint8_t *o, uint64_t c) { (void)o;(void)c; return 0; }
int32_t wf_win_http_get(const uint8_t *u, uint64_t ul, uint8_t *o, uint64_t c) { (void)u;(void)ul;(void)o;(void)c; return -1; }
int32_t wf_win_http_to_file(const uint8_t *u, uint64_t ul, const uint8_t *p, uint64_t pl, int64_t m) { (void)u;(void)ul;(void)p;(void)pl;(void)m; return -1; }
int32_t wf_win_http_last_error(uint8_t *o, uint64_t c) { (void)o;(void)c; return 0; }
int32_t wf_win_play_sound(const uint8_t *p, uint64_t l, int32_t m) { (void)p;(void)l;(void)m; return 0; }
int32_t wf_win_audio_out_open(uint32_t rate, uint32_t channels) { (void)rate;(void)channels; return -1; }
int32_t wf_win_audio_out_write(const uint8_t *p, uint64_t l) { (void)p;(void)l; return -1; }
int32_t wf_win_audio_out_pending(void) { return 0; }
int32_t wf_win_audio_out_flush(void) { return 0; }
int32_t wf_win_audio_out_close(void) { return 0; }
int32_t wf_win_register_scheme(const uint8_t *e, uint64_t l) { (void)e;(void)l; return 0; }
int32_t wf_win_decode_image_file_rgba(const uint8_t *p, uint64_t pl, uint32_t m, uint8_t *o, uint64_t c) { (void)p;(void)pl;(void)m;(void)o;(void)c; return -1; }
int32_t wf_win_decode_image_mem_rgba(const uint8_t *b, uint64_t bl, uint32_t m, uint8_t *o, uint64_t c) { (void)b;(void)bl;(void)m;(void)o;(void)c; return -1; }
int32_t wf_win_vposter_request(const uint8_t *p, uint64_t pl, uint32_t m) { (void)p;(void)pl;(void)m; return 0; }
int32_t wf_win_vposter_poll(uint8_t *o, uint64_t c) { (void)o;(void)c; return 0; }

int32_t wf_win_mic_start(void) { return 0; }
int32_t wf_win_mic_level(void) { return 0; }
int32_t wf_win_mic_pause(void) { return 0; }
int32_t wf_win_mic_resume(void) { return 0; }
int32_t wf_win_mic_stop_wav(const uint8_t *p, uint64_t l) { (void)p;(void)l; return 0; }
int32_t wf_win_set_autostart(int32_t e, const uint8_t *p, uint64_t l) { (void)e;(void)p;(void)l; return 0; }
int32_t wf_win_pick_folder_dialog(const uint8_t *t, uint64_t tl, uint8_t *o, uint64_t c) { (void)t;(void)tl;(void)o;(void)c; return 0; }
int32_t wf_win_tray_init(int64_t h, const uint8_t *t, uint64_t l) { (void)h;(void)t;(void)l; return 0; }
int32_t wf_win_tray_update(const uint8_t *t, uint64_t l, int32_t u) { (void)t;(void)l;(void)u; return 0; }
int32_t wf_win_tray_poll(void) { return 0; }
int32_t wf_win_tray_remove(void) { return 0; }
int32_t wf_win_tray_set_close_to_tray(int32_t e) { (void)e; return 0; }
int32_t wf_win_tray_set_labels(const uint8_t *o, uint64_t ol, const uint8_t *q, uint64_t ql) { (void)o;(void)ol;(void)q;(void)ql; return 0; }
int32_t wf_win_tray_show_main(void) { return 0; }
int32_t wf_win_tray_set_quitting(int32_t q) { (void)q; return 0; }
int32_t wf_win_drop_enable(int64_t h) { (void)h; return 0; }
int32_t wf_win_drop_poll(uint8_t *o, uint64_t c) { (void)o;(void)c; return 0; }

#endif
