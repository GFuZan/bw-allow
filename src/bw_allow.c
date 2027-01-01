/*
 * bw-allow：在系统 bw_white_box 链里绕过 UID 白名单拒绝（全 UID 放行）
 *
 * 只动 bw_white_box 链：在该链第一条 REJECT 之前插入
 *     -i <apn 当前接口> -j RETURN
 *     -o <apn 当前接口> -j RETURN
 * 不修改 bw_OUTPUT / bw_FORWARD / bw_penalty_box 等其它链。
 *
 * 接口名动态跟踪：默认按 net.lte.<APN>.ifname 解析当前接口（接口名由系统分配，
 * 重启/重拨后可能变化）；接口改名会自动清理旧规则、给新接口补规则。
 *
 * 守护模式（daemon）事件驱动，不轮询：
 *   1) NETLINK_ROUTE 多播事件（link / IPv4 addr / IPv4 route 变化）；
 *   2) inotify 监听 xtables 锁文件（系统 netd 等每次调用 iptables 都会打开它），
 *      链被重建/规则被刷掉时立即触发对账；
 *   3) 可选 RECHECK_SEC>0 时增加慢速兜底检查（默认 0 = 关闭，纯事件驱动）。
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <poll.h>
#include <sys/inotify.h>
#include <sys/timerfd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/system_properties.h>

#define CHAIN       "bw_white_box"
#define IFNAME_MAX  16
#define BUF_SPEC    65536

typedef struct {
    char apn[32];
    char fixed_iface[IFNAME_MAX];
    char state_file[512];
    char iptables[512];
    char log[512];
    int  dry;
    int  recheck_sec;   /* 0 = 关闭兜底轮询（默认，纯事件驱动） */
    int  debounce_ms;   /* 事件合并窗口 */
} cfg_t;

static cfg_t C = {
    .apn = "apn2",
    .fixed_iface = "",
    .state_file = "/data/local/tmp/bw-allow.state",
    .iptables = "/system/bin/iptables",
    .log = "/data/local/tmp/bw-allow.log",
    .dry = 0,
    .recheck_sec = 0,
    .debounce_ms = 100,
};

static int g_cleaned_total;
static volatile sig_atomic_t g_stop;

static char *trim(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1]))
        *--e = 0;
    return s;
}

static void logmsg(const char *fmt, ...)
{
    if (!C.log[0])
        return;
    char line[1024];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    int n = snprintf(line, sizeof(line), "%04d-%02d-%02d %02d:%02d:%02d ",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec);
    if (n < 0)
        n = 0;
    if ((size_t)n >= sizeof(line))
        n = (int)sizeof(line) - 1;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
    va_end(ap);

    FILE *fp = fopen(C.log, "a");
    if (!fp)
        return;
    fputs(line, fp);
    fputc('\n', fp);
    fclose(fp);
}

static void load_conf(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (!fp)
        return;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char *h = strchr(line, '#');
        if (h)
            *h = 0;
        char *t = trim(line);
        if (!*t)
            continue;
        char *eq = strchr(t, '=');
        if (!eq)
            continue;
        *eq = 0;
        char *k = trim(t);
        char *v = trim(eq + 1);
        if (!strcmp(k, "APN")) {
            snprintf(C.apn, sizeof(C.apn), "%s", v);
        } else if (!strcmp(k, "IFACE")) {
            snprintf(C.fixed_iface, sizeof(C.fixed_iface), "%s", v);
        } else if (!strcmp(k, "STATE_FILE")) {
            snprintf(C.state_file, sizeof(C.state_file), "%s", v);
        } else if (!strcmp(k, "IPTABLES_BIN")) {
            snprintf(C.iptables, sizeof(C.iptables), "%s", v);
        } else if (!strcmp(k, "LOG")) {
            snprintf(C.log, sizeof(C.log), "%s", v);
        } else if (!strcmp(k, "DRY")) {
            C.dry = atoi(v);
        } else if (!strcmp(k, "RECHECK_SEC")) {
            int n = atoi(v);
            if (n >= 0 && n <= 3600)
                C.recheck_sec = n;
        } else if (!strcmp(k, "DEBOUNCE_MS")) {
            int n = atoi(v);
            if (n >= 0 && n <= 5000)
                C.debounce_ms = n;
        }
    }
    fclose(fp);
}

/* ---------------- 子进程执行 ---------------- */

static int run_argv(const char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            if (fd > STDERR_FILENO)
                close(fd);
        }
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int run_capture(const char *const argv[], char *out, size_t cap)
{
    if (cap == 0)
        return -1;
    out[0] = 0;
    int pfd[2];
    if (pipe(pfd) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        int nul = open("/dev/null", O_WRONLY);
        if (nul >= 0)
            dup2(nul, STDERR_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        if (nul > STDERR_FILENO)
            close(nul);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(pfd[1]);
    size_t used = 0;
    char buf[4096];
    for (;;) {
        ssize_t r = read(pfd[0], buf, sizeof(buf));
        if (r > 0) {
            size_t take = (size_t)r;
            if (used + 1 < cap) {
                if (take > cap - 1 - used)
                    take = cap - 1 - used;
                memcpy(out + used, buf, take);
                used += take;
                out[used] = 0;
            }
        } else if (r == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    close(pfd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* ---------------- iptables / 链操作 ---------------- */

static int chain_spec(char *out, size_t n)
{
    const char *a[] = { C.iptables, "-w", "-t", "filter", "-S", CHAIN, NULL };
    return run_capture(a, out, n);
}

/* 取第一条 REJECT 规则的行号；没有返回 0，失败返回 -1 */
static int reject_lineno(void)
{
    char *buf = malloc(BUF_SPEC);
    if (!buf)
        return -1;
    const char *a[] = { C.iptables, "-w", "-t", "filter", "-L", CHAIN,
                        "-n", "--line-numbers", NULL };
    int rc = run_capture(a, buf, BUF_SPEC);
    int num = 0;
    if (rc == 0) {
        char *line = buf;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl)
                *nl = 0;
            int n = 0;
            if (sscanf(line, "%d", &n) == 1 && strstr(line, "REJECT")) {
                num = n;
                break;
            }
            line = nl ? nl + 1 : NULL;
        }
    }
    free(buf);
    return rc == 0 ? num : -1;
}

/*
 * 返回：0 已就绪（或 DRY 已记计划）；1 本次补了规则；2 链不存在；3 写入失败
 */
static int apply_iface(const char *ifc)
{
    if (!ifc || !*ifc)
        return 2;

    char *spec = malloc(BUF_SPEC);
    if (!spec)
        return 3;
    int rc = chain_spec(spec, BUF_SPEC);
    if (rc != 0) {
        free(spec);
        return 2;
    }

    char pat_i[160], pat_o[160];
    snprintf(pat_i, sizeof(pat_i), "-A %s -i %s -j RETURN", CHAIN, ifc);
    snprintf(pat_o, sizeof(pat_o), "-A %s -o %s -j RETURN", CHAIN, ifc);
    int need_i = strstr(spec, pat_i) == NULL;
    int need_o = strstr(spec, pat_o) == NULL;
    free(spec);

    if (!need_i && !need_o)
        return 0;

    int rno = reject_lineno();
    if (rno <= 0)
        return 0;   /* 没有 REJECT（系统版本不同/已被改过），无需绕过 */

    if (C.dry) {
        if (need_i)
            logmsg("[dry] would insert -i %s -j RETURN before %s rule %d", ifc, CHAIN, rno);
        if (need_o)
            logmsg("[dry] would insert -o %s -j RETURN before %s rule %d", ifc, CHAIN, rno);
        return 0;
    }

    char sn[16];
    snprintf(sn, sizeof(sn), "%d", rno);
    int ok = 0;
    if (need_i) {
        const char *a[] = { C.iptables, "-w", "-t", "filter", "-I", CHAIN, sn,
                            "-i", ifc, "-j", "RETURN", NULL };
        if (run_argv(a) == 0) {
            logmsg("已插入 -i %s -j RETURN 到 %s 第 %d 条前", ifc, CHAIN, rno);
            ok = 1;
        } else {
            logmsg("WARN: 插入 -i %s -j RETURN 失败", ifc);
            ok = 3;
        }
    }
    if (need_o) {
        /* 再插到同位置：最终两条都在 REJECT 之前 */
        const char *a[] = { C.iptables, "-w", "-t", "filter", "-I", CHAIN, sn,
                            "-o", ifc, "-j", "RETURN", NULL };
        if (run_argv(a) == 0) {
            logmsg("已插入 -o %s -j RETURN 到 %s 第 %d 条前", ifc, CHAIN, rno);
            if (ok == 0)
                ok = 1;
        } else {
            logmsg("WARN: 插入 -o %s -j RETURN 失败", ifc);
            ok = 3;
        }
    }
    return ok;
}

/* 删除指定接口的放行规则；返回删除条数 */
static int clean_iface(const char *ifc)
{
    if (!ifc || !*ifc)
        return 0;
    int total = 0;
    const char *dirs[2] = { "-i", "-o" };
    for (int d = 0; d < 2; d++) {
        int n = 0;
        while (n < 5) {
            const char *a[] = { C.iptables, "-w", "-t", "filter", "-D", CHAIN,
                                dirs[d], ifc, "-j", "RETURN", NULL };
            if (run_argv(a) != 0)
                break;
            n++;
        }
        if (n > 0)
            logmsg("已删除 %d 条 %s %s -j RETURN", n, dirs[d], ifc);
        total += n;
    }
    g_cleaned_total += total;
    return total;
}

/* ---------------- 接口解析与状态 ---------------- */

static int state_read(char *out, size_t n)
{
    out[0] = 0;
    FILE *fp = fopen(C.state_file, "r");
    if (!fp)
        return 0;
    if (fgets(out, (int)n, fp)) {
        out[strcspn(out, "\r\n")] = 0;
        char *t = trim(out);
        if (t != out)
            memmove(out, t, strlen(t) + 1);
    }
    fclose(fp);
    return out[0] != 0;
}

static void state_write(const char *ifc)
{
    FILE *fp = fopen(C.state_file, "w");
    if (!fp)
        return;
    fprintf(fp, "%s\n", ifc);
    fclose(fp);
}

static int valid_iface(const char *n)
{
    if (!n || !*n)
        return 0;
    size_t l = strlen(n);
    if (l >= IFNAME_MAX)
        return 0;
    for (size_t i = 0; i < l; i++) {
        char c = n[i];
        if (!(isalnum((unsigned char)c) || c == '_' || c == '.' || c == '-'))
            return 0;
    }
    /* 接口必须真实存在（/sys/class/net 下） */
    if (access("/sys/class/net", F_OK) == 0) {
        char p[160];
        snprintf(p, sizeof(p), "/sys/class/net/%s", n);
        if (access(p, F_OK) != 0)
            return 0;
    }
    return 1;
}

static int get_prop(const char *key, char *out, size_t n)
{
    char buf[PROP_VALUE_MAX];
    memset(buf, 0, sizeof(buf));
    int len = __system_property_get(key, buf);
    out[0] = 0;
    if (len <= 0)
        return 0;
    buf[sizeof(buf) - 1] = 0;
    snprintf(out, n, "%s", buf);
    return out[0] != 0;
}

static int resolve_iface(char *out, size_t n)
{
    out[0] = 0;
    if (C.fixed_iface[0]) {
        snprintf(out, n, "%s", C.fixed_iface);
        return 1;
    }
    if (!C.apn[0])
        return 0;

    char key[128], val[128];
    snprintf(key, sizeof(key), "net.lte.%s.ifname", C.apn);
    if (!get_prop(key, val, sizeof(val)))
        return 0;
    char *v = trim(val);
    if (!valid_iface(v))
        return 0;
    snprintf(out, n, "%s", v);
    return 1;
}

/* 单轮对账：解析接口 → 接口变化清理旧规则/记录新接口 → 补放行规则 */
static int reconcile_once(void)
{
    char newif[IFNAME_MAX], prev[IFNAME_MAX];
    int have_new = resolve_iface(newif, sizeof(newif));
    int have_prev = state_read(prev, sizeof(prev));

    if (!have_new) {
        if (have_prev) {
            clean_iface(prev);
            unlink(C.state_file);
            logmsg("APN %s 无可用接口，已清理旧接口 %s 的规则", C.apn, prev);
        }
        return 2;
    }

    if (have_prev && strcmp(prev, newif) != 0) {
        clean_iface(prev);
        logmsg("接口切换: %s -> %s，已清理旧规则", prev, newif);
    }
    if (!have_prev || strcmp(prev, newif) != 0) {
        state_write(newif);
        logmsg("当前跟踪接口: %s", newif);
    }
    return apply_iface(newif);
}

/* ---------------- 子命令 ---------------- */

static int cmd_apply(void)
{
    int rc = reconcile_once();
    char cur[IFNAME_MAX];
    if (resolve_iface(cur, sizeof(cur)))
        printf("iface=%s rc=%d\n", cur, rc);
    else
        printf("iface=(none) rc=%d\n", rc);
    return 0;
}

static int cmd_clean(void)
{
    g_cleaned_total = 0;
    char cur[IFNAME_MAX], prev[IFNAME_MAX];
    int have_cur = resolve_iface(cur, sizeof(cur));
    int have_prev = state_read(prev, sizeof(prev));
    if (have_cur)
        clean_iface(cur);
    if (have_prev && (!have_cur || strcmp(prev, cur) != 0))
        clean_iface(prev);
    unlink(C.state_file);
    printf("removed=%d\n", g_cleaned_total);
    return g_cleaned_total > 0 ? 0 : 1;
}

static int cmd_status(void)
{
    char cur[IFNAME_MAX], prev[IFNAME_MAX];
    int have_cur = resolve_iface(cur, sizeof(cur));
    state_read(prev, sizeof(prev));

    printf("apn=%s fixed_iface=%s current=%s tracked=%s\n",
           C.apn, C.fixed_iface[0] ? C.fixed_iface : "(none)",
           have_cur ? cur : "(none)", prev[0] ? prev : "(none)");
    printf("chain=%s iptables=%s log=%s recheck_sec=%d\n",
           CHAIN, C.iptables, C.log, C.recheck_sec);

    char *spec = malloc(BUF_SPEC);
    if (!spec)
        return 1;
    int rc = chain_spec(spec, BUF_SPEC);
    if (rc != 0) {
        printf("chain %s: not found\n", CHAIN);
        free(spec);
        return 2;
    }
    fputs(spec, stdout);
    if (spec[0] && spec[strlen(spec) - 1] != '\n')
        putchar('\n');

    const char *t = have_cur ? cur : (prev[0] ? prev : NULL);
    if (t) {
        char pat_i[160], pat_o[160];
        snprintf(pat_i, sizeof(pat_i), "-A %s -i %s -j RETURN", CHAIN, t);
        snprintf(pat_o, sizeof(pat_o), "-A %s -o %s -j RETURN", CHAIN, t);
        printf("rule -i %s: %s\n", t, strstr(spec, pat_i) ? "present" : "MISSING");
        printf("rule -o %s: %s\n", t, strstr(spec, pat_o) ? "present" : "MISSING");
    }
    free(spec);
    return 0;
}

/* ---------------- 事件驱动守护 ---------------- */

static const char *LOCK_PATHS[] = {
    "/system/etc/xtables.lock",
    "/dev/xtables.lock",
    "/run/xtables.lock",
    "/data/misc/xtables.lock",
    "/data/local/tmp/xtables.lock",
    NULL
};

static int g_nl_fd = -1;
static int g_ino_fd = -1;
static int g_warned_ino;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int open_netlink(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0)
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return fd;
}

static void refresh_lock_watches(void)
{
    if (g_ino_fd < 0)
        return;
    const uint32_t fmask = IN_OPEN | IN_CLOSE_NOWRITE | IN_CLOSE_WRITE |
                           IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF;
    for (int i = 0; LOCK_PATHS[i]; i++) {
        int wd = -1;
        if (access(LOCK_PATHS[i], F_OK) == 0) {
            wd = inotify_add_watch(g_ino_fd, LOCK_PATHS[i], fmask);
        } else {
            char dir[320];
            snprintf(dir, sizeof(dir), "%s", LOCK_PATHS[i]);
            char *sl = strrchr(dir, '/');
            if (!sl)
                continue;
            *sl = 0;
            if (!*dir || access(dir, F_OK) != 0)
                continue;
            wd = inotify_add_watch(g_ino_fd, dir, IN_CREATE | IN_MOVED_TO);
        }
        if (wd < 0 && !g_warned_ino) {
            g_warned_ino = 1;
            logmsg("WARN: inotify_add_watch(%s) 失败: %s", LOCK_PATHS[i], strerror(errno));
        }
    }
}

static int setup_inotify(void)
{
    g_ino_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (g_ino_fd < 0)
        return -1;
    refresh_lock_watches();
    return g_ino_fd;
}

static void drain_inotify(void)
{
    if (g_ino_fd < 0)
        return;
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (;;) {
        ssize_t n = read(g_ino_fd, buf, sizeof(buf));
        if (n <= 0)
            break;
    }
}

static void drain_netlink(void)
{
    if (g_nl_fd < 0)
        return;
    char buf[4096];
    for (;;) {
        ssize_t n = recv(g_nl_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0)
            break;
    }
}

static int make_timerfd(void)
{
    return timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
}

static void arm_timer(int fd, int ms)
{
    if (fd < 0)
        return;
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    if (ms > 0) {
        its.it_value.tv_sec = ms / 1000;
        its.it_value.tv_nsec = (long)(ms % 1000) * 1000000L;
    }
    timerfd_settime(fd, 0, &its, NULL);
}

static void drain_timerfd(int fd)
{
    if (fd < 0)
        return;
    uint64_t v;
    while (read(fd, &v, sizeof(v)) > 0) {
    }
}

static int g_last_rc = -1;

static void handle_rc(int rc)
{
    if (rc == 2) {
        if (g_last_rc != 2) {
            logmsg("等待接口/链: net.lte.%s.ifname 为空、接口不存在或 %s 链未就绪", C.apn, CHAIN);
            g_last_rc = 2;
        }
    } else if (rc == 3) {
        if (g_last_rc != 3) {
            logmsg("WARN: 补规则失败，等待下次事件重试");
            g_last_rc = 3;
        }
    } else {
        if (g_last_rc == 2 || g_last_rc == 3)
            logmsg("接口/链已就绪");
        g_last_rc = 0;
    }
}

static void do_reconcile_and_drain(void)
{
    int rc = reconcile_once();
    handle_rc(rc);
    /* 丢弃本次对账（自己调用 iptables）触发的锁文件事件，避免自触发循环 */
    drain_inotify();
    drain_netlink();
}

static int cmd_daemon(void)
{
    logmsg("daemon 启动: apn=%s fixed_iface=%s chain=%s debounce=%dms recheck=%ds pid=%d",
           C.apn, C.fixed_iface[0] ? C.fixed_iface : "(auto)", CHAIN,
           C.debounce_ms, C.recheck_sec, (int)getpid());

    char prev[IFNAME_MAX];
    if (state_read(prev, sizeof(prev)))
        logmsg("恢复上次跟踪接口: %s", prev);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    g_nl_fd = open_netlink();
    if (g_nl_fd < 0)
        logmsg("WARN: NETLINK_ROUTE 监听打开失败: %s", strerror(errno));
    if (setup_inotify() < 0)
        logmsg("WARN: inotify 打开失败: %s", strerror(errno));

    int deb_fd = make_timerfd();
    int recheck_fd = -1;
    if (C.recheck_sec > 0) {
        recheck_fd = make_timerfd();
        if (recheck_fd >= 0) {
            struct itimerspec its;
            memset(&its, 0, sizeof(its));
            its.it_value.tv_sec = C.recheck_sec;
            its.it_interval.tv_sec = C.recheck_sec;
            timerfd_settime(recheck_fd, 0, &its, NULL);
        }
    }

    /* 启动先对账一次，再清掉自身 iptables 调用产生的锁事件 */
    do_reconcile_and_drain();
    refresh_lock_watches();

    while (!g_stop) {
        struct pollfd pfds[4];
        int n = 0;
        int i_nl = -1, i_ino = -1, i_deb = -1, i_recheck = -1;

        if (g_nl_fd >= 0) {
            i_nl = n;
            pfds[n].fd = g_nl_fd;
            pfds[n].events = POLLIN;
            n++;
        }
        if (g_ino_fd >= 0) {
            i_ino = n;
            pfds[n].fd = g_ino_fd;
            pfds[n].events = POLLIN;
            n++;
        }
        if (deb_fd >= 0) {
            i_deb = n;
            pfds[n].fd = deb_fd;
            pfds[n].events = POLLIN;
            n++;
        }
        if (recheck_fd >= 0) {
            i_recheck = n;
            pfds[n].fd = recheck_fd;
            pfds[n].events = POLLIN;
            n++;
        }
        if (n == 0) {
            logmsg("WARN: 没有任何可监听的事件源，退出");
            break;
        }

        int pr = poll(pfds, (nfds_t)n, -1);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            logmsg("WARN: poll 失败: %s", strerror(errno));
            break;
        }

        int event = 0;
        int deb_fired = 0;

        if (i_nl >= 0 && (pfds[i_nl].revents & POLLIN)) {
            drain_netlink();
            event = 1;
        }
        if (i_ino >= 0 && (pfds[i_ino].revents & POLLIN)) {
            drain_inotify();
            refresh_lock_watches();
            event = 1;
        }
        if (i_recheck >= 0 && (pfds[i_recheck].revents & POLLIN)) {
            drain_timerfd(recheck_fd);
            event = 1;
        }
        if (i_deb >= 0 && (pfds[i_deb].revents & POLLIN)) {
            drain_timerfd(deb_fd);
            deb_fired = 1;
            event = 1;
        }

        if (!event)
            continue;

        if (deb_fired || C.debounce_ms <= 0) {
            do_reconcile_and_drain();
        } else {
            arm_timer(deb_fd, C.debounce_ms);
        }
    }

    if (deb_fd >= 0)
        close(deb_fd);
    if (recheck_fd >= 0)
        close(recheck_fd);
    if (g_ino_fd >= 0)
        close(g_ino_fd);
    if (g_nl_fd >= 0)
        close(g_nl_fd);
    logmsg("daemon 结束");
    return 0;
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "daemon";
    const char *conf = getenv("CONF");
    if (!conf || !*conf)
        conf = "/data/adb/modules/bw-allow/config.conf";
    load_conf(conf);

    if (access(C.iptables, X_OK) != 0)
        snprintf(C.iptables, sizeof(C.iptables), "iptables");

    if (!strcmp(cmd, "daemon"))
        return cmd_daemon();
    if (!strcmp(cmd, "apply"))
        return cmd_apply();
    if (!strcmp(cmd, "clean"))
        return cmd_clean();
    if (!strcmp(cmd, "status"))
        return cmd_status();

    printf("usage: %s {daemon|apply|status|clean}\n", argv[0]);
    return 2;
}
