// PAM module: authenticates via Touch ID by running a helper as the target user.
// Stays plain C and execs immediately after fork, so no Obj-C runtime state is
// inherited across the fork. Any non-success return falls through to the rest of
// the PAM stack (pam_tid, then password).
//
// The prompt names the requester and the command: the module runs inside sudo,
// so sudo's own argv is readable via _NSGetArgv(), and the ancestor chain says
// who invoked it (an agent, a terminal app, a shell script).
#define PAM_SM_AUTH
#include <security/pam_modules.h>
#include <security/pam_appl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <crt_externs.h>
#include <libproc.h>

#define HELPER "/usr/local/libexec/sudo-touchid"
#define TIMEOUT_TENTHS 350
#define REASON_MAX 700
#define CMD_MAX 200
#define WRAP_COLS 44
#define NAME_MAX_LEN 64
#define CHAIN_MAX 3

// Shells and wrappers are pass-throughs, not the thing that wanted root.
static int is_pass_through(const char *name) {
  static const char *skip[] = { "zsh", "bash", "sh", "dash", "ksh", "fish",
                                "login", "script", "env", "sudo", "su", NULL };
  for (int i = 0; skip[i] != NULL; i++) {
    if (strcmp(name, skip[i]) == 0) return 1;
  }
  return 0;
}

// p_comm (what proc_name returns) is truncated and sometimes useless, e.g. a
// version directory. The executable path's basename is the honest answer.
static int name_of_pid(pid_t pid, char *out, size_t outsz) {
  char path[PROC_PIDPATHINFO_MAXSIZE];
  if (proc_pidpath(pid, path, sizeof(path)) > 0) {
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (*base != '\0') { snprintf(out, outsz, "%s", base); return 1; }
  }
  char comm[2 * MAXCOMLEN + 1] = "";
  if (proc_name(pid, comm, sizeof(comm)) > 0 && comm[0] != '\0') {
    snprintf(out, outsz, "%s", comm);
    return 1;
  }
  return 0;
}

static pid_t parent_of(pid_t pid) {
  struct proc_bsdshortinfo info;
  if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) <= 0) return 0;
  return (pid_t)info.pbsi_ppid;
}

// Walks up from sudo collecting non-shell ancestors: the first is the requester,
// the rest give the context it ran in.
static int collect_chain(char chain[CHAIN_MAX][NAME_MAX_LEN]) {
  int found = 0;
  pid_t pid = getppid();
  char fallback[NAME_MAX_LEN] = "";

  for (int depth = 0; depth < 8 && pid > 1 && found < CHAIN_MAX; depth++) {
    char name[NAME_MAX_LEN] = "";
    if (!name_of_pid(pid, name, sizeof(name))) break;
    if (depth == 0) snprintf(fallback, sizeof(fallback), "%s", name);
    if (!is_pass_through(name)) {
      snprintf(chain[found], NAME_MAX_LEN, "%s", name);
      found++;
    }
    pid = parent_of(pid);
    if (pid == 0) break;
  }

  if (found == 0 && fallback[0] != '\0') {
    snprintf(chain[0], NAME_MAX_LEN, "%s", fallback);
    found = 1;
  }
  return found;
}

// sudo's argv minus argv[0], flattened. Arguments that contain whitespace,
// quotes or backslashes (and empty ones) are single-quoted, so argument
// boundaries stay visible: `rm 'a b'` is not `rm a b`. Very long command lines
// keep their head and tail, since both ends carry the meaning ("rm -rf ... /important").
// The full string is built on the heap at its exact length, so `used` is always
// a real offset into it (snprintf's return value is the untruncated length and
// must not be used to advance into a fixed buffer).
static void find_command(char *out, size_t outsz) {
  int *argcp = _NSGetArgc();
  char ***argvp = _NSGetArgv();
  out[0] = '\0';
  if (argcp == NULL || argvp == NULL || *argvp == NULL || outsz < 8) return;

  size_t total = 1;
  // Worst case per argument: every byte is a ' (4 bytes as '\''), plus 2 quotes and a space.
  for (int i = 1; i < *argcp && (*argvp)[i] != NULL; i++) total += 4 * strlen((*argvp)[i]) + 3;
  char *raw = malloc(total);
  if (raw == NULL) return;

  size_t used = 0;
  for (int i = 1; i < *argcp && (*argvp)[i] != NULL; i++) {
    const char *a = (*argvp)[i];
    int quote = a[0] == '\0' || strpbrk(a, " \t\n'\"\\") != NULL;
    if (used) raw[used++] = ' ';
    if (quote) raw[used++] = '\'';
    for (; *a; a++) {
      if (quote && *a == '\'') { memcpy(raw + used, "'\\''", 4); used += 4; }
      else raw[used++] = *a;
    }
    if (quote) raw[used++] = '\'';
  }
  raw[used] = '\0';

  if (used < outsz) {
    memcpy(out, raw, used + 1);
  } else {
    size_t head = (outsz - 6) * 2 / 3;
    size_t tail = (outsz - 6) - head;
    snprintf(out, outsz, "%.*s ... %s", (int)head, raw, raw + used - tail);
  }
  free(raw);
}

// The sheet has no width or font controls, so lines are wrapped here rather than
// left to be truncated. Tokens longer than a line are split hard.
static size_t append_wrapped(char *out, size_t used, size_t outsz,
                             const char *text, const char *indent, int cols) {
  int col = 0;
  int w = snprintf(out + used, outsz - used, "\n%s", indent);
  if (w > 0) used += (size_t)w;
  if (used >= outsz) used = outsz - 1;  // snprintf returns the untruncated length

  while (*text != '\0' && used < outsz - 1) {
    const char *end = strchr(text, ' ');
    size_t len = end ? (size_t)(end - text) : strlen(text);

    if (col > 0 && col + 1 + (int)len > cols) {
      w = snprintf(out + used, outsz - used, "\n%s", indent);
      if (w > 0) used += (size_t)w;
      if (used >= outsz) used = outsz - 1;
      col = 0;
    }
    if ((int)len > cols) len = (size_t)cols;

    w = snprintf(out + used, outsz - used, "%s%.*s", col > 0 ? " " : "", (int)len, text);
    if (w <= 0) break;
    used += (size_t)w;
    if (used >= outsz) { used = outsz - 1; break; }
    col += (col > 0 ? 1 : 0) + (int)len;

    text += len;
    while (*text == ' ') text++;
  }
  return used;
}

// Interpolated values must not inject line breaks into the prompt layout, and
// non-ASCII bytes (which could carry invisible or bidi-reordering characters)
// are shown as '?', so what is displayed is what runs.
static void sanitize(char *s) {
  for (; *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c >= 0x80) *s = '?';
    else if (iscntrl(c)) *s = ' ';
  }
}

static void build_reason(pam_handle_t *pamh, const char *user, char *out, size_t outsz) {
  char chain[CHAIN_MAX][NAME_MAX_LEN];
  char cmd[CMD_MAX + 1] = "";
  const void *tty = NULL;

  int n = collect_chain(chain);
  find_command(cmd, sizeof(cmd));
  if (pam_get_item(pamh, PAM_TTY, &tty) != PAM_SUCCESS) tty = NULL;

  for (int i = 0; i < n; i++) sanitize(chain[i]);
  sanitize(cmd);
  if (cmd[0] == '\0') snprintf(cmd, sizeof(cmd), "(command unknown)");

  size_t used = 0;
  int w = snprintf(out, outsz, "\n - Requested by: %s", n > 0 ? chain[0] : "unknown");
  used = (w > 0) ? (size_t)w : 0;
  if (used >= outsz) used = outsz - 1;

  if (n > 1 && used < outsz) {
    w = snprintf(out + used, outsz - used, "\n - Running inside: %s", chain[1]);
    if (w > 0) used += (size_t)w;
    if (used >= outsz) used = outsz - 1;
    if (n > 2 && used < outsz) {
      w = snprintf(out + used, outsz - used, " (%s)", chain[2]);
      if (w > 0) used += (size_t)w;
      if (used >= outsz) used = outsz - 1;
    }
  }

  if (used < outsz) {
    const char *t = (tty != NULL && ((const char *)tty)[0] != '\0') ? (const char *)tty : "no terminal";
    w = snprintf(out + used, outsz - used, "\n - Terminal: %s", t);
    if (w > 0) used += (size_t)w;
    if (used >= outsz) used = outsz - 1;
  }

  if (used < outsz) {
    w = snprintf(out + used, outsz - used, "\n - Your account: %s (runs as root unless -u)\n - Command:", user);
    if (w > 0) used += (size_t)w;
    if (used >= outsz) used = outsz - 1;
  }

  if (used < outsz) {
    char full[CMD_MAX + 8];
    snprintf(full, sizeof(full), "sudo %s", cmd);
    append_wrapped(out, used, outsz, full, "     ", WRAP_COLS);
  }
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char *argv[]) {
  const char *user = NULL;
  if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || user == NULL) return PAM_AUTHINFO_UNAVAIL;

  struct passwd *pw = getpwnam(user);
  if (pw == NULL || pw->pw_uid == 0) return PAM_AUTHINFO_UNAVAIL;
  if (access(HELPER, X_OK) != 0) return PAM_AUTHINFO_UNAVAIL;

  // Module option "watch" (in sudo_local) also accepts a paired Apple Watch.
  int watch = 0;
  for (int i = 0; i < argc; i++) if (argv[i] != NULL && strcmp(argv[i], "watch") == 0) watch = 1;

  char reason[REASON_MAX + 1];
  build_reason(pamh, user, reason, sizeof(reason));

  uid_t uid = pw->pw_uid;
  gid_t gid = pw->pw_gid;
  char *name = strdup(pw->pw_name);
  if (name == NULL) return PAM_AUTHINFO_UNAVAIL;

  pid_t pid = fork();
  if (pid < 0) { free(name); return PAM_AUTHINFO_UNAVAIL; }
  if (pid == 0) {
    if (initgroups(name, gid) != 0) _exit(70);
    if (setgid(gid) != 0) _exit(71);
    if (setuid(uid) != 0) _exit(72);
    if (watch) execl(HELPER, "sudo-touchid", "--watch", reason, (char *)NULL);
    else execl(HELPER, "sudo-touchid", reason, (char *)NULL);
    _exit(73);
  }
  free(name);

  int status = 0, tenths = 0;
  pid_t r;
  while ((r = waitpid(pid, &status, WNOHANG)) == 0 && tenths < TIMEOUT_TENTHS) {
    usleep(100000);
    tenths++;
  }
  if (r == 0) {
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return PAM_AUTHINFO_UNAVAIL;
  }
  if (r < 0) return PAM_AUTHINFO_UNAVAIL;
  if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return PAM_SUCCESS;
  return PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char *argv[]) {
  return PAM_SUCCESS;
}
