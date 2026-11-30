#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/kd.h>
#include <linux/vt.h>
#include <pthread.h>
#include <sched.h>
#include <security/pam_appl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <unistd.h>

#include "foundation/library.h"

#define LOGIN_PATH 4096
#define LOGIN_DRM_SET_MASTER 0x641e
#define LOGIN_DRM_DROP_MASTER 0x641f
#define LOGIN_HIDIOCREVOKE 0x4004480d
#define LOGIN_FRAME_LIMIT 65536

static int login_write_all(int fd, const void *data, size_t size);

static int login_path(const fdn_string *path, char *out, size_t size) {
    if (path->length >= size || memchr(path->data, 0, path->length) != NULL) {
        return -1;
    }
    memcpy(out, path->data, path->length);
    out[path->length] = '\0';
    return 0;
}

static fdn_string login_text(const char *source, size_t length) {
    fdn_string value;
    char *copy = fdn_alloc(length + 1);
    size_t index;
    for (index = 0; index < length; index++) {
        const unsigned char byte = (unsigned char)source[index];
        copy[index] = (byte == 0 || byte >= 0x80) ? '?' : (char)byte;
    }
    copy[length] = '\0';
    value.data = copy;
    value.length = length;
    value.owned = 1;
    return value;
}

/* ---- virtual terminals ---- */

static int login_tty(int vt) {
    char name[32];
    snprintf(name, sizeof name, "/dev/tty%d", vt);
    return open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
}

/* Returns the terminal the screen shows, or -1. */
int32_t login_vt_current(void) {
    struct vt_stat state;
    int fd = login_tty(0);
    int found = -1;
    if (fd < 0) {
        return -1;
    }
    if (ioctl(fd, VT_GETSTATE, &state) == 0) {
        found = state.v_active;
    }
    close(fd);
    return found;
}

static void login_vt_process(int fd) {
    struct vt_mode mode;
    memset(&mode, 0, sizeof mode);
    mode.mode = VT_PROCESS;
    mode.relsig = SIGUSR1;
    mode.acqsig = SIGUSR2;
    (void)ioctl(fd, VT_SETMODE, &mode);
}

/* Takes a terminal for a display: its switches are announced by signals,
 * its keyboard is silenced and it stops drawing text. */
int32_t login_vt_open(int32_t vt) {
    int fd = login_tty(vt);
    if (fd < 0) {
        return errno;
    }
    login_vt_process(fd);
    (void)ioctl(fd, KDSKBMODE, K_OFF);
    (void)ioctl(fd, KDSETMODE, KD_GRAPHICS);
    close(fd);
    return 0;
}

/* Gives a terminal back to text. */
void login_vt_close(int32_t vt) {
    int fd = login_tty(vt);
    if (fd < 0) {
        return;
    }
    login_vt_process(fd);
    (void)ioctl(fd, KDSKBMODE, K_UNICODE);
    (void)ioctl(fd, KDSETMODE, KD_TEXT);
    close(fd);
}

/* Asks for a switch to another terminal, through the given one. */
int32_t login_vt_switch(int32_t through, int32_t vt) {
    int fd = login_tty(through);
    int code = 0;
    if (fd < 0) {
        return errno;
    }
    if (through != 0) {
        login_vt_process(fd);
    }
    if (ioctl(fd, VT_ACTIVATE, vt) != 0) {
        code = errno;
    }
    close(fd);
    return code;
}

/* Tells the kernel a switch may go on: away from the terminal when
 * `release` is set, onto it otherwise. */
void login_vt_ack(int32_t vt, int32_t release) {
    int fd = login_tty(vt);
    if (fd < 0) {
        return;
    }
    (void)ioctl(fd, VT_RELDISP, release ? 1 : VT_ACKACQ);
    close(fd);
}

/* Stops a terminal drawing text and returns the descriptor that keeps it
 * so, or -1. */
int32_t login_vt_graphics(int32_t vt) {
    int fd = login_tty(vt);
    if (fd < 0) {
        return -1;
    }
    if (ioctl(fd, KDSETMODE, KD_GRAPHICS) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Lets a terminal held by `login_vt_graphics` draw text again. */
void login_vt_text(int32_t fd) {
    if (fd >= 0) {
        (void)ioctl(fd, KDSETMODE, KD_TEXT);
        close(fd);
    }
}

/* ---- seat devices ---- */

/* Opens a device of a seat. `follow` is 0 to refuse a symbolic link. */
int32_t login_device_open(const fdn_string *path, int32_t follow, int32_t *descriptor) {
    char name[LOGIN_PATH];
    int flags = O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK;
    *descriptor = -1;
    if (login_path(path, name, sizeof name) != 0) {
        return ENAMETOOLONG;
    }
    if (!follow) {
        flags |= O_NOFOLLOW;
    }
    *descriptor = open(name, flags);
    return *descriptor < 0 ? errno : 0;
}

/* Tells the numbers of a character device; `major` is 0 for anything
 * else. */
void login_device_numbers(const fdn_string *path, uint32_t *major_number,
                          uint32_t *minor_number) {
    char name[LOGIN_PATH];
    struct stat status;
    *major_number = 0;
    *minor_number = 0;
    if (login_path(path, name, sizeof name) != 0 || stat(name, &status) != 0 ||
        !S_ISCHR(status.st_mode)) {
        return;
    }
    *major_number = major(status.st_rdev);
    *minor_number = minor(status.st_rdev);
}

/* Makes a DRM descriptor the master of its device, or stops it being. */
int32_t login_drm_master(int32_t fd, int32_t set) {
    return ioctl(fd, set ? LOGIN_DRM_SET_MASTER : LOGIN_DRM_DROP_MASTER, 0) == 0 ? 0 : errno;
}

/* Cuts an input descriptor off its device: 0 for evdev, 1 for hidraw. */
void login_revoke(int32_t fd, int32_t kind) {
    (void)ioctl(fd, kind == 0 ? EVIOCREVOKE : LOGIN_HIDIOCREVOKE, 0);
}

/* Returns a second descriptor for the same open file, or -1. */
int32_t login_duplicate(int32_t fd) {
    return fcntl(fd, F_DUPFD_CLOEXEC, 0);
}

/* ---- power button ---- */

/* Opens an input device and returns its name. */
fdn_string login_input_open(const fdn_string *path, int32_t *descriptor) {
    char name[LOGIN_PATH];
    char label[256];
    *descriptor = -1;
    if (login_path(path, name, sizeof name) != 0) {
        return fdn_string_static("", 0);
    }
    *descriptor = open(name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (*descriptor < 0) {
        return fdn_string_static("", 0);
    }
    memset(label, 0, sizeof label);
    if (ioctl(*descriptor, EVIOCGNAME(sizeof label - 1), label) < 0) {
        return fdn_string_static("", 0);
    }
    return login_text(label, strlen(label));
}

/* Reads the next key press of an input device. Returns 1 with the code
 * of a key that went down, 0 when nothing waits, -1 when the device went
 * away. */
int32_t login_key_press(int32_t fd, uint32_t *code) {
    struct input_event event;
    for (;;) {
        ssize_t count = read(fd, &event, sizeof event);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno == EAGAIN ? 0 : -1;
        }
        if (count != (ssize_t)sizeof event) {
            return -1;
        }
        if (event.type == EV_KEY && event.value == 1) {
            *code = event.code;
            return 1;
        }
    }
}

/* ---- scheduling ---- */

/* Gives a thread the round-robin realtime policy at a priority; its
 * children do not inherit it. */
int32_t login_set_realtime(int32_t tid, int32_t priority) {
    struct sched_param param;
    memset(&param, 0, sizeof param);
    param.sched_priority = priority;
    return sched_setscheduler(tid, SCHED_RR | SCHED_RESET_ON_FORK, &param) == 0 ? 0 : errno;
}

/* Gives a thread a nice level under the ordinary policy. */
int32_t login_set_nice(int32_t tid, int32_t nice) {
    struct sched_param param;
    memset(&param, 0, sizeof param);
    if (sched_setscheduler(tid, SCHED_OTHER | SCHED_RESET_ON_FORK, &param) != 0) {
        return errno;
    }
    return setpriority(PRIO_PROCESS, (id_t)tid, nice) == 0 ? 0 : errno;
}

/* Switches the screen to a terminal through the console, as `chvt` does.
 * Returns 0 or the error number; `stage` tells which step failed: 1 to
 * open the console, 2 to switch. */
int32_t login_vt_activate(int32_t vt, int32_t *stage) {
    int fd = open("/dev/tty0", O_RDWR | O_NOCTTY | O_CLOEXEC);
    int code = 0;
    *stage = 1;
    if (fd < 0) {
        return errno;
    }
    *stage = 2;
    if (ioctl(fd, VT_ACTIVATE, vt) != 0) {
        code = errno;
    }
    close(fd);
    return code;
}

/* ---- files ---- */

/* Writes a text to a file from its start, as a sysfs attribute is
 * written; a missing file is made with no permissions. Returns 0 or the error number; `stage` is 1 when the file
 * could not be opened and 2 when the text could not be written. */
int32_t login_write_attribute(const fdn_string *path, const fdn_string *value,
                              int32_t *stage) {
    char name[LOGIN_PATH];
    int fd;
    int code;
    *stage = 1;
    if (login_path(path, name, sizeof name) != 0) {
        return ENAMETOOLONG;
    }
    fd = open(name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0);
    if (fd < 0) {
        return errno;
    }
    *stage = 2;
    code = login_write_all(fd, value->data, value->length) == 0 ? 0 : errno;
    close(fd);
    return code;
}

/* Makes a directory with a mode. Returns 0, or the error number. */
int32_t login_make_directory(const fdn_string *path, uint32_t mode) {
    char name[LOGIN_PATH];
    if (login_path(path, name, sizeof name) != 0) {
        return ENAMETOOLONG;
    }
    return mkdir(name, (mode_t)mode) == 0 ? 0 : errno;
}

/* Changes the owner and the group of a file. Returns 0 or the error
 * number. */
int32_t login_chown(const fdn_string *path, int64_t user, int64_t group) {
    char name[LOGIN_PATH];
    if (login_path(path, name, sizeof name) != 0) {
        return ENAMETOOLONG;
    }
    return chown(name, (uid_t)user, (gid_t)group) == 0 ? 0 : errno;
}

/* Listens on a local stream socket at a path that is replaced, with the
 * given mode and, unless `group` is negative, owned by root and that
 * group. Returns 0 with the descriptor, or the error number; `stage`
 * tells the step that failed: 1 socket, 2 bind, 3 listen, 4 chmod,
 * 5 chown. A socket that fails after its file was made is removed. */
int32_t login_listen(const fdn_string *path, uint32_t mode, int64_t group,
                     int32_t *descriptor, int32_t *stage) {
    struct sockaddr_un address;
    int fd;
    int code;
    *descriptor = -1;
    *stage = 1;
    memset(&address, 0, sizeof address);
    address.sun_family = AF_UNIX;
    if (path->length >= sizeof address.sun_path ||
        memchr(path->data, 0, path->length) != NULL) {
        return EINVAL;
    }
    memcpy(address.sun_path, path->data, path->length);
    (void)unlink(address.sun_path);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return errno;
    }
    *stage = 2;
    if (bind(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        code = errno;
        close(fd);
        return code;
    }
    *stage = 3;
    if (listen(fd, SOMAXCONN) != 0) {
        code = errno;
        close(fd);
        (void)unlink(address.sun_path);
        return code;
    }
    *stage = 4;
    if (chmod(address.sun_path, (mode_t)mode) != 0) {
        code = errno;
        close(fd);
        (void)unlink(address.sun_path);
        return code;
    }
    *stage = 5;
    if (group >= 0 && chown(address.sun_path, 0, (gid_t)group) != 0) {
        code = errno;
        close(fd);
        (void)unlink(address.sun_path);
        return code;
    }
    *descriptor = fd;
    return 0;
}

/* Opens a sysfs attribute to wait on its changes, and reads it once, as
 * the kernel reports a change only after a read. Returns the descriptor,
 * or -1. */
int32_t login_attribute_open(const fdn_string *path) {
    char name[LOGIN_PATH];
    char buffer[64];
    int fd;
    if (login_path(path, name, sizeof name) != 0) {
        return -1;
    }
    fd = open(name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    (void)pread(fd, buffer, sizeof buffer, 0);
    return fd;
}

/* Reads an attribute opened by `login_attribute_open` again from its
 * start, which also takes the change that woke the reader. */
void login_attribute_reread(int32_t fd) {
    char buffer[64];
    (void)pread(fd, buffer, sizeof buffer, 0);
}

/* Has a write to a peer that went away fail instead of ending the
 * process, as programs that talk to many peers need. Programs it starts
 * get the default back. */
void login_ignore_pipe(void) {
    (void)signal(SIGPIPE, SIG_IGN);
}

/* ---- PAM ---- */

struct login_pam {
    pam_handle_t *handle;
    struct pam_conv conversation;
    int status;
    int prompts;
    int answers;
    int threaded;
    pthread_t thread;
    char *user;
};

static int login_write_all(int fd, const void *data, size_t size) {
    const char *bytes = data;
    while (size > 0) {
        ssize_t put = write(fd, bytes, size);
        if (put < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        bytes += put;
        size -= (size_t)put;
    }
    return 0;
}

static int login_read_all(int fd, void *data, size_t size) {
    char *bytes = data;
    while (size > 0) {
        ssize_t got = read(fd, bytes, size);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            return -1;
        }
        bytes += got;
        size -= (size_t)got;
    }
    return 0;
}

/* A frame is one byte of kind, four of length and the bytes. */
static int login_frame(int fd, unsigned char kind, const char *text) {
    uint32_t length = text == NULL ? 0 : (uint32_t)strlen(text);
    if (login_write_all(fd, &kind, 1) != 0 || login_write_all(fd, &length, 4) != 0) {
        return -1;
    }
    return length == 0 ? 0 : login_write_all(fd, text, length);
}

static void login_wipe(char *secret) {
    if (secret != NULL) {
        memset(secret, 0, strlen(secret));
        free(secret);
    }
}

/* Passes every message of PAM to the program as a frame and waits for
 * the frame that answers it. */
static int login_converse(int count, const struct pam_message **messages,
                          struct pam_response **responses, void *data) {
    struct login_pam *pam = data;
    struct pam_response *replies;
    int index;
    if (count <= 0 || count > 64 || pam->prompts < 0) {
        return PAM_CONV_ERR;
    }
    replies = calloc((size_t)count, sizeof *replies);
    if (replies == NULL) {
        return PAM_BUF_ERR;
    }
    for (index = 0; index < count; index++) {
        const struct pam_message *message = messages[index];
        const int asks = message->msg_style == PAM_PROMPT_ECHO_OFF ||
                         message->msg_style == PAM_PROMPT_ECHO_ON;
        unsigned char kind = 0;
        uint32_t length = 0;
        char *answer = NULL;
        int failed = login_frame(pam->prompts, (unsigned char)message->msg_style,
                                 message->msg) != 0 ||
                     login_read_all(pam->answers, &kind, 1) != 0 ||
                     login_read_all(pam->answers, &length, 4) != 0 ||
                     length > LOGIN_FRAME_LIMIT;
        if (!failed) {
            answer = calloc((size_t)length + 1, 1);
            failed = answer == NULL ||
                     (length > 0 && login_read_all(pam->answers, answer, length) != 0);
        }
        if (failed || (kind == 0 && asks)) {
            int earlier;
            login_wipe(answer);
            for (earlier = 0; earlier < index; earlier++) {
                login_wipe(replies[earlier].resp);
            }
            free(replies);
            return PAM_CONV_ERR;
        }
        if (asks) {
            replies[index].resp = answer;
        } else {
            login_wipe(answer);
        }
    }
    *responses = replies;
    return PAM_SUCCESS;
}

static void *login_authenticate(void *data) {
    struct login_pam *pam = data;
    char report[512];
    pam->status = pam_start("greetd", pam->user, &pam->conversation, &pam->handle);
    if (pam->status != PAM_SUCCESS) {
        pam->handle = NULL;
        snprintf(report, sizeof report, "%d pam_start failed", pam->status);
        (void)login_frame(pam->prompts, 255, report);
        return NULL;
    }
    pam->status = pam_authenticate(pam->handle, 0);
    if (pam->status == PAM_SUCCESS) {
        pam->status = pam_acct_mgmt(pam->handle, 0);
    }
    if (pam->status != PAM_SUCCESS) {
        snprintf(report, sizeof report, "%d %s", pam->status,
                 pam_strerror(pam->handle, pam->status));
        (void)login_frame(pam->prompts, 255, report);
        return NULL;
    }
    (void)login_frame(pam->prompts, 0, NULL);
    return NULL;
}

static struct login_pam *login_pam_new(const fdn_string *user) {
    struct login_pam *pam = calloc(1, sizeof *pam);
    if (pam == NULL) {
        return NULL;
    }
    pam->prompts = -1;
    pam->answers = -1;
    pam->conversation.conv = login_converse;
    pam->conversation.appdata_ptr = pam;
    pam->user = strndup(user->data, user->length);
    if (pam->user == NULL) {
        free(pam);
        return NULL;
    }
    return pam;
}

/* Starts authenticating a user on a thread of its own. What PAM asks
 * comes as frames on `prompts`: the kind is the style of the message (1
 * a secret, 2 a visible answer, 3 an error, 4 a note), 0 when the user is
 * authenticated, 255 with `code message` when not. Each message is
 * answered with a frame on `answers`: kind 1 with the answer, kind 0 to
 * give up. Returns the transaction, or 0. */
uint64_t login_pam_authenticate(const fdn_string *user, int32_t *prompts, int32_t *answers) {
    int asked[2];
    int told[2];
    struct login_pam *pam = login_pam_new(user);
    *prompts = -1;
    *answers = -1;
    if (pam == NULL) {
        return 0;
    }
    if (pipe2(asked, O_CLOEXEC) != 0) {
        free(pam->user);
        free(pam);
        return 0;
    }
    if (pipe2(told, O_CLOEXEC) != 0) {
        close(asked[0]);
        close(asked[1]);
        free(pam->user);
        free(pam);
        return 0;
    }
    pam->prompts = asked[1];
    pam->answers = told[0];
    if (pthread_create(&pam->thread, NULL, login_authenticate, pam) != 0) {
        close(asked[0]);
        close(asked[1]);
        close(told[0]);
        close(told[1]);
        free(pam->user);
        free(pam);
        return 0;
    }
    pam->threaded = 1;
    *prompts = asked[0];
    *answers = told[1];
    return (uint64_t)(uintptr_t)pam;
}

/* Waits for the thread of `login_pam_authenticate` once its last frame
 * was read, and closes its ends of the pipes. */
void login_pam_settle(uint64_t transaction) {
    struct login_pam *pam = (struct login_pam *)(uintptr_t)transaction;
    if (pam == NULL || !pam->threaded) {
        return;
    }
    (void)pthread_join(pam->thread, NULL);
    pam->threaded = 0;
    close(pam->prompts);
    close(pam->answers);
    pam->prompts = -1;
    pam->answers = -1;
}

/* Starts a transaction for a user nobody is asked about, for a session
 * that starts without a login. Returns it, or 0. */
uint64_t login_pam_open(const fdn_string *user) {
    struct login_pam *pam = login_pam_new(user);
    if (pam == NULL) {
        return 0;
    }
    pam->status = pam_start("greetd", pam->user, &pam->conversation, &pam->handle);
    if (pam->status != PAM_SUCCESS) {
        free(pam->user);
        free(pam);
        return 0;
    }
    return (uint64_t)(uintptr_t)pam;
}

/* Runs one step of a transaction: 1 sets an environment variable given
 * as `NAME=value`, 2 establishes the credentials, 3 deletes them, 4 opens
 * the session, 5 closes it. Returns the PAM status. */
int32_t login_pam_step(uint64_t transaction, int32_t step, const fdn_string *argument) {
    struct login_pam *pam = (struct login_pam *)(uintptr_t)transaction;
    char *text;
    if (pam == NULL || pam->handle == NULL) {
        return PAM_SYSTEM_ERR;
    }
    switch (step) {
    case 1:
        text = strndup(argument->data, argument->length);
        if (text == NULL) {
            return PAM_BUF_ERR;
        }
        pam->status = pam_putenv(pam->handle, text);
        free(text);
        break;
    case 2:
        pam->status = pam_setcred(pam->handle, PAM_ESTABLISH_CRED);
        break;
    case 3:
        pam->status = pam_setcred(pam->handle, PAM_DELETE_CRED);
        break;
    case 4:
        pam->status = pam_open_session(pam->handle, 0);
        break;
    case 5:
        pam->status = pam_close_session(pam->handle, 0);
        break;
    default:
        return PAM_SYSTEM_ERR;
    }
    return pam->status;
}

/* Returns what PAM says about its last status. */
fdn_string login_pam_error(uint64_t transaction) {
    struct login_pam *pam = (struct login_pam *)(uintptr_t)transaction;
    const char *text;
    if (pam == NULL || pam->handle == NULL) {
        return fdn_string_static("", 0);
    }
    text = pam_strerror(pam->handle, pam->status);
    return login_text(text, strlen(text));
}

/* Returns the environment PAM built, as `NAME=value` lines. */
fdn_string login_pam_environment(uint64_t transaction) {
    struct login_pam *pam = (struct login_pam *)(uintptr_t)transaction;
    char **list;
    char *joined = NULL;
    size_t length = 0;
    size_t index;
    fdn_string value;
    if (pam == NULL || pam->handle == NULL) {
        return fdn_string_static("", 0);
    }
    list = pam_getenvlist(pam->handle);
    if (list == NULL) {
        return fdn_string_static("", 0);
    }
    for (index = 0; list[index] != NULL; index++) {
        const size_t size = strlen(list[index]);
        if (strchr(list[index], '=') != NULL && strchr(list[index], '\n') == NULL) {
            char *grown = realloc(joined, length + size + 2);
            if (grown != NULL) {
                joined = grown;
                memcpy(joined + length, list[index], size);
                joined[length + size] = '\n';
                length += size + 1;
            }
        }
        free(list[index]);
    }
    free(list);
    if (joined == NULL) {
        return fdn_string_static("", 0);
    }
    value = login_text(joined, length);
    free(joined);
    return value;
}

/* Ends a transaction. */
void login_pam_end(uint64_t transaction) {
    struct login_pam *pam = (struct login_pam *)(uintptr_t)transaction;
    if (pam == NULL) {
        return;
    }
    login_pam_settle(transaction);
    if (pam->handle != NULL) {
        (void)pam_end(pam->handle, pam->status);
    }
    free(pam->user);
    free(pam);
}
