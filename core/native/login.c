#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <security/pam_appl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "foundation/library.h"

#define LOGIN_FRAME_LIMIT 65536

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
