/*
 * Minimal user32 / wtsapi32 emulation for the 110 (FS7605) driver.
 *
 * The driver starts a thread that registers a window class, creates a hidden
 * window, registers power-setting and WTS session notifications for it and then
 * runs a GetMessageW/TranslateMessage/DispatchMessageW loop. It stops the loop
 * with PostThreadMessageW(tid, WM_QUIT) and waits for the thread.
 *
 * There is no window system here: windows are plain structs, messages go
 * through per-thread queues, and notification registrations are accepted but
 * never fire.
 */
#include <pthread.h>
#include "internal.h"

#define WM_CREATE 0x0001
#define WM_DESTROY 0x0002
#define WM_QUIT 0x0012
#define WM_NCCREATE 0x0081
#define WM_NCDESTROY 0x0082

#define GWLP_WNDPROC (-4)
#define GWLP_HINSTANCE (-6)
#define GWLP_ID (-12)
#define GWLP_USERDATA (-21)

typedef __winfnc LONG_PTR (*win_wndproc)(void *hwnd, UINT msg, ULONG_PTR wparam, LONG_PTR lparam);

typedef struct {
    UINT cbSize, style;
    win_wndproc lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    void *hInstance, *hIcon, *hCursor, *hbrBackground;
    const char16_t *lpszMenuName, *lpszClassName;
    void *hIconSm;
} WNDCLASSEXW;

typedef struct {
    void *lpCreateParams, *hInstance, *hMenu, *hwndParent;
    int cy, cx, y, x;
    LONG style;
    const char16_t *lpszName, *lpszClass;
    DWORD dwExStyle;
} CREATESTRUCTW;

typedef struct {
    void *hwnd;
    UINT message;
    ULONG_PTR wParam;
    LONG_PTR lParam;
    DWORD time;
    LONG pt_x, pt_y;
    DWORD lPrivate;
} MSG;

struct win_class {
    struct win_class *next;
    WORD atom;
    char *name;
    win_wndproc wndproc;
    int wnd_extra;
};

struct win_window {
    struct win_window *next;
    struct win_class *cls;
    win_wndproc wndproc;
    void *instance;
    LONG_PTR userdata, id;
    uint8_t *extra;
    int extra_size;
};

struct msg_node {
    struct msg_node *next;
    MSG msg;
};

struct msg_queue {
    struct msg_queue *next;
    DWORD tid;
    pthread_cond_t cond;
    struct msg_node *head, *tail;
};

static pthread_mutex_t user32_lock = PTHREAD_MUTEX_INITIALIZER;
static struct win_class *classes;
static struct win_window *windows;
static struct msg_queue *queues;
static WORD next_atom = 0xC000;

static struct win_class *class_find(const char16_t *name) {
    if((uintptr_t) name < 0x10000) {
        for(struct win_class *c = classes; c; c = c->next) if(c->atom == (WORD) (uintptr_t) name) return c;
        return NULL;
    }
    char *cname = winstr_to_str(name);
    struct win_class *res = NULL;
    for(struct win_class *c = classes; c; c = c->next) if(strcmp(c->name, cname) == 0) { res = c; break; }
    free(cname);
    return res;
}

static struct win_window *window_find(void *hwnd) {
    for(struct win_window *w = windows; w; w = w->next) if((void*) w == hwnd) return w;
    return NULL;
}

//Must be called with user32_lock held
static struct msg_queue *queue_get(DWORD tid) {
    for(struct msg_queue *q = queues; q; q = q->next) if(q->tid == tid) return q;
    struct msg_queue *q = calloc(1, sizeof(*q));
    if(!q) return NULL;
    q->tid = tid;
    pthread_cond_init(&q->cond, NULL);
    q->next = queues;
    queues = q;
    return q;
}

__winfnc WORD RegisterClassExW(const WNDCLASSEXW *wc) {
    if(!wc || !wc->lpszClassName) { winerr_set_code(87); return 0; } //ERROR_INVALID_PARAMETER
    struct win_class *c = calloc(1, sizeof(*c));
    if(!c) { winerr_set_errno(); return 0; }
    c->name = (uintptr_t) wc->lpszClassName < 0x10000 ? strdup("#atom") : winstr_to_str(wc->lpszClassName);
    c->wndproc = wc->lpfnWndProc;
    c->wnd_extra = wc->cbWndExtra > 0 ? wc->cbWndExtra : 0;

    pthread_mutex_lock(&user32_lock);
    c->atom = next_atom++;
    c->next = classes;
    classes = c;
    pthread_mutex_unlock(&user32_lock);

    log_debug("RegisterClassExW('%s') -> atom 0x%04x", c->name, c->atom);
    return c->atom;
}
WINAPI(RegisterClassExW)

__winfnc BOOL UnregisterClassW(const char16_t *name, void *instance) {
    pthread_mutex_lock(&user32_lock);
    struct win_class *c = class_find(name);
    if(c) {
        struct win_class **pp = &classes;
        while(*pp && *pp != c) pp = &(*pp)->next;
        if(*pp) *pp = c->next;
        free(c->name);
        free(c);
    }
    pthread_mutex_unlock(&user32_lock);
    return c != NULL;
}
WINAPI(UnregisterClassW)

__winfnc LONG_PTR DefWindowProcW(void *hwnd, UINT msg, ULONG_PTR wparam, LONG_PTR lparam) {
    return msg == WM_NCCREATE ? 1 : 0;
}
WINAPI(DefWindowProcW)

__winfnc LONG_PTR CallWindowProcW(win_wndproc proc, void *hwnd, UINT msg, ULONG_PTR wparam, LONG_PTR lparam) {
    if(!proc) return 0;
    return proc(hwnd, msg, wparam, lparam);
}
WINAPI(CallWindowProcW)

static LONG_PTR window_send(struct win_window *w, UINT msg, ULONG_PTR wparam, LONG_PTR lparam) {
    win_wndproc proc = w->wndproc;
    if(!proc) return DefWindowProcW(w, msg, wparam, lparam);
    return proc(w, msg, wparam, lparam);
}

__winfnc void *CreateWindowExW(DWORD ex_style, const char16_t *class_name, const char16_t *window_name, DWORD style,
    int x, int y, int width, int height, void *parent, void *menu, void *instance, void *param
) {
    pthread_mutex_lock(&user32_lock);
    struct win_class *c = class_find(class_name);
    pthread_mutex_unlock(&user32_lock);
    if(!c) {
        log_warn("CreateWindowExW: unknown window class");
        winerr_set_code(1407); //ERROR_CANNOT_FIND_WND_CLASS
        return NULL;
    }

    struct win_window *w = calloc(1, sizeof(*w));
    if(!w) { winerr_set_errno(); return NULL; }
    w->cls = c;
    w->wndproc = c->wndproc;
    w->instance = instance;
    w->id = (LONG_PTR) menu;
    if(c->wnd_extra) {
        w->extra = calloc(1, c->wnd_extra);
        w->extra_size = c->wnd_extra;
    }

    pthread_mutex_lock(&user32_lock);
    w->next = windows;
    windows = w;
    pthread_mutex_unlock(&user32_lock);

    //Deliver the creation messages, like the real CreateWindowEx does
    CREATESTRUCTW cs = {
        .lpCreateParams = param, .hInstance = instance, .hMenu = menu, .hwndParent = parent,
        .cy = height, .cx = width, .y = y, .x = x, .style = (LONG) style,
        .lpszName = window_name, .lpszClass = class_name, .dwExStyle = ex_style
    };
    if(!window_send(w, WM_NCCREATE, 0, (LONG_PTR) &cs) || window_send(w, WM_CREATE, 0, (LONG_PTR) &cs) == -1) {
        log_warn("CreateWindowExW: window procedure rejected creation");
        pthread_mutex_lock(&user32_lock);
        struct win_window **pp = &windows;
        while(*pp && *pp != w) pp = &(*pp)->next;
        if(*pp) *pp = w->next;
        pthread_mutex_unlock(&user32_lock);
        free(w->extra);
        free(w);
        return NULL;
    }

    log_debug("CreateWindowExW('%s') -> %p", c->name, w);
    return w;
}
WINAPI(CreateWindowExW)

__winfnc BOOL DestroyWindow(void *hwnd) {
    pthread_mutex_lock(&user32_lock);
    struct win_window *w = window_find(hwnd);
    pthread_mutex_unlock(&user32_lock);
    if(!w) { winerr_set_code(1400); return FALSE; } //ERROR_INVALID_WINDOW_HANDLE

    window_send(w, WM_DESTROY, 0, 0);
    window_send(w, WM_NCDESTROY, 0, 0);

    pthread_mutex_lock(&user32_lock);
    struct win_window **pp = &windows;
    while(*pp && *pp != w) pp = &(*pp)->next;
    if(*pp) *pp = w->next;
    pthread_mutex_unlock(&user32_lock);

    free(w->extra);
    free(w);
    return TRUE;
}
WINAPI(DestroyWindow)

__winfnc LONG_PTR GetWindowLongPtrW(void *hwnd, int index) {
    pthread_mutex_lock(&user32_lock);
    struct win_window *w = window_find(hwnd);
    LONG_PTR val = 0;
    if(w) {
        switch(index) {
            case GWLP_WNDPROC: val = (LONG_PTR) w->wndproc; break;
            case GWLP_HINSTANCE: val = (LONG_PTR) w->instance; break;
            case GWLP_ID: val = w->id; break;
            case GWLP_USERDATA: val = w->userdata; break;
            default:
                if(index >= 0 && index + (int) sizeof(LONG_PTR) <= w->extra_size) memcpy(&val, w->extra + index, sizeof(val));
                else winerr_set_code(1413); //ERROR_INVALID_INDEX
        }
    } else winerr_set_code(1400);
    pthread_mutex_unlock(&user32_lock);
    return val;
}
WINAPI(GetWindowLongPtrW)

__winfnc LONG_PTR SetWindowLongPtrW(void *hwnd, int index, LONG_PTR new_val) {
    pthread_mutex_lock(&user32_lock);
    struct win_window *w = window_find(hwnd);
    LONG_PTR old = 0;
    if(w) {
        switch(index) {
            case GWLP_WNDPROC: old = (LONG_PTR) w->wndproc; w->wndproc = (win_wndproc) new_val; break;
            case GWLP_HINSTANCE: old = (LONG_PTR) w->instance; w->instance = (void*) new_val; break;
            case GWLP_ID: old = w->id; w->id = new_val; break;
            case GWLP_USERDATA: old = w->userdata; w->userdata = new_val; break;
            default:
                if(index >= 0 && index + (int) sizeof(LONG_PTR) <= w->extra_size) {
                    memcpy(&old, w->extra + index, sizeof(old));
                    memcpy(w->extra + index, &new_val, sizeof(new_val));
                } else winerr_set_code(1413);
        }
    } else winerr_set_code(1400);
    pthread_mutex_unlock(&user32_lock);
    return old;
}
WINAPI(SetWindowLongPtrW)

__winfnc BOOL PostThreadMessageW(DWORD tid, UINT msg, ULONG_PTR wparam, LONG_PTR lparam) {
    struct msg_node *n = calloc(1, sizeof(*n));
    if(!n) { winerr_set_errno(); return FALSE; }
    n->msg = (MSG) { .hwnd = NULL, .message = msg, .wParam = wparam, .lParam = lparam };

    pthread_mutex_lock(&user32_lock);
    struct msg_queue *q = queue_get(tid);
    if(!q) { pthread_mutex_unlock(&user32_lock); free(n); winerr_set_errno(); return FALSE; }
    if(q->tail) q->tail->next = n; else q->head = n;
    q->tail = n;
    pthread_cond_broadcast(&q->cond);
    pthread_mutex_unlock(&user32_lock);

    log_debug("PostThreadMessageW(tid=%u, msg=0x%04x)", tid, msg);
    return TRUE;
}
WINAPI(PostThreadMessageW)

__winfnc int GetMessageW(MSG *msg, void *hwnd, UINT min, UINT max) {
    pthread_mutex_lock(&user32_lock);
    struct msg_queue *q = queue_get(win_get_thread_id());
    if(!q) { pthread_mutex_unlock(&user32_lock); winerr_set_errno(); return -1; }
    while(!q->head) pthread_cond_wait(&q->cond, &user32_lock);
    struct msg_node *n = q->head;
    q->head = n->next;
    if(!q->head) q->tail = NULL;
    pthread_mutex_unlock(&user32_lock);

    *msg = n->msg;
    free(n);
    return msg->message == WM_QUIT ? 0 : 1;
}
WINAPI(GetMessageW)

__winfnc BOOL TranslateMessage(const MSG *msg) { return FALSE; }
WINAPI(TranslateMessage)

__winfnc LONG_PTR DispatchMessageW(const MSG *msg) {
    if(!msg || !msg->hwnd) return 0;
    pthread_mutex_lock(&user32_lock);
    struct win_window *w = window_find(msg->hwnd);
    pthread_mutex_unlock(&user32_lock);
    return w ? window_send(w, msg->message, msg->wParam, msg->lParam) : 0;
}
WINAPI(DispatchMessageW)

__winfnc void *BeginPaint(void *hwnd, void *paint_struct) {
    if(paint_struct) memset(paint_struct, 0, 72);
    return NULL;
}
WINAPI(BeginPaint)

__winfnc BOOL EndPaint(void *hwnd, const void *paint_struct) { return TRUE; }
WINAPI(EndPaint)

//Power/session notifications never fire here; hand out a dummy registration handle
static int power_notify_dummy;

__winfnc void *RegisterPowerSettingNotification(void *recipient, const void *power_setting_guid, DWORD flags) {
    return &power_notify_dummy;
}
WINAPI(RegisterPowerSettingNotification)

__winfnc BOOL UnregisterPowerSettingNotification(void *handle) { return TRUE; }
WINAPI(UnregisterPowerSettingNotification)

__winfnc BOOL WTSRegisterSessionNotification(void *hwnd, DWORD flags) { return TRUE; }
WINAPI(WTSRegisterSessionNotification)

__winfnc BOOL WTSUnRegisterSessionNotification(void *hwnd) { return TRUE; }
WINAPI(WTSUnRegisterSessionNotification)

//Only used if the message thread fails to exit within 30 s of WM_QUIT
__winfnc BOOL TerminateThread(HANDLE thread, DWORD exit_code) {
    log_warn("TerminateThread called - not supported, ignoring");
    winerr_set_code(50); //ERROR_NOT_SUPPORTED
    return FALSE;
}
WINAPI(TerminateThread)
