#include <assert.h>
#include <stdlib.h>
#include <time.h>
#include <sys/time.h>
#include "internal.h"

typedef struct {
    DWORD dwLowDateTime, dwHighDateTime;
} FILETIME;

__winfnc BOOL QueryPerformanceCounter(uint64_t *counter) {
    struct timespec time;
    if(clock_gettime(CLOCK_MONOTONIC, &time) != 0) {
        winerr_set_errno();
        return FALSE;
    }

    *counter = time.tv_sec * 1000000lu + time.tv_nsec;
    return TRUE;
}
WINAPI(QueryPerformanceCounter)

__winfnc DWORD GetTickCount() {
    uint64_t counter;
    if(!QueryPerformanceCounter(&counter)) { log_error("QueryPerformanceCounter failed!"); abort(); }
    return (DWORD) counter;
}
WINAPI(GetTickCount)

__winfnc void GetSystemTimeAsFileTime(FILETIME *outTime) {
    struct timeval time;
    assert(gettimeofday(&time, NULL) == 0);

    uint64_t us = time.tv_sec * 10000lu + time.tv_usec;
    outTime->dwLowDateTime =  (DWORD) ((us >>  0) & 0xffffffffu);
    outTime->dwHighDateTime = (DWORD) ((us >> 32) & 0xffffffffu);
}
WINAPI(GetSystemTimeAsFileTime)
typedef struct {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
} SYSTEMTIME;

static void fill_systemtime(SYSTEMTIME *st, bool local) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    if(local) localtime_r(&ts.tv_sec, &tm); else gmtime_r(&ts.tv_sec, &tm);
    st->wYear = (WORD) (tm.tm_year + 1900);
    st->wMonth = (WORD) (tm.tm_mon + 1);
    st->wDayOfWeek = (WORD) tm.tm_wday;
    st->wDay = (WORD) tm.tm_mday;
    st->wHour = (WORD) tm.tm_hour;
    st->wMinute = (WORD) tm.tm_min;
    st->wSecond = (WORD) tm.tm_sec;
    st->wMilliseconds = (WORD) (ts.tv_nsec / 1000000);
}

__winfnc void GetSystemTime(SYSTEMTIME *st) { if(st) fill_systemtime(st, false); }
WINAPI(GetSystemTime)
