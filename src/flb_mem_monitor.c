/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2026 The Fluent Bit Authors
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_mem_monitor.h>

#ifdef FLB_HAVE_METRICS
#include <fluent-bit/flb_metrics.h>
#endif

#include <cfl/cfl_time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <inttypes.h>
#include <math.h>

#ifdef __linux__
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#endif

#if !defined(FLB_HAVE_JEMALLOC) && defined(__GLIBC__)
#include <malloc.h>
#endif

#define MEM_MONITOR_PATH_MAX        4096

struct memory_ceiling {
    char cgroup_dir[MEM_MONITOR_PATH_MAX];
    uint64_t system;
    uint64_t cgroup;
    int unified;
};

/* a control group value this large means that no limit has been set */
#define MEM_MONITOR_CGROUP_NO_LIMIT 0x7000000000000000ULL

const char *flb_mem_monitor_state_name(int state)
{
    switch (state) {
    case FLB_MEM_MONITOR_NORMAL:
        return "normal";
    case FLB_MEM_MONITOR_RECLAIM:
        return "reclaim";
    case FLB_MEM_MONITOR_THROTTLE:
        return "throttle";
    case FLB_MEM_MONITOR_REFUSE:
        return "refuse";
    }

    return "unknown";
}

/* Service sizes and intervals accept decimal numbers with optional whitespace. */
static int parse_number(const char *value, long double *number, const char **suffix)
{
    char *end;
    const char *p;

    while (isspace((unsigned char) *value)) {
        value++;
    }
    errno = 0;
    *number = strtold(value, &end);
    if (errno != 0 || end == value || !isfinite(*number) || *number <= 0) {
        return -1;
    }
    for (p = value; p < end; p++) {
        if (!isdigit((unsigned char) *p) && *p != '.') {
            return -1;
        }
    }
    while (isspace((unsigned char) *end)) {
        end++;
    }
    *suffix = end;
    return 0;
}

static int parse_size(const char *value, uint64_t total, int max_percent, uint64_t *out)
{
    const char *end;
    long double number;
    unsigned int scale = 1;

    if (value == NULL || out == NULL || parse_number(value, &number, &end) != 0) {
        return -1;
    }

    if (*end == '%') {
        end++;
        if (number > max_percent || total == 0) {
            return -1;
        }
        number = number * (long double) total / 100;
    }
    else {
        switch (toupper((unsigned char) *end)) {
        case 'K':
            scale = 1000;
            break;
        case 'M':
            scale = 1000000;
            break;
        case 'G':
            scale = 1000000000;
            break;
        }
        if (scale > 1) {
            end++;
            if (*end == 'B' || *end == 'b') {
                end++;
            }
        }
        number *= scale;
        if (number >= 9223372036854775808.0L) {
            return -1;
        }
    }

    while (isspace((unsigned char) *end)) {
        end++;
    }
    if (*end != '\0' || number < 1) {
        return -1;
    }

    *out = number >= (long double) UINT64_MAX ? UINT64_MAX : (uint64_t) number;
    return 0;
}

int flb_mem_monitor_parse_size(const char *value, uint64_t total, uint64_t *out)
{
    return parse_size(value, total, 100, out);
}

#ifdef __linux__
static int read_uint64_file(const char *path, uint64_t *out)
{
    char *end;
    char buf[64];
    FILE *fp;
    unsigned long long value;

    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    if (fgets(buf, sizeof(buf), fp) == NULL || strlen(buf) == sizeof(buf) - 1) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    if (!isdigit((unsigned char) buf[0])) {
        return -1;
    }
    errno = 0;
    value = strtoull(buf, &end, 10);
    if (errno != 0 || end == buf) {
        /* not a number, e.g: 'max' */
        return -1;
    }
    while (isspace((unsigned char) *end)) {
        end++;
    }
    if (*end != '\0') {
        return -1;
    }

    *out = (uint64_t) value;
    return 0;
}

/*
 * Walk a control group directory up to 'base' and keep the lowest limit
 * found in 'file_name': a parent group can be more restrictive than the
 * group the process lives in.
 */
static int cgroup_walk_limit(const char *base, const char *path,
                             const char *file_name, uint64_t *limit,
                             char *limit_dir)
{
    int ret;
    int found = FLB_FALSE;
    char *sep;
    char dir[MEM_MONITOR_PATH_MAX];
    char file[MEM_MONITOR_PATH_MAX + 64];
    size_t base_len;
    uint64_t value;
    uint64_t lowest = 0;
    struct stat st;

    base_len = strlen(base);

    ret = snprintf(dir, sizeof(dir), "%s%s", base, path);
    if (ret < 0 || (size_t) ret >= sizeof(dir)) {
        return -1;
    }

    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }

    while (1) {
        snprintf(file, sizeof(file), "%s/%s", dir, file_name);

        ret = read_uint64_file(file, &value);
        if (ret == 0 && value < MEM_MONITOR_CGROUP_NO_LIMIT) {
            if (found == FLB_FALSE || value < lowest) {
                lowest = value;
                memcpy(limit_dir, dir, strlen(dir) + 1);
            }
            found = FLB_TRUE;
        }

        if (strlen(dir) <= base_len) {
            break;
        }

        sep = strrchr(dir, '/');
        if (sep == NULL || (size_t) (sep - dir) < base_len) {
            break;
        }
        *sep = '\0';
    }

    if (found == FLB_FALSE) {
        return -1;
    }

    *limit = lowest;
    return 0;
}

static int cgroup_controller_matches(const char *list, const char *controller)
{
    const char *match;
    size_t length = strlen(controller);

    match = list;
    while ((match = strstr(match, controller)) != NULL) {
        if ((match == list || match[-1] == ',') &&
            (match[length] == ',' || match[length] == '\0')) {
            return FLB_TRUE;
        }
        match += length;
    }
    return FLB_FALSE;
}

static void mountinfo_unescape(char *path)
{
    char *out = path;

    while (*path != '\0') {
        if (*path == '\\' && path[1] >= '0' && path[1] <= '3' &&
            path[2] >= '0' && path[2] <= '7' &&
            path[3] >= '0' && path[3] <= '7') {
            *out++ = (path[1] - '0') * 64 + (path[2] - '0') * 8 + path[3] - '0';
            path += 4;
        }
        else {
            *out++ = *path++;
        }
    }
    *out = '\0';
}

static int cgroup_mount_limit(FILE *mounts, const char *path, int unified,
                              uint64_t *limit, char *limit_dir)
{
    char *line = NULL;
    char *fields;
    const char *relative;
    char root[MEM_MONITOR_PATH_MAX];
    char mount[MEM_MONITOR_PATH_MAX];
    char filesystem[32];
    char options[256];
    char candidate[MEM_MONITOR_PATH_MAX];
    size_t capacity = 0;
    size_t root_len;
    uint64_t value;
    int found = FLB_FALSE;

    if (strstr(path, "/../") != NULL ||
        (strlen(path) >= 3 && strcmp(path + strlen(path) - 3, "/..") == 0)) {
        return -1;
    }

    rewind(mounts);
    while (getline(&line, &capacity, mounts) >= 0) {
        fields = strstr(line, " - ");
        if (fields == NULL ||
            sscanf(fields + 3, "%31s %*s %255s", filesystem, options) != 2 ||
            sscanf(line, "%*s %*s %*s %4095s %4095s", root, mount) != 2) {
            continue;
        }
        if (unified ? strcmp(filesystem, "cgroup2") != 0 :
            (strcmp(filesystem, "cgroup") != 0 ||
             !cgroup_controller_matches(options, "memory"))) {
            continue;
        }

        mountinfo_unescape(root);
        mountinfo_unescape(mount);
        root_len = strlen(root);
        relative = path;
        if (root_len > 1) {
            if (strncmp(path, root, root_len) != 0 ||
                (path[root_len] != '/' && path[root_len] != '\0')) {
                continue;
            }
            relative = path + root_len;
        }
        if (strcmp(relative, "/") == 0) {
            relative++;
        }
        if (cgroup_walk_limit(mount, relative,
                              unified ? "memory.max" : "memory.limit_in_bytes",
                              &value, candidate) == 0 &&
            (!found || value < *limit)) {
            *limit = value;
            memcpy(limit_dir, candidate, strlen(candidate) + 1);
            found = FLB_TRUE;
        }
    }
    free(line);
    return found ? 0 : -1;
}
#endif

static int resolve_cgroup_limit(const char *proc_cgroup_path, const char *mountinfo_path,
                                uint64_t *limit, char *limit_dir, int *is_unified)
{
#ifdef __linux__
    int ret;
    int found = FLB_FALSE;
    char *path;
    char *controllers;
    char *line = NULL;
    char candidate[MEM_MONITOR_PATH_MAX];
    size_t capacity = 0;
    size_t len;
    uint64_t value;
    uint64_t lowest = 0;
    FILE *fp;
    FILE *mounts;
    int unified;

    if (proc_cgroup_path == NULL || mountinfo_path == NULL || limit == NULL) {
        return -1;
    }

    fp = fopen(proc_cgroup_path, "r");
    if (fp == NULL) {
        return -1;
    }
    mounts = fopen(mountinfo_path, "r");
    if (mounts == NULL) {
        fclose(fp);
        return -1;
    }

    /* every line has the format 'hierarchy-id:controllers:path' */
    while (getline(&line, &capacity, fp) >= 0) {
        len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }

        controllers = strchr(line, ':');
        if (controllers == NULL) {
            continue;
        }
        controllers++;

        path = strchr(controllers, ':');
        if (path == NULL) {
            continue;
        }
        *path++ = '\0';

        if (path[0] != '/') {
            continue;
        }

        unified = controllers[0] == '\0';
        if (!unified && !cgroup_controller_matches(controllers, "memory")) {
            continue;
        }
        ret = cgroup_mount_limit(mounts, path, unified, &value, candidate);

        if (ret == 0) {
            if (found == FLB_FALSE || value < lowest) {
                lowest = value;
                memcpy(limit_dir, candidate, strlen(candidate) + 1);
                *is_unified = unified;
            }
            found = FLB_TRUE;
        }
    }
    free(line);
    fclose(fp);
    fclose(mounts);

    if (found == FLB_FALSE) {
        return -1;
    }

    *limit = lowest;
    return 0;
#else
    (void) proc_cgroup_path;
    (void) mountinfo_path;
    (void) limit;
    (void) limit_dir;
    (void) is_unified;

    return -1;
#endif
}

int flb_mem_monitor_cgroup_limit(const char *proc_cgroup_path,
                                 const char *mountinfo_path, uint64_t *limit)
{
    char limit_dir[MEM_MONITOR_PATH_MAX];
    int is_unified;

    return resolve_cgroup_limit(proc_cgroup_path, mountinfo_path, limit, limit_dir, &is_unified);
}

static uint64_t resolve_system_limit(struct memory_ceiling *ceiling)
{
#ifdef __linux__
    struct sysinfo info;

    if (sysinfo(&info) == 0) {
        ceiling->system = (uint64_t) info.totalram * (uint64_t) info.mem_unit;
    }
    if (resolve_cgroup_limit("/proc/self/cgroup", "/proc/self/mountinfo",
                            &ceiling->cgroup, ceiling->cgroup_dir, &ceiling->unified) == 0 &&
        (ceiling->system == 0 || ceiling->cgroup < ceiling->system)) {
        return ceiling->cgroup;
    }
#endif
    return ceiling->system;
}

int flb_mem_monitor_system_limit(uint64_t *limit)
{
    struct memory_ceiling ceiling = {0};

    if (limit == NULL) {
        return -1;
    }

    *limit = resolve_system_limit(&ceiling);
    return *limit > 0 || ceiling.cgroup_dir[0] != '\0' ? 0 : -1;
}

/*
 * Anonymous resident memory: resident pages minus the ones backed by files
 * or shared memory. File backed pages (e.g: filesystem chunks mapped in
 * memory) are left out on purpose, the kernel can reclaim them on demand.
 */
#ifdef __linux__
static int read_statm(int fd, long page_size, uint64_t *usage)
{
    ssize_t bytes;
    char buf[256];
    uint64_t resident;
    uint64_t shared;

    if (fd < 0 || page_size <= 0) {
        return -1;
    }

    do {
        bytes = pread(fd, buf, sizeof(buf) - 1, 0);
    } while (bytes < 0 && errno == EINTR);

    if (bytes <= 0) {
        return -1;
    }
    buf[bytes] = '\0';
    if (sscanf(buf, "%*s %" SCNu64 " %" SCNu64, &resident, &shared) != 2 ||
        shared > resident || resident - shared > UINT64_MAX / page_size) {
        return -1;
    }

    *usage = (resident - shared) * page_size;
    return 0;
}
#endif

int flb_mem_monitor_process_usage(uint64_t *usage)
{
#ifdef __linux__
    int fd;
    int ret;

    if (usage == NULL) {
        return -1;
    }

    fd = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ret = read_statm(fd, sysconf(_SC_PAGESIZE), usage);
    close(fd);
    return ret;
#else
    (void) usage;
    return -1;
#endif
}

static int cb_usage_default(struct flb_mem_monitor *mm, uint64_t *usage)
{
#ifdef __linux__
    if (mm->statm_fd >= 0) {
        return read_statm(mm->statm_fd, mm->page_size, usage);
    }
#else
    (void) mm;
#endif
    return flb_mem_monitor_process_usage(usage);
}

/* Ask the allocator to give unused memory back to the operating system */
static int cb_reclaim_default(struct flb_mem_monitor *mm)
{
#if defined(FLB_HAVE_JEMALLOC)
    char name[64];

    (void) mm;

    snprintf(name, sizeof(name), "arena.%u.purge", (unsigned int) MALLCTL_ARENAS_ALL);
    if (mallctl(name, NULL, NULL, NULL, 0) != 0) {
        return -1;
    }

    return 0;
#elif defined(__GLIBC__)
    (void) mm;

    if (malloc_trim(0) != 1) {
        return -1;
    }

    return 0;
#else
    (void) mm;

    return -1;
#endif
}

int flb_mem_monitor_set_limits(struct flb_mem_monitor *mm,
                               uint64_t limit, uint64_t spike_reserve)
{
    if (mm == NULL || limit == 0 || spike_reserve == 0) {
        return -1;
    }

    if (spike_reserve > limit / 2) {
        return -1;
    }

    mm->limit = limit;
    mm->spike_reserve = spike_reserve;

    /*
     * All thresholds derive from the spike reserve, with the default
     * reserve (20% of the limit) they are placed at 70%, 80% and 95%.
     */
    mm->threshold_throttle = limit - spike_reserve;
    mm->threshold_reclaim = mm->threshold_throttle - (spike_reserve / 2);
    mm->threshold_refuse = limit - (spike_reserve / 4);
    mm->hysteresis = spike_reserve / 4;

    return 0;
}

static uint64_t state_threshold(struct flb_mem_monitor *mm, int state)
{
    switch (state) {
    case FLB_MEM_MONITOR_RECLAIM:
        return mm->threshold_reclaim;
    case FLB_MEM_MONITOR_THROTTLE:
        return mm->threshold_throttle;
    case FLB_MEM_MONITOR_REFUSE:
        return mm->threshold_refuse;
    }

    return 0;
}

int flb_mem_monitor_state_next(struct flb_mem_monitor *mm, int state,
                               uint64_t usage)
{
    int target;

    if (usage >= mm->threshold_refuse) {
        target = FLB_MEM_MONITOR_REFUSE;
    }
    else if (usage >= mm->threshold_throttle) {
        target = FLB_MEM_MONITOR_THROTTLE;
    }
    else if (usage >= mm->threshold_reclaim) {
        target = FLB_MEM_MONITOR_RECLAIM;
    }
    else {
        target = FLB_MEM_MONITOR_NORMAL;
    }

    /* escalate right away */
    if (target >= state) {
        return target;
    }

    /*
     * Step down one state at a time, and only once the usage is below the
     * entry threshold of that state by the hysteresis margin. This avoids
     * flapping when the usage sits right on a threshold.
     */
    while (state > target && usage < state_threshold(mm, state) - mm->hysteresis) {
        state--;
    }

    return state;
}

static int input_should_pause(struct flb_input_instance *ins, int state)
{
    /* internal inputs (e.g: emitters) only relay data of the other inputs */
    if (ins->p == NULL || (ins->p->flags & FLB_INPUT_PRIVATE) != 0) {
        return FLB_FALSE;
    }

    if (state >= FLB_MEM_MONITOR_REFUSE) {
        return FLB_TRUE;
    }

    /*
     * Network servers are the last ones to be paused: their senders might
     * not be able to hold the data, while the other inputs can simply read
     * it later from the source.
     */
    if (state >= FLB_MEM_MONITOR_THROTTLE &&
        (ins->p->flags & (FLB_INPUT_NET_SERVER | FLB_INPUT_MEMORY_TELEMETRY)) == 0) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static void inputs_apply_state(struct flb_mem_monitor *mm, int startup)
{
    int paused = 0;
    int was_paused;
    int should_pause;
    struct mk_list *head;
    struct flb_input_instance *ins;
    struct flb_config *config = mm->config;

    mk_list_foreach(head, &config->inputs) {
        ins = mk_list_entry(head, struct flb_input_instance, _head);

        if (ins->p == NULL) {
            continue;
        }
        was_paused = flb_input_memory_paused(ins);
        should_pause = input_should_pause(ins, mm->state);
        if (startup) {
            /* flb_input_collectors_start dispatches the callback after START. */
            cfl_atomic_store(&ins->mem_monitor_paused, should_pause);
        }
        else if (flb_input_set_memory_pause(ins, should_pause) != 0) {
            flb_warn("[mem monitor] could not %s input %s",
                     should_pause ? "pause" : "resume", flb_input_name(ins));
        }
        if (flb_input_memory_paused(ins)) {
            paused++;
            if (!was_paused) {
                flb_warn("[mem monitor] input %s gated (memory pressure)", flb_input_name(ins));
            }
        }
        else if (was_paused) {
            flb_info("[mem monitor] memory pressure cleared for input %s", flb_input_name(ins));
        }
    }

    mm->paused_inputs = paused;
}

static uint64_t monitor_now(void)
{
#ifdef __linux__
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t) ts.tv_sec * FLB_NSEC_IN_SEC + ts.tv_nsec;
#else
    return cfl_time_now();
#endif
}

static void reclaim_try(struct flb_mem_monitor *mm, uint64_t now)
{
    int ret;
    uint64_t before;
    uint64_t after;

    if (mm->cb_reclaim == NULL || now == 0) {
        return;
    }
    if (mm->reclaim_last != 0 && now >= mm->reclaim_last &&
        now - mm->reclaim_last < mm->reclaim_interval) {
        return;
    }

    before = mm->usage;
    mm->reclaim_last = now;
    mm->reclaim_count++;

    ret = mm->cb_reclaim(mm);
    if (ret == 0 && mm->cb_usage(mm, &after) == 0) {
        mm->usage = after;

        /* an effective reclaim released at least 1% of the limit */
        if (before > after && before - after >= mm->limit / 100) {
            mm->reclaim_interval = FLB_MEM_MONITOR_RECLAIM_INTERVAL_MIN;
            return;
        }
    }

    /* nothing relevant was released: wait longer before trying again */
    mm->reclaim_interval *= 2;
    if (mm->reclaim_interval > FLB_MEM_MONITOR_RECLAIM_INTERVAL_MAX) {
        mm->reclaim_interval = FLB_MEM_MONITOR_RECLAIM_INTERVAL_MAX;
    }
}

/*
 * Allocators may retain pages after all work has drained. If usage settles
 * inside the hysteresis band, require sustained headroom instead of leaving
 * producers paused indefinitely. A new high or a missing sample resets it.
 */
static int recovery_check(struct flb_mem_monitor *mm, int next, uint64_t now)
{
    if (next != mm->state || next < FLB_MEM_MONITOR_THROTTLE ||
        mm->usage >= state_threshold(mm, next)) {
        mm->recovery_since = 0;
    }
    else if (mm->recovery_since == 0 || now < mm->recovery_since) {
        mm->recovery_since = now;
    }
    else if (now - mm->recovery_since >= FLB_MEM_MONITOR_RECOVERY_INTERVAL) {
        mm->recovery_since = 0;
        return next - 1;
    }

    return next;
}

static void publish_sample(struct flb_mem_monitor *mm)
{
#ifdef FLB_HAVE_METRICS
    pthread_mutex_lock(&mm->snapshot_lock);
    mm->snapshot.usage = mm->usage;
    mm->snapshot.state = mm->state;
    mm->snapshot.paused_inputs = mm->paused_inputs;
    mm->snapshot.reclaims = mm->reclaim_count;
    mm->snapshot.sample_errors = mm->sample_errors;
    pthread_mutex_unlock(&mm->snapshot_lock);
#else
    (void) mm;
#endif
}

static int monitor_check(struct flb_mem_monitor *mm, int startup)
{
    int ret;
    int next;
    char usage_str[32];
    char limit_str[32];
    uint64_t usage;
    uint64_t now;
    struct flb_config *config;

    if (mm == NULL || mm->enabled == FLB_FALSE) {
        return 0;
    }

    /* once the service is stopping the engine owns the inputs state */
    config = mm->config;
    if (config->is_running == FLB_FALSE || config->is_ingestion_active == FLB_FALSE ||
        config->is_shutting_down == FLB_TRUE) {
        return 0;
    }

    ret = mm->cb_usage(mm, &usage);
    if (ret != 0) {
        if (!mm->sample_failed) {
            flb_warn("[mem monitor] cannot sample process memory, retaining the last state");
        }
        mm->sample_failed = FLB_TRUE;
        mm->sample_errors++;
        mm->recovery_since = 0;
        inputs_apply_state(mm, startup);
        publish_sample(mm);
        return -1;
    }
    if (mm->sample_failed) {
        flb_info("[mem monitor] process memory sampling recovered");
        mm->sample_failed = FLB_FALSE;
    }
    mm->usage = usage;

    next = flb_mem_monitor_state_next(mm, mm->state, usage);
    if (next >= FLB_MEM_MONITOR_RECLAIM) {
        now = monitor_now();
        reclaim_try(mm, now);
        usage = mm->usage;
        next = flb_mem_monitor_state_next(mm, mm->state, usage);
        next = recovery_check(mm, next, now);
    }
    if (next != mm->state) {
        mm->recovery_since = 0;
        flb_utils_bytes_to_human_readable_size((size_t) usage,
                                               usage_str, sizeof(usage_str));
        flb_utils_bytes_to_human_readable_size((size_t) mm->limit,
                                               limit_str, sizeof(limit_str));

        if (next > mm->state) {
            flb_warn("[mem monitor] state changed from '%s' to '%s' "
                     "(usage=%s, limit=%s)",
                     flb_mem_monitor_state_name(mm->state),
                     flb_mem_monitor_state_name(next), usage_str, limit_str);
        }
        else {
            flb_info("[mem monitor] state changed from '%s' to '%s' "
                     "(usage=%s, limit=%s)",
                     flb_mem_monitor_state_name(mm->state),
                     flb_mem_monitor_state_name(next), usage_str, limit_str);
        }
        mm->state = next;
    }

    inputs_apply_state(mm, startup);
    publish_sample(mm);

    return 0;
}

int flb_mem_monitor_check(struct flb_mem_monitor *mm)
{
    return monitor_check(mm, FLB_FALSE);
}

static void cb_mem_monitor_check(struct flb_config *config, void *data)
{
    (void) config;

    flb_mem_monitor_check((struct flb_mem_monitor *) data);
}

#ifdef FLB_HAVE_METRICS
static int add_gauge(struct cmt *cmt, uint64_t ts, char *name, char *help, double value)
{
    struct cmt_gauge *gauge;

    gauge = cmt_gauge_create(cmt, "fluentbit", "memory", name, help, 0, NULL);
    if (gauge == NULL) {
        return -1;
    }
    return cmt_gauge_set(gauge, ts, value, 0, NULL);
}

static int add_counter(struct cmt *cmt, uint64_t ts, char *name, char *help, uint64_t value)
{
    struct cmt_counter *counter;

    counter = cmt_counter_create(cmt, "fluentbit", "memory", name, help, 0, NULL);
    if (counter == NULL) {
        return -1;
    }
    return cmt_counter_set(counter, ts, (double) value, 0, NULL);
}

int flb_mem_monitor_metrics_add(struct flb_mem_monitor *mm, struct cmt *cmt)
{
    struct flb_mem_monitor_snapshot sample;
    double pressure = 0.0;
    uint64_t ts;
    uint64_t limit = 0;
#ifdef __linux__
    uint64_t usage;
#endif

    if (mm == NULL || cmt == NULL) {
        return -1;
    }

    /* Hold the lock only for the copy. Scrapes never mutate the monitor. */
    pthread_mutex_lock(&mm->snapshot_lock);
    sample = mm->snapshot;
    pthread_mutex_unlock(&mm->snapshot_lock);

    if (mm->enabled) {
        limit = mm->limit;
        pressure = (double) sample.usage / (double) limit;
    }
    else if (mm->cb_usage(mm, &sample.usage) != 0) {
        /* No periodic sampler and no process reading on this platform. */
        return 0;
    }

    ts = cfl_time_now();
    if (add_gauge(cmt, ts, "usage_bytes", "Process anonymous resident memory in bytes.",
                  (double) sample.usage) != 0 ||
        add_gauge(cmt, ts, "limit_bytes", "Configured memory budget in bytes, zero if unset.",
                  (double) limit) != 0 ||
        add_gauge(cmt, ts, "pressure", "Memory usage divided by the budget.", pressure) != 0 ||
        add_gauge(cmt, ts, "state", "0=normal, 1=reclaim, 2=throttle, 3=refuse.",
                  sample.state) != 0 ||
        add_gauge(cmt, ts, "paused_inputs", "Inputs gated by the memory monitor.",
                  sample.paused_inputs) != 0 ||
        add_counter(cmt, ts, "reclaims_total", "Allocator reclaim attempts.",
                    sample.reclaims) != 0 ||
        add_counter(cmt, ts, "sample_errors_total", "Failed periodic memory readings.",
                    sample.sample_errors) != 0) {
        return -1;
    }

#ifdef __linux__
    if (mm->cgroup_usage_path != NULL) {
        if (add_gauge(cmt, ts, "cgroup_limit_bytes", "Limit of the limiting cgroup in bytes.",
                      (double) mm->cgroup_limit) != 0) {
            return -1;
        }
        if (read_uint64_file(mm->cgroup_usage_path, &usage) == 0 &&
            add_gauge(cmt, ts, "cgroup_usage_bytes", "Memory charged to the limiting cgroup.",
                      (double) usage) != 0) {
            return -1;
        }
    }
#endif
    return 0;
}
#endif

/* Resolve the service properties into the limits used by the monitor */
static int config_resolve(struct flb_mem_monitor *mm, struct flb_config *config,
                          struct memory_ceiling *ceiling, uint64_t *total)
{
    int ret;
    long double interval = FLB_MEM_MONITOR_CHECK_INTERVAL;
    const char *end;
    uint64_t limit;
    uint64_t reserve;

    if (config->mem_check_interval != NULL) {
        if (parse_number(config->mem_check_interval, &interval, &end) != 0 ||
            *end != '\0' || interval > INT_MAX / 1000.0L) {
            flb_error("[mem monitor] invalid memory.check_interval value '%s'",
                      config->mem_check_interval);
            return -1;
        }
    }
    if (interval < FLB_MEM_MONITOR_CHECK_INTERVAL_MIN) {
        interval = FLB_MEM_MONITOR_CHECK_INTERVAL_MIN;
    }
    mm->check_interval_ms = (int) (interval * 1000.0L);

    if (config->mem_limit == NULL) {
        /* Validate the syntax even when there is no budget to apply it to. */
        if (config->mem_spike_reserve != NULL &&
            parse_size(config->mem_spike_reserve, UINT64_MAX,
                       FLB_MEM_MONITOR_SPIKE_RESERVE_MAX, &reserve) != 0) {
            flb_error("[mem monitor] invalid memory.spike_reserve value '%s'",
                      config->mem_spike_reserve);
            return -1;
        }
        return 0;
    }

    /* unknown on platforms without support, percentages cannot be used there */
    *total = resolve_system_limit(ceiling);

    ret = flb_mem_monitor_parse_size(config->mem_limit, *total, &limit);
    if (ret != 0) {
        flb_error("[mem monitor] invalid memory.limit value '%s'",
                  config->mem_limit);
        return -1;
    }

    if (config->mem_spike_reserve != NULL) {
        ret = parse_size(config->mem_spike_reserve, limit,
                         FLB_MEM_MONITOR_SPIKE_RESERVE_MAX, &reserve);
        if (ret != 0) {
            flb_error("[mem monitor] invalid memory.spike_reserve value '%s'",
                      config->mem_spike_reserve);
            return -1;
        }
    }
    else {
        reserve = limit / 5;
    }

    ret = flb_mem_monitor_set_limits(mm, limit, reserve);
    if (ret != 0) {
        flb_error("[mem monitor] memory.spike_reserve must be greater than zero "
                  "and not exceed %d%% of memory.limit",
                  FLB_MEM_MONITOR_SPIKE_RESERVE_MAX);
        return -1;
    }

    return 0;
}

int flb_mem_monitor_config_validate(struct flb_config *config)
{
    struct flb_mem_monitor mm = {0};
    struct memory_ceiling ceiling = {0};
    uint64_t total = 0;

    if (config == NULL || config_resolve(&mm, config, &ceiling, &total) != 0) {
        return -1;
    }
#ifdef __linux__
    if (config->mem_limit && flb_mem_monitor_process_usage(&mm.usage) != 0) {
        flb_error("[mem monitor] memory.limit requires readable /proc/self/statm");
        return -1;
    }
#endif
    return 0;
}

static int config_apply(struct flb_mem_monitor *mm, struct flb_config *config)
{
    int ret;
    char limit_str[32];
    char throttle_str[32];
    char refuse_str[32];
    struct memory_ceiling ceiling = {0};
    uint64_t total = 0;
    uint64_t usage;
#if defined(FLB_HAVE_METRICS) && defined(__linux__)
    char path[MEM_MONITOR_PATH_MAX + 64];
#endif

    ret = config_resolve(mm, config, &ceiling, &total);
    if (ret != 0) {
        return -1;
    }
    if (config->mem_limit == NULL) {
        if (config->mem_spike_reserve != NULL) {
            flb_warn("[mem monitor] memory.spike_reserve has no effect without memory.limit");
        }
        return 0;
    }

    if (ceiling.cgroup_dir[0] != '\0') {
        flb_info("[mem monitor] cgroup v%d memory limit=%" PRIu64 " bytes at %s",
                 ceiling.unified ? 2 : 1, ceiling.cgroup, ceiling.cgroup_dir);
    }
    else if (total > 0 && strchr(config->mem_limit, '%') != NULL) {
        flb_info("[mem monitor] using physical memory (%" PRIu64
                 " bytes) as the percentage base; no finite cgroup limit found", total);
    }
#if defined(FLB_HAVE_METRICS) && defined(__linux__)
    if (ceiling.cgroup_dir[0] != '\0') {
        snprintf(path, sizeof(path), "%s/%s", ceiling.cgroup_dir,
                 ceiling.unified ? "memory.current" : "memory.usage_in_bytes");
        mm->cgroup_usage_path = flb_strdup(path);
        if (mm->cgroup_usage_path == NULL) {
            return -1;
        }
        mm->cgroup_limit = ceiling.cgroup;
    }
#endif

#ifdef __linux__
    /* Keep sampling even when the process runs out of file descriptors. */
    mm->page_size = sysconf(_SC_PAGESIZE);
    mm->statm_fd = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
    if (mm->statm_fd < 0 || mm->cb_usage(mm, &usage) != 0) {
        flb_error("[mem monitor] memory.limit requires readable /proc/self/statm");
        return -1;
    }
#else
    flb_warn("[mem monitor] memory.limit requires Linux and will not be enforced");
    return 0;
#endif
    mm->usage = usage;
    mm->enabled = FLB_TRUE;
    publish_sample(mm);

    flb_utils_bytes_to_human_readable_size((size_t) mm->limit,
                                           limit_str, sizeof(limit_str));
    flb_utils_bytes_to_human_readable_size((size_t) mm->threshold_throttle,
                                           throttle_str, sizeof(throttle_str));
    flb_utils_bytes_to_human_readable_size((size_t) mm->threshold_refuse,
                                           refuse_str, sizeof(refuse_str));

    flb_info("[mem monitor] limit=%s, throttle at %s, refuse at %s, "
             "check_interval=%dms",
             limit_str, throttle_str, refuse_str, mm->check_interval_ms);

    if (total > 0 && mm->limit > total) {
        flb_warn("[mem monitor] memory.limit is higher than the memory "
                 "available to the process");
    }

    if (usage >= mm->threshold_throttle) {
        flb_warn("[mem monitor] memory usage at startup is already over the "
                 "throttle threshold, memory.limit might be too low");
    }

    return 0;
}

struct flb_mem_monitor *flb_mem_monitor_create(struct flb_config *config)
{
    int ret;
    struct flb_mem_monitor *mm;

    if (config == NULL) {
        return NULL;
    }

    mm = flb_calloc(1, sizeof(struct flb_mem_monitor));
    if (mm == NULL) {
        flb_errno();
        return NULL;
    }

#ifdef __linux__
    mm->statm_fd = -1;
#endif
    mm->config = config;
    mm->enabled = FLB_FALSE;
    mm->state = FLB_MEM_MONITOR_NORMAL;
    mm->cb_usage = cb_usage_default;
    mm->cb_reclaim = cb_reclaim_default;
    mm->reclaim_interval = FLB_MEM_MONITOR_RECLAIM_INTERVAL_MIN;

#ifdef FLB_HAVE_METRICS
    if (pthread_mutex_init(&mm->snapshot_lock, NULL) != 0) {
        flb_error("[mem monitor] could not initialize metrics lock");
        flb_free(mm);
        return NULL;
    }
#endif

    ret = config_apply(mm, config);
    if (ret != 0) {
        flb_mem_monitor_destroy(mm);
        return NULL;
    }

    return mm;
}

int flb_mem_monitor_start(struct flb_mem_monitor *mm)
{
    int ret;

    if (mm == NULL || mm->enabled == FLB_FALSE || mm->timer != NULL) {
        return 0;
    }
    if (mm->config->sched == NULL) {
        return -1;
    }

    ret = flb_sched_timer_cb_create(mm->config->sched, FLB_SCHED_TIMER_CB_PERM,
                                    mm->check_interval_ms,
                                    cb_mem_monitor_check, mm, &mm->timer);
    if (ret == -1) {
        flb_error("[mem monitor] could not schedule the periodic check");
        mm->timer = NULL;
        return -1;
    }

    if (monitor_check(mm, FLB_TRUE) != 0) {
        flb_sched_timer_cb_destroy(mm->timer);
        mm->timer = NULL;
        return -1;
    }
    return 0;
}

void flb_mem_monitor_destroy(struct flb_mem_monitor *mm)
{
    if (mm == NULL) {
        return;
    }

    if (mm->timer != NULL) {
        flb_sched_timer_cb_destroy(mm->timer);
        mm->timer = NULL;
    }

#ifdef __linux__
    if (mm->statm_fd >= 0) {
        close(mm->statm_fd);
    }
#endif
#ifdef FLB_HAVE_METRICS
    flb_free(mm->cgroup_usage_path);
    pthread_mutex_destroy(&mm->snapshot_lock);
#endif

    flb_free(mm);
}
