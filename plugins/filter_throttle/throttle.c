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
#include <fluent-bit/flb_filter.h>
#include <fluent-bit/flb_filter_plugin.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <fluent-bit/flb_log_event_encoder.h>
#include <msgpack.h>
#include "stdlib.h"

#include "throttle.h"
#include "window.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <sys/types.h>


static bool apply_suffix (double *x, char suffix_char)
{
  int multiplier;

  switch (suffix_char)
    {
    case 0:
    case 's':
      multiplier = 1;
      break;
    case 'm':
      multiplier = 60;
      break;
    case 'h':
      multiplier = 60 * 60;
      break;
    case 'd':
      multiplier = 60 * 60 * 24;
      break;
    default:
      return false;
    }

  *x *= multiplier;

  return true;
}


/* Match the clock used for timed waits to the condition variable. */
#if defined(CLOCK_MONOTONIC) && !defined(FLB_SYSTEM_WINDOWS) && !defined(FLB_SYSTEM_MACOS)
#define THROTTLE_MONOTONIC_WAIT
#endif

static int ticker_wakeup_init(pthread_cond_t *wakeup)
{
#ifdef THROTTLE_MONOTONIC_WAIT
    int ret;
    pthread_condattr_t attr;

    ret = pthread_condattr_init(&attr);
    if (ret != 0) {
        return ret;
    }

    ret = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (ret == 0) {
        ret = pthread_cond_init(wakeup, &attr);
    }
    pthread_condattr_destroy(&attr);
    return ret;
#else
    return pthread_cond_init(wakeup, NULL);
#endif
}

static void *time_ticker(void *args)
{
    struct flb_time ftm;
    struct timespec deadline;
    long timestamp;
    struct flb_filter_throttle_ctx *ctx = args;
    int ret;

    pthread_mutex_lock(&ctx->hash->result_mutex);
    while (!ctx->ticker_data.stop) {
        flb_time_get(&ftm);
        timestamp = flb_time_to_double(&ftm);
        window_add(ctx->hash, timestamp, 0);

        ctx->hash->current_timestamp = timestamp;

        if (ctx->print_status) {
            flb_plg_info(ctx->ins,
                         "%ld: limit is %0.2f per %s with window size of %i, "
                         "current rate is: %i per interval",
                         timestamp, ctx->max_rate, ctx->slide_interval,
                         ctx->window_size,
                         ctx->hash->total / ctx->hash->size);
        }
#ifdef THROTTLE_MONOTONIC_WAIT
        if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
            flb_errno();
            break;
        }
#else
        deadline = ftm.tm;
#endif
        deadline.tv_sec += ctx->ticker_data.seconds;
        do {
            ret = pthread_cond_timedwait(&ctx->ticker_data.wakeup, &ctx->hash->result_mutex,
                                         &deadline);
        } while (ret == 0 && !ctx->ticker_data.stop);
        if (ret != 0 && ret != ETIMEDOUT) {
            flb_plg_error(ctx->ins, "ticker wait failed: %d", ret);
            break;
        }
    }
    pthread_mutex_unlock(&ctx->hash->result_mutex);
    return NULL;
}

/* Given a msgpack record, do some filter action based on the defined rules */
static inline int throttle_data(struct flb_filter_throttle_ctx *ctx)
{
    if ((ctx->hash->total / (double) ctx->hash->size) >= ctx->max_rate) {
        return THROTTLE_RET_DROP;
    }

    window_add(ctx->hash, ctx->hash->current_timestamp, 1);

    return THROTTLE_RET_KEEP;
}

static int configure(struct flb_filter_throttle_ctx *ctx, struct flb_filter_instance *f_ins)
{
    int ret;

    ret = flb_filter_config_map_set(f_ins, ctx);
    if (ret == -1)  {
        flb_plg_error(f_ins, "unable to load configuration");
        return -1;
    }
    if (ctx->max_rate <= 1.0) {
        ctx->max_rate = strtod(THROTTLE_DEFAULT_RATE, NULL);
    }
    if (ctx->window_size <= 1) {
        ctx->window_size = strtoul(THROTTLE_DEFAULT_WINDOW, NULL, 10);
    }

    return 0;
}

static int parse_duration(struct flb_filter_throttle_ctx *ctx,
                          const char *interval)
{
    double seconds;
    char *p;

    /* A non-positive wait would keep the ticker spinning on an expired deadline. */
    seconds = strtod(interval, &p);
    if ((*p && p[1]) || !apply_suffix(&seconds, *p) ||
        !(seconds >= 1 && seconds <= INT_MAX)) {
        flb_plg_warn(ctx->ins, "invalid time interval %s falling back to default: 1 second",
                     interval);
        return 1;
    }

    return (int) seconds;
}

static int cb_throttle_init(struct flb_filter_instance *f_ins,
                        struct flb_config *config,
                        void *data)
{
    int ret;
    struct flb_filter_throttle_ctx *ctx;

    /* Create context */
    ctx = flb_calloc(1, sizeof(struct flb_filter_throttle_ctx));
    if (!ctx) {
        flb_errno();
        return -1;
    }
    ctx->ins = f_ins;

    /* parse plugin configuration  */
    ret = configure(ctx, f_ins);
    if (ret == -1) {
        flb_free(ctx);
        return -1;
    }

    ctx->hash = window_create(ctx->window_size);
    if (!ctx->hash) {
        flb_free(ctx);
        return -1;
    }

    ctx->ticker_data.seconds = parse_duration(ctx, ctx->slide_interval);
    ret = pthread_mutex_init(&ctx->hash->result_mutex, NULL);
    if (ret != 0) {
        goto error;
    }
    ret = ticker_wakeup_init(&ctx->ticker_data.wakeup);
    if (ret != 0) {
        pthread_mutex_destroy(&ctx->hash->result_mutex);
        goto error;
    }
    ret = pthread_create(&ctx->ticker_data.thr, NULL, time_ticker, ctx);
    if (ret != 0) {
        pthread_cond_destroy(&ctx->ticker_data.wakeup);
        pthread_mutex_destroy(&ctx->hash->result_mutex);
        goto error;
    }

    flb_filter_set_context(f_ins, ctx);
    return 0;

error:
    flb_plg_error(f_ins, "unable to initialize ticker: %d", ret);
    flb_free(ctx->hash->table);
    flb_free(ctx->hash);
    flb_free(ctx);
    return -1;
}

static int cb_throttle_filter(const void *data, size_t bytes,
                              const char *tag, int tag_len,
                              void **out_buf, size_t *out_size,
                              struct flb_filter_instance *f_ins,
                              struct flb_input_instance *i_ins,
                              void *context,
                              struct flb_config *config)
{
    int ret;
    struct flb_filter_throttle_ctx *ctx = context;
    int old_size = 0;
    int new_size = 0;
    struct flb_log_event_encoder log_encoder;
    struct flb_log_event_decoder log_decoder;
    struct flb_log_event log_event;

    (void) f_ins;
    (void) i_ins;
    (void) config;

    ret = flb_log_event_decoder_init(&log_decoder, (char *) data, bytes);

    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        flb_plg_error(f_ins,
                      "Log event decoder initialization error : %d", ret);

        return FLB_FILTER_NOTOUCH;
    }

    ret = flb_log_event_encoder_init(&log_encoder,
                                     FLB_LOG_EVENT_FORMAT_DEFAULT);

    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_plg_error(f_ins,
                      "Log event encoder initialization error : %d", ret);

        flb_log_event_decoder_destroy(&log_decoder);

        return FLB_FILTER_NOTOUCH;
    }

    /* Iterate each item array and apply rules */
    while ((ret = flb_log_event_decoder_next(
                    &log_decoder,
                    &log_event)) == FLB_EVENT_DECODER_SUCCESS) {
        old_size++;
        pthread_mutex_lock(&ctx->hash->result_mutex);
        ret = throttle_data(ctx);
        pthread_mutex_unlock(&ctx->hash->result_mutex);

        if (ret == THROTTLE_RET_KEEP) {
            ret = flb_log_event_encoder_emit_raw_record(
                        &log_encoder,
                        &((char *) data)[log_decoder.previous_offset],
                        log_decoder.record_length);

            if (ret == FLB_EVENT_ENCODER_SUCCESS) {
                new_size++;
            }
        }
        else if (ret == THROTTLE_RET_DROP) {
            /* Do nothing */
        }
    }

    /* we keep everything ? */
    if (old_size == new_size) {
        /* Destroy the buffer to avoid more overhead */
        ret = FLB_FILTER_NOTOUCH;
    }
    else {
        *out_buf  = log_encoder.output_buffer;
        *out_size = log_encoder.output_length;

        flb_log_event_encoder_claim_internal_buffer_ownership(&log_encoder);

        ret = FLB_FILTER_MODIFIED;
    }

    flb_log_event_decoder_destroy(&log_decoder);
    flb_log_event_encoder_destroy(&log_encoder);

    return ret;
}

static int cb_throttle_exit(void *data, struct flb_config *config)
{
    struct flb_filter_throttle_ctx *ctx = data;

    pthread_mutex_lock(&ctx->hash->result_mutex);
    ctx->ticker_data.stop = FLB_TRUE;
    pthread_cond_signal(&ctx->ticker_data.wakeup);
    pthread_mutex_unlock(&ctx->hash->result_mutex);

    if (pthread_join(ctx->ticker_data.thr, NULL) != 0) {
        flb_plg_error(ctx->ins, "Unable to join ticker. Leaking context to avoid memory corruption.");
        return 1;
    }

    pthread_cond_destroy(&ctx->ticker_data.wakeup);
    pthread_mutex_destroy(&ctx->hash->result_mutex);
    flb_free(ctx->hash->table);
    flb_free(ctx->hash);
    flb_free(ctx);
    return 0;
}

static struct flb_config_map config_map[] = {
    // rate
    // window
    // print_status
    // interval
    {
     FLB_CONFIG_MAP_DOUBLE, "rate", THROTTLE_DEFAULT_RATE,
     0, FLB_TRUE, offsetof(struct flb_filter_throttle_ctx, max_rate),
     "Set throttle rate"
    },
    {
     FLB_CONFIG_MAP_INT, "window", THROTTLE_DEFAULT_WINDOW,
     0, FLB_TRUE, offsetof(struct flb_filter_throttle_ctx, window_size),
     "Set throttle window"
    },
    {
     FLB_CONFIG_MAP_BOOL, "print_status", THROTTLE_DEFAULT_STATUS,
     0, FLB_TRUE, offsetof(struct flb_filter_throttle_ctx, print_status),
     "Set whether or not to print status information"
    },
    {
     FLB_CONFIG_MAP_STR, "interval", THROTTLE_DEFAULT_INTERVAL,
     0, FLB_TRUE, offsetof(struct flb_filter_throttle_ctx, slide_interval),
     "Set the slide interval"
    },
    /* EOF */
    {0}
};

struct flb_filter_plugin filter_throttle_plugin = {
    .name         = "throttle",
    .description  = "Throttle messages using sliding window algorithm",
    .cb_init      = cb_throttle_init,
    .cb_filter    = cb_throttle_filter,
    .cb_exit      = cb_throttle_exit,
    .config_map   = config_map,
    .flags        = 0
};
