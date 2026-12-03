/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ML750D_EVENT_TRACE_H
#define ML750D_EVENT_TRACE_H
#include <stdint.h>
#include <stddef.h>
#define ML750D_TRACE_CAPACITY 64
#define ML750D_TRACE_VERSION 3
/* Zero-initialize a new collector object. Its raw API needs serialized
 * access; the integration adapter below supplies primary interrupt guards.
 * No frame completion, ownership or cache guarantee is represented here. */
enum ml750d_trace_state { ML750D_TRACE_OFF, ML750D_TRACE_ARMED,
    ML750D_TRACE_RUNNING, ML750D_TRACE_STOPPED };
enum ml750d_trace_reason { ML750D_TRACE_NONE, ML750D_TRACE_FULL,
    ML750D_TRACE_MANUAL, ML750D_TRACE_REENTRY, ML750D_TRACE_BAD_PAIR, ML750D_TRACE_EXHAUSTED };
enum ml750d_context_check { ML750D_CONTEXT_UNAVAILABLE, ML750D_CONTEXT_MATCH,
    ML750D_CONTEXT_DIFFERENT, ML750D_CONTEXT_UNSUPPORTED, ML750D_CONTEXT_BAD_LINK };
struct ml750d_trace_sample {
    uint32_t vd_before, candidate, config_104, config_112, config_116;
    uint32_t format_flag, width, height, vd_after;
    uint32_t raw_enabled, restricted, requested_tag;
    uint32_t handler_context, published_context, context_state_object, context_check;
    uint32_t global_parameter_state, mode_index;
    uint32_t context_switch_state, context_pool23, context_alternate, context_auxiliary;
};
struct ml750d_trace_record {
    uint32_t token, input, old_state, new_state, result;
    struct ml750d_trace_sample before, after;
};
struct ml750d_event_trace {
    uint32_t version, state, reason, limit, count, active, serial;
    struct ml750d_trace_record records[ML750D_TRACE_CAPACITY];
};
int ml750d_trace_arm(struct ml750d_event_trace *, unsigned limit);
uint32_t ml750d_trace_enter(struct ml750d_event_trace *, unsigned input,
    unsigned old_state, const struct ml750d_trace_sample *);
void ml750d_trace_leave(struct ml750d_event_trace *, uint32_t token,
    unsigned new_state, uint32_t result, const struct ml750d_trace_sample *);
void ml750d_trace_stop(struct ml750d_event_trace *);
const struct ml750d_event_trace *ml750d_trace_read(const struct ml750d_event_trace *);
/* Research-only integration adapter. Not linked into the default ML build. */
int ml750d_trace_request(unsigned limit);
uint32_t ml750d_trace_before(unsigned input, unsigned old_state,
    uint32_t handler_context, uint32_t state_object);
void ml750d_trace_after(uint32_t token, unsigned new_state, uint32_t result);
const struct ml750d_event_trace *ml750d_trace_result(void);
void ml750d_trace_cancel(void);
struct ml750d_trace_status {
    uint32_t state, reason, count, limit, active, exporting;
};
void ml750d_trace_get_status(struct ml750d_trace_status *);
struct ml750d_trace_writer {
    void *ctx;
    /* Task context only. Return bytes accepted, 0/error stops export. */
    int (*write)(void *, const void *, unsigned);
};
enum ml750d_trace_export_result { ML750D_TRACE_EXPORT_OK=0,
    ML750D_TRACE_EXPORT_INVALID=-1, ML750D_TRACE_EXPORT_BUSY=-2,
    ML750D_TRACE_EXPORT_IO=-3, ML750D_TRACE_EXPORT_CONTEXT=-4 };
int ml750d_trace_export(const struct ml750d_trace_writer *, uint32_t *written);
#endif
