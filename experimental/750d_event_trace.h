/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ML750D_EVENT_TRACE_H
#define ML750D_EVENT_TRACE_H
#include <stdint.h>
#define ML750D_TRACE_CAPACITY 64
#define ML750D_TRACE_VERSION 1
/* Zero-initialize a new object. Serialized primary-task use only; no
 * IRQ/concurrent arming or reading.
 * No frame completion, ownership or cache guarantee is represented here. */
enum ml750d_trace_state { ML750D_TRACE_OFF, ML750D_TRACE_ARMED,
    ML750D_TRACE_RUNNING, ML750D_TRACE_STOPPED };
enum ml750d_trace_reason { ML750D_TRACE_NONE, ML750D_TRACE_FULL,
    ML750D_TRACE_MANUAL, ML750D_TRACE_REENTRY, ML750D_TRACE_BAD_PAIR, ML750D_TRACE_EXHAUSTED };
struct ml750d_trace_sample {
    uint32_t vd_before, candidate, config_104, config_112, config_116;
    uint32_t format_flag, width, height, vd_after;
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
uint32_t ml750d_trace_before(unsigned input, unsigned old_state);
void ml750d_trace_after(uint32_t token, unsigned new_state, uint32_t result);
const struct ml750d_event_trace *ml750d_trace_result(void);
void ml750d_trace_cancel(void);
#endif
