/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "750d_event_trace.h"
int ml750d_trace_arm(struct ml750d_event_trace *t, unsigned limit)
{
    if (!t || !limit || limit > ML750D_TRACE_CAPACITY || t->active ||
        (t->state != ML750D_TRACE_OFF && t->state != ML750D_TRACE_STOPPED)) return -1;
    t->version = ML750D_TRACE_VERSION;
    t->reason = ML750D_TRACE_NONE;
    t->limit = limit;
    t->count = 0;
    t->active = 0;
    t->state = ML750D_TRACE_ARMED;
    return 0;
}
uint32_t ml750d_trace_enter(struct ml750d_event_trace *t, unsigned input,
    unsigned old_state, const struct ml750d_trace_sample *s)
{
    struct ml750d_trace_record *r;
    if (!t || (t->state != ML750D_TRACE_ARMED && t->state != ML750D_TRACE_RUNNING)) return 0;
    if (t->active) {
        t->state = ML750D_TRACE_STOPPED;
        t->reason = ML750D_TRACE_REENTRY;
        return 0;
    }
    if (!s || input < 3 || input > 5 || old_state < 3 || old_state > 6) return 0;
    if (t->serial == UINT32_MAX) {
        t->state = ML750D_TRACE_STOPPED;
        t->reason = ML750D_TRACE_EXHAUSTED;
        return 0;
    }
    r = &t->records[t->count];
    r->token = ++t->serial;
    r->input = input;
    r->old_state = old_state;
    r->before = *s;
    t->active = r->token;
    t->state = ML750D_TRACE_RUNNING;
    return r->token;
}
void ml750d_trace_leave(struct ml750d_event_trace *t, uint32_t token,
    unsigned new_state, uint32_t result, const struct ml750d_trace_sample *s)
{
    struct ml750d_trace_record *r;
    if (!t || !token) return;
    if (t->state == ML750D_TRACE_STOPPED) {
        if (t->active == token) t->active = 0;
        return;
    }
    if (t->state != ML750D_TRACE_RUNNING || t->active != token || !s) {
        t->state = ML750D_TRACE_STOPPED;
        t->reason = ML750D_TRACE_BAD_PAIR;
        /* An unfinished record is never included in count. */
        return;
    }
    r = &t->records[t->count];
    r->new_state = new_state;
    r->result = result;
    r->after = *s;
    t->count++;
    t->active = 0;
    if (t->count == t->limit) {
        t->state = ML750D_TRACE_STOPPED;
        t->reason = ML750D_TRACE_FULL;
    }
}
void ml750d_trace_stop(struct ml750d_event_trace *t)
{
    if (!t || t->state == ML750D_TRACE_OFF || t->state == ML750D_TRACE_STOPPED) return;
    t->state = ML750D_TRACE_STOPPED;
    t->reason = ML750D_TRACE_MANUAL;
}
const struct ml750d_event_trace *ml750d_trace_read(const struct ml750d_event_trace *t)
{
    return t && t->state == ML750D_TRACE_STOPPED && !t->active ? t : 0;
}
