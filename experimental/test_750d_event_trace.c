/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "750d_event_trace.h"
#include <stddef.h>
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)
static struct { uint32_t guard_a; struct ml750d_event_trace t; uint32_t guard_b; } box;
int test_run(void)
{
    struct ml750d_event_trace *t = &box.t;
    struct ml750d_trace_sample a = {1,0x5c62c000,10,11,12,29,1600,1062,1,1,1,17,0,0,0,0,0,0,0,0,0,0};
    struct ml750d_trace_sample b = {2,0x5e000000,20,21,22,18,1600,636,3,1,1,0,0,0,0,0,0,0,0,0,0,0};
    uint32_t token, i;
    CHECK(sizeof(*t) == 12572 && offsetof(struct ml750d_event_trace,records) == 28);
    CHECK(sizeof(struct ml750d_trace_record) == 196);
    box.guard_a = 0x12345678; box.guard_b = 0x87654321;
    CHECK(ml750d_trace_enter(t,4,5,&a) == 0); /* off by default */
    CHECK(ml750d_trace_read(t) == 0);
    CHECK(ml750d_trace_arm(t,0) != 0 && ml750d_trace_arm(t,65) != 0);
    CHECK(ml750d_trace_arm(t,64) == 0);
    CHECK(ml750d_trace_enter(t,2,5,&a) == 0 && t->count == 0);
    CHECK(ml750d_trace_enter(t,4,2,&a) == 0 && t->count == 0);
    for (i=0; i<64; i++) {
        token = ml750d_trace_enter(t,3+i%3,3+i%4,&a);
        CHECK(token == i+1 && t->active == token);
        CHECK(ml750d_trace_read(t) == 0);
        CHECK(ml750d_trace_arm(t,1) != 0);
        ml750d_trace_leave(t,token,6,0x80000007,&b);
        CHECK(t->records[i].result == 0x80000007);
        CHECK(t->records[i].before.candidate == a.candidate);
        CHECK(t->records[i].after.candidate == b.candidate);
        CHECK(t->records[i].after.vd_before != t->records[i].after.vd_after);
    }
    CHECK(t->count == 64 && t->reason == ML750D_TRACE_FULL);
    CHECK(ml750d_trace_enter(t,4,5,&a) == 0 && t->count == 64);
    CHECK(ml750d_trace_read(t) == t && !t->active);
    CHECK(box.guard_a == 0x12345678 && box.guard_b == 0x87654321);
    CHECK(ml750d_trace_arm(t,2) == 0);
    token = ml750d_trace_enter(t,4,5,&a);
    CHECK(ml750d_trace_enter(t,5,5,&b) == 0);
    CHECK(t->reason == ML750D_TRACE_REENTRY && t->count == 0);
    CHECK(ml750d_trace_read(t) == 0 && ml750d_trace_arm(t,1) != 0);
    ml750d_trace_leave(t,token,5,0,&b);
    CHECK(ml750d_trace_read(t) == t && t->count == 0);
    CHECK(ml750d_trace_arm(t,2) == 0);
    token = ml750d_trace_enter(t,4,5,&a);
    ml750d_trace_stop(t);
    CHECK(ml750d_trace_read(t) == 0);
    ml750d_trace_leave(t,token,5,0,&b);
    CHECK(ml750d_trace_read(t) == t && t->reason == ML750D_TRACE_MANUAL && !t->count);
    CHECK(ml750d_trace_arm(t,2) == 0);
    token = ml750d_trace_enter(t,4,5,&a);
    ml750d_trace_leave(t,token+1,5,0,&b);
    CHECK(t->reason == ML750D_TRACE_BAD_PAIR && t->count == 0);
    CHECK(ml750d_trace_read(t) == 0 && ml750d_trace_arm(t,1) != 0);
    ml750d_trace_leave(t,token,5,0,&b);
    CHECK(ml750d_trace_read(t) == t);
    t->serial = UINT32_MAX;
    CHECK(ml750d_trace_arm(t,1) == 0);
    CHECK(ml750d_trace_enter(t,4,5,&a) == 0);
    CHECK(t->reason == ML750D_TRACE_EXHAUSTED && !t->count);
    CHECK(box.guard_a == 0x12345678 && box.guard_b == 0x87654321);
    return 0;
}
