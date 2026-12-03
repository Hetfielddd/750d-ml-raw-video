/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "750d_event_trace.h"
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)
#define RAM(a) (*(volatile uint32_t *)(uintptr_t)(a))
int test_run(void)
{
    uint32_t token;
    const struct ml750d_event_trace *t;
    CHECK(ml750d_trace_before(4,5) == 0);
    CHECK(ml750d_trace_request(1) == 0);
    CHECK(ml750d_trace_before(2,5) == 0);
    RAM(0x26bac)=7; RAM(0x26bec)=0x5c62c000;
    RAM(0x6b3f8)=10; RAM(0x6b400)=11; RAM(0x6b404)=12;
    RAM(0x6b410)=29; RAM(0x6b414)=1600; RAM(0x6b418)=1062;
    token=ml750d_trace_before(4,5);
    CHECK(token != 0 && ml750d_trace_result() == 0);
    RAM(0x26bac)=8; RAM(0x6b400)=21;
    ml750d_trace_after(token,5,0x80000007);
    t=ml750d_trace_result();
    CHECK(t && t->count == 1 && t->reason == ML750D_TRACE_FULL);
    CHECK(t->records[0].input == 4 && t->records[0].old_state == 5);
    CHECK(t->records[0].result == 0x80000007);
    CHECK(t->records[0].before.vd_before == 7 && t->records[0].after.vd_before == 8);
    CHECK(t->records[0].before.config_112 == 11 && t->records[0].after.config_112 == 21);
    CHECK(t->records[0].before.width == 1600 && t->records[0].after.height == 1062);
    CHECK(RAM(0x26bec) == 0x5c62c000 && RAM(0x6b414) == 1600);
    CHECK(ml750d_trace_before(5,5) == 0);
    return 0;
}
