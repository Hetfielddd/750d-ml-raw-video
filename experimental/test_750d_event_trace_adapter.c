/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "750d_event_trace.h"
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)
#define RAM(a) (*(volatile uint32_t *)(uintptr_t)(a))
unsigned char trace_test_export[12572];
static unsigned position, fail_at, bad_result, reentry_checked;
static unsigned mask(void) { unsigned v; __asm__ volatile("mrs %0,cpsr":"=r"(v)); return v & 0xc0; }
static void masks(unsigned flags) {
    unsigned v;
    __asm__ volatile("mrs %0,cpsr\nbic %0,%0,#0xc0\norr %0,%0,%1\nmsr cpsr_c,%0"
                     :"=&r"(v):"r"(flags):"memory");
}
static int write_piece(void *ctx, const void *data, unsigned bytes);
static const struct ml750d_trace_writer writer={0,write_piece};
static int write_piece(void *ctx, const void *data, unsigned bytes)
{
    const unsigned char *p=data;
    struct ml750d_trace_status status;
    unsigned n=bytes > 7 ? 7 : bytes, i;
    uint32_t ignored;
    (void)ctx;
    if (mask() != 0) return -8;
    ml750d_trace_get_status(&status);
    if (!status.exporting) return -9;
    if (!reentry_checked) {
        reentry_checked=1;
        if (ml750d_trace_request(1) == 0 ||
            ml750d_trace_export(&writer,&ignored) != ML750D_TRACE_EXPORT_BUSY) return -10;
        ml750d_trace_cancel();
    }
    if (bad_result == 1) return (int)bytes+1;
    if (bad_result == 2) return -5;
    if (fail_at && position >= fail_at) return 0;
    if (fail_at && position+n > fail_at) n=fail_at-position;
    if (position+n > sizeof(trace_test_export)) return -11;
    for (i=0;i<n;i++) trace_test_export[position+i]=p[i];
    position+=n;
    return (int)n;
}
int test_run(void)
{
    uint32_t token, written, i;
    struct ml750d_trace_status status;
    const struct ml750d_event_trace *t;
    CHECK(mask() == 0);
    CHECK(ml750d_trace_before(4,5,0x30000,0x31000) == 0);
    CHECK(ml750d_trace_export(&writer,&written) == ML750D_TRACE_EXPORT_BUSY && !written);
    CHECK(ml750d_trace_request(1) == 0 && mask() == 0);
    CHECK(ml750d_trace_before(2,5,0x30000,0x31000) == 0);
    /* Invalid/unpublished contexts must not be followed into arbitrary RAM. */
    ml750d_trace_cancel();
    for (i=0;i<4;i++) {
        unsigned context=i==0 ? 0xd0000100 : i==1 ? 0x30004 : 0x30000;
        RAM(0x4af4)=i==0 ? 0xd0000100 : 0x30000;
        RAM(0x3000c)=i==2 ? 0x31004 : 0x31000;
        CHECK(ml750d_trace_request(1)==0);
        token=ml750d_trace_before(4,5,context,0x31000);
        CHECK(token);
        if (i==3) RAM(0x4af4)=0x30004;
        ml750d_trace_after(token,5,0);
        t=ml750d_trace_result();
        CHECK(t && t->count==1);
        CHECK(t->records[0].before.context_check==(i==0 ? ML750D_CONTEXT_UNSUPPORTED :
              i==1 ? ML750D_CONTEXT_DIFFERENT : i==2 ? ML750D_CONTEXT_BAD_LINK : ML750D_CONTEXT_MATCH));
        CHECK(t->records[0].after.context_check==(i==3 ? ML750D_CONTEXT_DIFFERENT :
              t->records[0].before.context_check));
        CHECK(!t->records[0].after.context_switch_state && !t->records[0].after.context_pool23);
        CHECK(t->records[0].after.handler_context==context);
    }
    CHECK(ml750d_trace_request(1)==0);
    RAM(0x4af4)=0x30000; RAM(0x3000c)=0x31000;
    token=ml750d_trace_before(4,5,0x30000,0x31000);
    CHECK(token && !ml750d_trace_before(4,5,0xd0000100,0x31000));
    ml750d_trace_after(token,5,0);
    t=ml750d_trace_result();
    CHECK(t && !t->count && t->reason==ML750D_TRACE_REENTRY);
    CHECK(ml750d_trace_request(1)==0);
    token=ml750d_trace_before(4,5,0x30000,0x31000);
    ml750d_trace_after(token+1,5,0);
    CHECK(!ml750d_trace_result());
    ml750d_trace_after(token,5,0);
    t=ml750d_trace_result();
    CHECK(t && !t->count && t->reason==ML750D_TRACE_BAD_PAIR);
    CHECK(ml750d_trace_request(1)==0);
    RAM(0x30034)=1; RAM(0x30050)=1; RAM(0x30054)=0; RAM(0x30058)=1;
    RAM(0x26bc8)=0; RAM(0x2725c)=5;
    RAM(0x26bac)=7; RAM(0x26bec)=0x5c62c000;
    RAM(0x6b3f8)=10; RAM(0x6b400)=11; RAM(0x6b404)=12;
    RAM(0x6b410)=29; RAM(0x6b414)=1600; RAM(0x6b418)=1062;
    RAM(0x2af7c)=1; RAM(0x2af80)=1; RAM(0x2afa4)=17;
    token=ml750d_trace_before(4,5,0x30000,0x31000);
    CHECK(token != 0 && ml750d_trace_result() == 0 && mask() == 0);
    RAM(0x26bac)=8; RAM(0x6b400)=21;
    RAM(0x2afa4)=0; RAM(0x30034)=4; RAM(0x26bc8)=1;
    ml750d_trace_after(token,5,0x80000007);
    t=ml750d_trace_result();
    CHECK(t && t->count == 1 && t->reason == ML750D_TRACE_FULL);
    CHECK(t->records[0].input == 4 && t->records[0].old_state == 5);
    CHECK(t->records[0].result == 0x80000007);
    CHECK(t->records[0].before.vd_before == 7 && t->records[0].after.vd_before == 8);
    CHECK(t->records[0].before.config_112 == 11 && t->records[0].after.config_112 == 21);
    CHECK(t->records[0].before.raw_enabled == 1 && t->records[0].before.requested_tag == 17);
    CHECK(t->records[0].after.restricted == 1 && t->records[0].after.requested_tag == 0);
    CHECK(t->records[0].before.context_check==ML750D_CONTEXT_MATCH && t->records[0].after.context_check==ML750D_CONTEXT_MATCH);
    CHECK(t->records[0].before.context_switch_state==1 && t->records[0].after.context_switch_state==4);
    CHECK(t->records[0].before.global_parameter_state==0 && t->records[0].after.global_parameter_state==1);
    CHECK(t->records[0].before.context_pool23==1 && t->records[0].after.context_auxiliary==1);
    CHECK(t->records[0].before.mode_index==5 && t->records[0].after.handler_context==0x30000);
    CHECK(t->records[0].before.width == 1600 && t->records[0].after.height == 1062);
    CHECK(RAM(0x26bec) == 0x5c62c000 && RAM(0x6b414) == 1600);
    CHECK(ml750d_trace_before(5,5,0x30000,0x31000) == 0 && mask() == 0);
    /* Deliberately taint an unused record; export must zero all unused bytes. */
    ((struct ml750d_event_trace *)t)->records[1].input=0xdeadbeef;
    CHECK(ml750d_trace_export(0,&written) == ML750D_TRACE_EXPORT_INVALID && !written);
    masks(0x80);
    CHECK(ml750d_trace_export(&writer,&written) == ML750D_TRACE_EXPORT_CONTEXT && !written);
    CHECK(mask() == 0x80 && !position);
    masks(0);
    RAM(0x44f8)=1;
    CHECK(ml750d_trace_export(&writer,&written) == ML750D_TRACE_EXPORT_CONTEXT && !written);
    RAM(0x44f8)=0;
    fail_at=17;
    CHECK(ml750d_trace_export(&writer,&written) == ML750D_TRACE_EXPORT_IO && written == 17);
    ml750d_trace_get_status(&status);
    CHECK(!status.exporting && status.count == 1);
    position=0; fail_at=0; bad_result=1;
    CHECK(ml750d_trace_export(&writer,&written) == ML750D_TRACE_EXPORT_IO && !written);
    bad_result=2;
    CHECK(ml750d_trace_export(&writer,&written) == ML750D_TRACE_EXPORT_IO && !written);
    bad_result=0;
    CHECK(ml750d_trace_export(&writer,&written) == 0 && written == 12572 && position == 12572);
    CHECK(reentry_checked && mask() == 0);
    for (i=224;i<12572;i++) CHECK(trace_test_export[i] == 0);
    ml750d_trace_get_status(&status);
    CHECK(!status.exporting && status.state == ML750D_TRACE_STOPPED && status.count == 1);
    /* Request/status/cancel preserve both pre-existing primary mask bits. */
    masks(0xc0); ml750d_trace_get_status(&status); ml750d_trace_cancel();
    CHECK(mask() == 0xc0); masks(0);
    return 0;
}
