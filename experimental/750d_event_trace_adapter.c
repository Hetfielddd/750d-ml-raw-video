/* SPDX-License-Identifier: GPL-2.0-or-later */
/* PC-tested research adapter. These primary RAM bindings have not been
 * validated on the owner's camera. No MMIO/peer/pixel address is dereferenced. */
#if !defined(CONFIG_750D) || !defined(CONFIG_750D_FW_110_TRACE_RESEARCH)
#error "This adapter requires an explicitly reviewed 750D 1.1.0 research build"
#endif
#include "750d_event_trace.h"
static struct ml750d_event_trace trace;
static unsigned exporting;
static uint32_t active_context, active_state_object;
/* Primary core only. A memory clobber prevents motion of journal accesses
 * across the bounded critical section. No file operation runs inside it. */
static uint32_t lock(void)
{
    uint32_t flags;
    __asm__ volatile("mrs %0, cpsr\ncpsid if" : "=r"(flags) : : "memory");
    return flags;
}
static void unlock(uint32_t flags)
{
    uint32_t now;
    flags &= 0xc0;
    __asm__ volatile("mrs %0, cpsr\nbic %0, %0, #0xc0\norr %0, %0, %1\nmsr cpsr_c, %0"
                     : "=&r"(now) : "r"(flags) : "memory");
}
static uint32_t load(uint32_t address) { return *(volatile const uint32_t *)(uintptr_t)address; }
static struct ml750d_trace_sample sample(uint32_t context, uint32_t state_object)
{
    struct ml750d_trace_sample s={0};
    uint32_t low=context & ~0x40000000u;
    s.vd_before = load(0x26bac);
    s.candidate = load(0x26bec);
    s.config_104 = load(0x6b3f8);
    s.config_112 = load(0x6b400);
    s.config_116 = load(0x6b404);
    s.format_flag = load(0x6b410);
    s.width = load(0x6b414);
    s.height = load(0x6b418);
    s.raw_enabled = load(0x2af7c);
    s.restricted = load(0x2af80);
    s.requested_tag = load(0x2afa4);
    s.handler_context=context;
    s.published_context=load(0x4af4);
    s.global_parameter_state=load(0x26bc8);
    s.mode_index=load(0x2725c);
    /* The original worker's context argument must match Canon's publication.
     * This address filter excludes ROM/MMIO/TCM and wrap; it does not certify
     * an allocation, MPU attributes, cache visibility or a live image lease.
     * Only a matching context->state-object link admits its four state words. */
    if (!context) s.context_check=ML750D_CONTEXT_UNAVAILABLE;
    else if (context != s.published_context) s.context_check=ML750D_CONTEXT_DIFFERENT;
    else if (!state_object || context==0x26b94 || context==state_object ||
             (context & 3) || low < 0x10000 || low > 0x20000000u-200)
        s.context_check=ML750D_CONTEXT_UNSUPPORTED;
    else {
        s.context_state_object=load(context+12);
        if (s.context_state_object != state_object) s.context_check=ML750D_CONTEXT_BAD_LINK;
        else {
            s.context_check=ML750D_CONTEXT_MATCH;
            s.context_switch_state=load(context+52);
            s.context_pool23=load(context+80);
            s.context_alternate=load(context+84);
            s.context_auxiliary=load(context+88);
        }
    }
    s.vd_after = load(0x26bac);
    return s;
}
int ml750d_trace_request(unsigned limit)
{
    uint32_t flags=lock();
    int result=exporting ? -1 : ml750d_trace_arm(&trace,limit);
    unlock(flags);
    return result;
}
uint32_t ml750d_trace_before(unsigned input, unsigned old_state,
                           uint32_t context, uint32_t state_object)
{
    struct ml750d_trace_sample s;
    uint32_t flags=lock(), token=0;
    if (!exporting && (trace.state == ML750D_TRACE_ARMED || trace.state == ML750D_TRACE_RUNNING) &&
        input >= 3 && input <= 5 && old_state >= 3 && old_state <= 6) {
        if (trace.active) token=ml750d_trace_enter(&trace,input,old_state,0);
        else {
            s=sample(context,state_object);
            token=ml750d_trace_enter(&trace,input,old_state,&s);
        }
        if (token) { active_context=context; active_state_object=state_object; }
    }
    unlock(flags);
    return token;
}
void ml750d_trace_after(uint32_t token, unsigned new_state, uint32_t result)
{
    struct ml750d_trace_sample s;
    uint32_t flags;
    if (!token) return;
    flags=lock();
    if (trace.state==ML750D_TRACE_RUNNING && trace.active==token && !exporting) {
        s=sample(active_context,active_state_object);
        ml750d_trace_leave(&trace,token,new_state,result,&s);
    } else ml750d_trace_leave(&trace,token,new_state,result,0);
    unlock(flags);
}
/* This legacy raw-pointer accessor still requires caller serialization.
 * Use get_status/export for task/menu access across the EVF writer. */
const struct ml750d_event_trace *ml750d_trace_result(void) { return ml750d_trace_read(&trace); }
void ml750d_trace_cancel(void)
{
    uint32_t flags=lock();
    if (!exporting) ml750d_trace_stop(&trace);
    unlock(flags);
}
void ml750d_trace_get_status(struct ml750d_trace_status *s)
{
    uint32_t flags;
    if (!s) return;
    flags=lock();
    *s=(struct ml750d_trace_status){trace.state,trace.reason,trace.count,trace.limit,
                                   trace.active,exporting};
    unlock(flags);
}
static int emit(const struct ml750d_trace_writer *io, const void *p,
                unsigned size, uint32_t *written)
{
    const unsigned char *bytes=p;
    while (size) {
        int n=io->write(io->ctx,bytes,size);
        if (n <= 0 || (unsigned)n > size) return ML750D_TRACE_EXPORT_IO;
        bytes+=n; size-=(unsigned)n; *written+=(unsigned)n;
    }
    return 0;
}
int ml750d_trace_export(const struct ml750d_trace_writer *io, uint32_t *written)
{
    static const unsigned char zeros[64]={0};
    uint32_t flags, total=0;
    unsigned tail;
    int result;
    if (written) *written=0;
    if (!io || !io->write || !written) return ML750D_TRACE_EXPORT_INVALID;
    flags=lock();
    if ((flags & 0x80) || ((flags & 0x1f)!=0x13 && (flags & 0x1f)!=0x1f) || load(0x44f8)) {
        unlock(flags); return ML750D_TRACE_EXPORT_CONTEXT;
    }
    if (exporting || !ml750d_trace_read(&trace)) {
        unlock(flags); return ML750D_TRACE_EXPORT_BUSY;
    }
    exporting=1;
    unlock(flags);
    result=emit(io,&trace,(unsigned)offsetof(struct ml750d_event_trace,records)+trace.count*(unsigned)sizeof(struct ml750d_trace_record),&total);
    tail=(ML750D_TRACE_CAPACITY-trace.count)*(unsigned)sizeof(struct ml750d_trace_record);
    while (!result && tail) {
        unsigned part=tail > sizeof(zeros) ? sizeof(zeros) : tail;
        result=emit(io,zeros,part,&total);
        tail-=part;
    }
    flags=lock();
    exporting=0;
    unlock(flags);
    *written=total;
    return result;
}
