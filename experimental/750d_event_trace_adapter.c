/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Compile-only research adapter. These primary RAM bindings have not been
 * validated on the owner's camera. No MMIO/peer/pixel address is dereferenced. */
#if !defined(CONFIG_750D) || !defined(CONFIG_750D_FW_110_TRACE_RESEARCH)
#error "This adapter requires an explicitly reviewed 750D 1.1.0 research build"
#endif
#include "750d_event_trace.h"
static struct ml750d_event_trace trace;
static uint32_t load(uint32_t address) { return *(volatile const uint32_t *)(uintptr_t)address; }
static struct ml750d_trace_sample sample(void)
{
    struct ml750d_trace_sample s;
    s.vd_before = load(0x26bac);
    s.candidate = load(0x26bec);
    s.config_104 = load(0x6b3f8);
    s.config_112 = load(0x6b400);
    s.config_116 = load(0x6b404);
    s.format_flag = load(0x6b410);
    s.width = load(0x6b414);
    s.height = load(0x6b418);
    s.vd_after = load(0x26bac);
    return s;
}
int ml750d_trace_request(unsigned limit) { return ml750d_trace_arm(&trace, limit); }
uint32_t ml750d_trace_before(unsigned input, unsigned old_state)
{
    struct ml750d_trace_sample s;
    if ((trace.state != ML750D_TRACE_ARMED && trace.state != ML750D_TRACE_RUNNING) ||
        input < 3 || input > 5 || old_state < 3 || old_state > 6) return 0;
    s = sample();
    return ml750d_trace_enter(&trace, input, old_state, &s);
}
void ml750d_trace_after(uint32_t token, unsigned new_state, uint32_t result)
{
    struct ml750d_trace_sample s;
    if (!token) return;
    s = sample();
    ml750d_trace_leave(&trace, token, new_state, result, &s);
}
const struct ml750d_event_trace *ml750d_trace_result(void) { return ml750d_trace_read(&trace); }
void ml750d_trace_cancel(void) { ml750d_trace_stop(&trace); }
