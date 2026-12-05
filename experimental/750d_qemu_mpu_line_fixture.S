/* SPDX-License-Identifier: GPL-2.0-or-later
 * PC-only initial line-level experiment, NOT recovered camera reset state.
 * Run at 0x100200 before the separate startup-map prelude at 0x100000.
 * Native CPU MMIO is required: debugger writes do not emulate this operation.
 */
.syntax unified
.arm
.global _start
_start:
    ldr r0, =0xd20b0884
    mov r1, #0x10000
    str r1, [r0]
    ldr pc, =0x100000
.ltorg
