/* SPDX-License-Identifier: GPL-2.0-or-later */
.syntax unified
.arch armv7-r
.arm
.global _start
_start:
    /* Synthetic startup MPU map, not recovered camera state.
       Region 0 supplies full-space XN background; region 4 overrides RAM. */
    mov r0, #0
    mcr p15, 0, r0, c6, c2, 0
    mcr p15, 0, r0, c6, c1, 0
    mov r0, #0x3f
    mcr p15, 0, r0, c6, c1, 2
    movw r0, #0x1100
    mcr p15, 0, r0, c6, c1, 4
    mov r0, #1
    mcr p15, 0, r0, c6, c2, 0
    mov r0, #0xfc000000
    mcr p15, 0, r0, c6, c1, 0
    mov r0, #0x33
    mcr p15, 0, r0, c6, c1, 2
    movw r0, #0x121
    mcr p15, 0, r0, c6, c1, 4
    mov r0, #2
    mcr p15, 0, r0, c6, c2, 0
    mov r0, #0xc0000000
    mcr p15, 0, r0, c6, c1, 0
    mov r0, #0x39
    mcr p15, 0, r0, c6, c1, 2
    movw r0, #0x1100
    mcr p15, 0, r0, c6, c1, 4
    /* BTCM is outside main RAM, although QEMU overlays its storage. */
    mov r0, #3
    mcr p15, 0, r0, c6, c2, 0
    mov r0, #0x80000000
    mcr p15, 0, r0, c6, c1, 0
    mov r0, #0x2d
    mcr p15, 0, r0, c6, c1, 2
    movw r0, #0x303
    mcr p15, 0, r0, c6, c1, 4
    mov r0, #4
    mcr p15, 0, r0, c6, c2, 0
    mov r0, #0
    mcr p15, 0, r0, c6, c1, 0
    mov r0, #0x39
    mcr p15, 0, r0, c6, c1, 2
    movw r0, #0x303
    mcr p15, 0, r0, c6, c1, 4
    dsb
    mrc p15, 0, r0, c1, c0, 0
    orr r0, r0, #1
    mcr p15, 0, r0, c1, c0, 0
    isb
    ldr r0, =0xfe0a0000
    bx r0
