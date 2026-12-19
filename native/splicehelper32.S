    .syntax unified
    .arm
    .section .text
    .global _start

_start:
    mov r0, sp
    b start_c

start_c:
    ldr r10, [r0]                @ argc
    cmp r10, #3
    blo fail1
    cmp r10, #4
    bhi fail1
    add r4, r0, #4               @ argv

    ldr r0, [r4, #4]             @ argv[1] = offset string
    mov r5, #0
parse_loop:
    ldrb r1, [r0], #1
    cmp r1, #0
    beq parse_done
    sub r1, r1, #48
    mov r2, #10
    mul r5, r5, r2
    add r5, r5, r1
    b parse_loop
parse_done:
    ldr r6, [r4, #8]             @ argv[2] = target path

    mov r0, #-100                @ AT_FDCWD
    mov r1, r6
    mov r2, #0
    mov r3, #0
    mov r7, #322                 @ __NR_openat
    svc #0
    cmp r0, #0
    blt fail1
    mov r8, r0                   @ file_fd

    cmp r10, #4
    bne splice_mode
    ldr r9, [r4, #12]            @ argv[3]
    ldrb r1, [r9]
    cmp r1, #114                 @ 'r'
    bne splice_mode
    ldrb r1, [r9, #1]
    cmp r1, #0
    bne splice_mode

read_mode:
    mov r0, r8
    mov r1, r5
    mov r2, #0                   @ SEEK_SET
    mov r7, #19                  @ __NR_lseek
    svc #0

    sub sp, sp, #16
    mov r0, r8
    mov r1, sp
    mov r2, #16
    mov r7, #3                   @ __NR_read
    svc #0
    cmp r0, #16
    bne fail1

    mov r0, #0
    mov r1, #0
    mov r2, #1                   @ SEEK_CUR
    mov r7, #19
    svc #0
    cmn r0, #29                  @ ESPIPE == -29
    bne fail3

    mov r0, #0
    mov r1, sp
    mov r2, #16
    mov r7, #4                   @ __NR_write
    svc #0
    cmp r0, #16
    bne fail2
    mov r0, #0
    b do_exit

splice_mode:
    sub sp, sp, #16
    str r5, [sp]                 @ loff_t off (low 32 bits)
    mov r1, #0
    str r1, [sp, #4]             @ high 32 bits
    mov r0, r8
    mov r1, sp
    mov r2, #1                   @ PIPE_FD
    mov r3, #0
    mov r4, #16
    mov r5, #1                   @ SPLICE_F_MOVE
    mov r7, #340                 @ __NR_splice
    svc #0
    cmp r0, #16
    bne fail1
    mov r0, #0
    b do_exit

fail1:
    mov r0, #1
    b do_exit
fail2:
    mov r0, #2
    b do_exit
fail3:
    mov r0, #3
do_exit:
    mov r7, #248                 @ __NR_exit_group
    svc #0
    b .
