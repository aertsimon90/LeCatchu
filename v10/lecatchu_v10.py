import sys

sys.set_int_max_str_digits((2**31)-1)
version = 10.1

class LeCustomHash:
    def __init__(self, masksteps=90):
        self.masksteps = masksteps
        self.p = 26874162980237961996882280910979 # hash algo key (not a prime)
        self.intr = 10**masksteps # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.c = 6364136223846793007
        bits=self.intr.bit_length()
        self.s1=max(1,bits//4)
        self.s2=max(1,bits//2)
        self.s3=max(1,(bits*3)//4)
    def intpr_onebyte(self, i): # basic integer algo for one byte (not a hash)
        return ((self.p * (i + 1) + i * 3) * self.c + i) % self.intr
    def intpr_onebyte_noloop(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        x = (self.p * (i + 1) + i * 3) * self.c + i
        i2 = int(str(x).zfill(self.masksteps)[::-1])
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + i) % self.intr
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2 = len(il)
        for i in il:
            c2 = (c2 * 31 + (self.p + i) * (i + 1) * self.c + i) % self.intr
        return c2
    def intpr_mulbyte_noloop(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage) (created by human btw)
        x = self.intpr_mulbyte(il)
        i2 = int(str(x).zfill(self.masksteps)[::-1])
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + sum(il)) % self.intr
    def mixstate(self,state,salt=0):
        s=(state+salt)%self.intr
        s=((s+(s>>self.s1))*self.c+salt)%self.intr
        return ((s+(s>>self.s2))*self.p)%self.intr
    def bytes_hash_low(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte(bytes_target)
        for i in range(process_looping):
            muld=self.intpr_onebyte(muld+i+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
    def bytes_hash_medium(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte_noloop(bytes_target)
        for i in range(process_looping):
            muld=self.intpr_onebyte_noloop(muld+i+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
    def bytes_hash_high(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte_noloop(bytes_target)
        for i in range(process_looping):
            muld=self.intpr_onebyte_noloop(muld+i+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.intpr_onebyte_noloop(muld+i*self.c+1+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
    def bytes_hash_highx(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte_noloop(bytes_target)
        muldc=int(muld)
        for i in range(process_looping):
            muld=self.intpr_onebyte_noloop(muld+i+digest_size+process_looping+len(bytes_target)+sum(bytes_target)+muldc)
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.intpr_onebyte_noloop(muld+i*self.c+1+digest_size+process_looping+len(bytes_target)+sum(bytes_target)+muldc)
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
