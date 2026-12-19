# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# Everything was built from scratch.
# The summit isn't crowded—there is only one path worthy of it. LeCatchu.
# COMING SOON.

import sys

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash: # model1
    def __init__(self, hid=128):
        self.hash_int_digest = hid
        base_p = 26874162980237961996882280910979
        self.mask = (1 << self.hash_int_digest) - 1
        p = base_p
        while p.bit_length() < self.hash_int_digest:
            p = (p << base_p.bit_length()) | base_p
        self.p = (p & self.mask) | 1
    def inthash_onebyte(self, i):
        x = (1 + self.p * ((i & self.mask) + 1)) & self.mask
        for _ in range(2):
            s = self.hash_int_digest >> 1
            while s > 0:
                x ^= (x >> s)
                s >>= 1
            x = (x * self.p) & self.mask
        return x
    def inthash_multibyte(self, il): # 0-255 inputs
        state = 1
        for b in il:
            state = state*(self.inthash_onebyte(state ^ b)+1)
        return state

class LeCustomHash: # model2
    def __init__(self):
        self.p = 26874162980237961996882280910979
        self.mask = (1 << 128) - 1
    def inthash_onebyte(self, i): # 0-255 input
        x = (1 + self.p * (i + 1)) & self.mask
        for _ in range(2):
            for s in range(255, 0, -1): x ^= x >> s
            x = (x * self.p) & self.mask
        return x
    def inthash_multibyte(self, il): # 0-255 inputs
        state = 1
        for b in il:
            state = state*(self.inthash_onebyte(state ^ b)+1)
        return state

class LeCustomHash:
    def __init__(self, masksteps=90):
        self.p = 26874162980237961996882280910979 # hash algo key/prime
        self.intr = 10**masksteps # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p<self.intr:
            self.p=self.p*self.p
    def intpr_onebyte(self, i): # basic integer algo for one byte (not a hash)
        return ((self.p+i)*(i+1))%self.intr
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2=len(il)
        return sum([c2:=((c2+(((self.p+i)*(i+1))))*2)%self.intr for i in il])
    def inthide(self, i): # integer algo hiding
        n=abs(int(i))or self.p+1;b=max(64,n.bit_length());m=(1<<b)-1;h2,h3=b>>1,b//3;s=(n^(n>>1)^(n+self.p))&m;o,t,x=0,n,0
        while t:
            h=t%10;t//=10;r=(h+x)%(b-1)+1;s=((s^((s>>r)|((s<<(b-r))&m)))*((n+h+1)|1))&m;s^=s>>h2;o=o*10+(s^(s>>h2)^(s>>h3))%10;x+=1
        return o
q=LeCustomHash(masksteps=90)
import time
ts=time.time()
for h in range(128):
    q.intpr_onebyte(h)
    q.intpr_mulbyte([h]*1024)
    q.inthide(q.intpr_onebyte(h))
print(time.time()-ts)
