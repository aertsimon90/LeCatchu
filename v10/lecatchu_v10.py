# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# Everything was built from scratch.
# There are many different paths to reach the very top, but there is only one summit-let there be only one path for you. Let your path be LeCatchu.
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
    def __init__(self):
        self.p = 2 # hash algo key/prime
    def intpr_onebyte(self, i): # basic integer algo for one byte (not a hash)
        return ((self.p+i)*(i+1))
    def inthd_onebyte(self, i): # basic integer hiding algo for one byte (not a hash)
        return (self.p+(i**2))
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2=len(il)
        return sum([c2:=(c2+(((self.p+i)*(i+1))))*2 for i in il])
    def inthid(self, i): # basic integer shuffle algo
        n=abs(int(i))or self.p+1;b=max(64,n.bit_length());m=(1<<b)-1;s=(n^(int(str(n)[::-1])<<1)^(n+self.p))&m;o=0
        for x,c in enumerate(str(n)):
            h=int(c);r=(h+x)%(b-1)+1;s=((s^((s>>r)|((s<<(b-r))&m)))*((n+h+1)|1))&m;s^=s>>(b//2);o=o*10+(s^(s>>(b//2))^(s>>(b//3)))%10
        return o
    def inthid2(self, i):
        i2=(i*((i%512)+2))+i
        o=2
        for x,c in enumerate(str(i2)):
            o=(o+((int(c)+1)*x))*2
        return (o+i)*i2
    def inthid3(self, i):
        n = abs(int(i)) or self.p + 1
        b = max(64, n.bit_length())
        m = (1 << b) - 1
        o = 2
        for x, c in enumerate(str(n)):
            o = (o + ((int(c) + 1) * (x + 1))) * 2
        s = (n ^ o ^ (n + self.p)) & m
        for x in range(4):
            r = ((s + x) % (b - 1)) + 1
            s = ((s ^ ((s >> r) | ((s << (b - r)) & m))) * ((n + o + x) | 1)) & m
        return (s ^ n ^ o) & m
    def inthid4(self, i):
        n = abs(int(i)) or self.p + 1
        b = max(64, n.bit_length())
        m = (1 << b) - 1
        half = b >> 1
        third = b // 3
        s = (n ^ (n >> 1) ^ (n + self.p)) & m
        o = 0
        t = n
        x = 0
        while t:
            h = t % 10
            t //= 10
            r = ((h + x) % (b - 1)) + 1
            s = ((s ^ ((s >> r) | ((s << (b - r)) & m))) * ((n + h + 1) | 1)) & m
            s ^= s >> half
            o = o * 10 + (s ^ (s >> half) ^ (s >> third)) % 10
            x += 1
        return o
    def inthid5(self, i):
        n=abs(int(i))or self.p+1;b=max(64,n.bit_length());m=(1<<b)-1;h2,h3=b>>1,b//3;s=(n^(n>>1)^(n+self.p))&m;o,t,x=0,n,0
        while t:
            h=t%10;t//=10;r=(h+x)%(b-1)+1;s=((s^((s>>r)|((s<<(b-r))&m)))*((n+h+1)|1))&m;s^=s>>h2;o=o*10+(s^(s>>h2)^(s>>h3))%10;x+=1
        return o
q=LeCustomHash()
inputhash=1024*1024
import time
ts=time.time()
print(q.inthid(inputhash))
print((time.time()-ts)*1000)
ts=time.time()
print(q.inthid2(inputhash))
print((time.time()-ts)*1000)
ts=time.time()
print(q.inthid3(inputhash))
print((time.time()-ts)*1000)
ts=time.time()
print(q.inthid4(inputhash))
print((time.time()-ts)*1000)
ts=time.time()
print(q.inthid5(inputhash))
print((time.time()-ts)*1000)
