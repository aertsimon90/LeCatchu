# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# Everything was built from scratch.
# The summit isn't crowded—there is only one path worthy of it. LeCatchu.
# COMING SOON.

import sys

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash:
    def __init__(self, masksteps=90):
        self.p = 26874162980237961996882280910979 # hash algo key (not a prime)
        self.intr = 10**masksteps # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p<self.intr:
            self.p=self.p*self.p
        self.c = 6364136223846793007
    def intpr_onebyte(self, i): # basic integer algo for one byte (not a hash)
        return ((self.p*(i+1)+i*3)*self.c+i)%self.intr
    def intpr_onebyte_noloop(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        x = (self.p*(i+1)+i*3)*self.c+i
        i2 = int(str(x)[::-1])
        return ((self.p+i2)*(i2+1)*self.c+i2+i)%self.intr
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2=len(il)
        return sum([c2:=((c2+(((self.p)*(i+1)+i*3)*self.c+i))*3)%self.intr for i in il])
    def inthide(self, i): # integer algo hiding
        n=abs(int(i))or self.p+1;b=max(64,n.bit_length());m=(1<<b)-1;h2,h3=b>>1,b//3;s=(n^(n>>1)^(n+self.p))&m;o,t,x=0,n,0
        while t:
            h=t%10;t//=10;r=(h+x)%(b-1)+1;s=((s^((s>>r)|((s<<(b-r))&m)))*((n+h+1)|1))&m;s^=s>>h2;d=(s^(s>>h2)^(s>>h3))%10;o=o*10+(d if x else d%9+1);x+=1
        return o 
