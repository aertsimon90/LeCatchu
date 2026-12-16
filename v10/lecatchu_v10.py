# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# Everything was built from scratch.
# There are many different paths to reach the very top, but there is only one summit-let there be only one path for you. Let your path be LeCatchu.
# COMING SOON.

import sys

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash:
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

q = LeCustomHash()
for h in range(-255, 512):
    print(q.inthash_onebyte(h))
