#toycipher.py
#这是一个feistel结构、循环轮数为4轮、分组长度16bits、初始密钥长度16bits、轮密钥长度为8bits的玩具算法

S_BOXES = [#代换盒，共两个
    [0x3,0x9,0x0,0x4,0x8,0x1,0x5,0xf,0xb,0x2,0xc,0x6,0xd,0xe,0x7,0xa],
    [0xc,0x6,0xa,0x5,0x7,0xb,0x9,0x1,0xf,0x8,0x2,0x0,0xe,0x4,0xd,0x3]
]
P_BOX=[3,7,0,2,5,4,1,6]#置换表
INV_P_BOX=[2,6,3,0,5,4,7,1]#逆置换表
COUNTER=[0xa3,0x47,0x6c,0xdf]#计数参数
#置换
def permutation(x:int,p_box:list)->int:
    y,b=0,1
    for i in range(8):
        if b&x:y|=(1<<p_box[i])
        b<<=1
    return y

#代换
def substitution(x:int)->int:
    y=0
    for i in range(2):#从低到高每4bits使用一个S盒代换
        y|=(S_BOXES[i][x&0xf]<<(i*4))
        x>>=4
    return y

#轮函数：
#将8比特输入先与轮密钥进行异或，再进行一次S盒代换，最后进行一次置换
def round_function(x:int,rk:int)->int:
    return permutation(substitution(x^(rk&0xff)),P_BOX)

#轮结构：
def round_structure(x:int,rk:int)->int:
    msb, lsb = (x >> 8) & 0xff, x & 0xff
    temp=lsb
    lsb=msb^round_function(lsb,rk)
    msb=temp
    return msb<<8|lsb

#密钥扩展算法：
#将第i轮输入先循环左移3位，同时作为下一轮输入，然后取低有效8比特，对其进行S盒代换，再与本轮参数（COUNTER）异或，作为第i轮的轮密钥
def key_expansion(key:int)->list:
    round_keys=[]
    for i in range(4):
        key=key<<3|key>>13
        rk=substitution(key&0xff)^COUNTER[i]
        round_keys.append(rk)
    return round_keys

def encrypt(plaintext:int,round_keys:list)->int:
    x=plaintext
    for r in range(4):
        x=round_structure(x,round_keys[r])
    return (x&0xff)<<8|((x>>8)&0xff)

def decrypt(ciphertext:int,round_keys:list)->int:
    x = ciphertext
    for r in range(3,-1,-1):
        x = round_structure(x, round_keys[r])
    return (x&0xff)<<8|((x>>8)&0xff)