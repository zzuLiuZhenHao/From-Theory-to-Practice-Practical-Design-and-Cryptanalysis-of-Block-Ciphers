# 从理论到实践：分组密码设计与攻击方法实战
## 一、概述

本项目基于分组密码及其攻击方法的理论知识学习基础，通过Python编程手动实现核心内容，具体包括：
- 分组密码玩具算法 ToyCipher 的完整实现
- 各类经典分组密码攻击方法（差分攻击、线性攻击、截断差分攻击等）的算法落地

本研究旨在通过代码编写的实践过程，深入理解分组密码结构设计的核心原理，掌握各类攻击方法的技术细节（如差分传播路径构造、线性逼近表分析等），最终提升对分组密码结构安全性的认知水平，为研究生阶段的相关科研与实践工作筑牢理论与工程基础。

# 二、玩具分组密码 ToyCipher 算法

ToyCipher 是基于 Feistel 网络结构设计的轻量化分组密码，适用于分组密码原理教学与攻击实验。其参数精简、逻辑清晰，完整保留分组密码核心组件，以下为算法核心定义与实现说明。

## 2.1 核心参数与基础组件

算法固定参数：16bits 分组长度、16bits 初始密钥长度、8bits 轮密钥长度，采用 4 轮迭代 Feistel 结构。核心组件及功能如下：

- S盒：2个4bit→4bit代换盒，提供非线性混淆能力，打破明文与密文线性关联；

- P盒与逆P盒：8bit位置换表，实现数据扩散，放大雪崩效应，逆P盒用于解密反向运算；

- COUNTER：4个8bit常量，为轮密钥生成引入差异化因子，避免轮密钥线性关联。

```python

# 2个4bit→4bit代换盒（S盒，非线性核心）
S_BOXES = [
    [0x3,0x9,0x0,0x4,0x8,0x1,0x5,0xf,0xb,0x2,0xc,0x6,0xd,0xe,0x7,0xa],
    [0xc,0x6,0xa,0x5,0x7,0xb,0x9,0x1,0xf,0x8,0x2,0x0,0xe,0x4,0xd,0x3]
]
# 8bit置换表（P盒）与逆置换表（扩散核心）
P_BOX = [3,7,0,2,5,4,1,6]
INV_P_BOX = [2,6,3,0,5,4,7,1]
# 密钥扩展辅助常量（4个8bit十六进制值，对应4轮迭代）
COUNTER = [0xa3,0x47,0x6c,0xdf]
```

## 2.2 核心运算函数

核心运算函数含置换与代换，是算法混淆、扩散能力的基础，运算流程如下：

```python

# 置换函数：8bit数据按指定置换表重排，支持正/逆向置换
def permutation(x:int, p_box:list)->int:
    y, b = 0, 1
    for i in range(8):
        if b & x:
            y |= (1 << p_box[i])
        b <<= 1
    return y

# 代换函数：8bit数据拆分为两个4bit半字节，分别通过S盒代换
def substitution(x:int)->int:
    y = 0
    for i in range(2):
        y |= (S_BOXES[i][x & 0xf] << (i*4))
        x >>= 4
    return y
```

## 2.3 轮结构与轮函数

轮函数是Feistel结构核心，轮结构实现单轮迭代，具体逻辑如下：

```python

# 轮函数：8bit输入，经密钥混合、S代换、P置换输出8bit结果
def round_function(x:int, rk:int)->int:
    return permutation(substitution(x ^ (rk & 0xff)), P_BOX)

# Feistel轮结构：16bit数据拆分高低8位，执行单轮迭代
def round_structure(x:int, rk:int)->int:
    msb, lsb = (x >> 8) & 0xff, x & 0xff
    temp = lsb
    lsb = msb ^ round_function(lsb, rk)
    msb = temp
    return msb << 8 | lsb
```

### 轮函数流程

1. 密钥混合：输入数据与8bit轮密钥逐位异或，实现数据与密钥混淆；

2. S盒代换：异或结果经非线性代换，强化混淆效果；

3. P盒置换：代换结果位重排，实现数据扩散。

### Feistel轮结构流程

1. 拆分：16bit数据拆分为高8位（msb）和低8位（lsb）；

2. 运算：低8位经轮函数处理后，与高8位异或得到新低8位；

3. 交换：原低8位作为新高8位，重组为16bit数据输出。

## 2.4 密钥扩展与加解密

密钥扩展生成轮密钥，加解密依托Feistel结构可逆性实现，流程如下：

```python

# 密钥扩展：16bit初始密钥生成4个8bit轮密钥
def key_expansion(key:int)->list:
    round_keys = []
    for i in range(4):
        key = key << 3 | key >> 13  # 16bit密钥循环左移3位
        rk = substitution(key & 0xff) ^ COUNTER[i]
        round_keys.append(rk)
    return round_keys

# 加密函数：16bit明文经4轮迭代，最终交换高低8位输出密文
def encrypt(plaintext:int, round_keys:list)->int:
    x = plaintext
    for r in range(4):
        x = round_structure(x, round_keys[r])
    return (x & 0xff) << 8 | ((x >> 8) & 0xff)

# 解密函数：16bit密文逆序使用轮密钥，经4轮迭代还原明文
def decrypt(ciphertext:int, round_keys:list)->int:
    x = ciphertext
    for r in range(3, -1, -1):
        x = round_structure(x, round_keys[r])
    return (x & 0xff) << 8 | ((x >> 8) & 0xff)
```

### 密钥扩展流程

1. 循环左移：16bit密钥循环左移3位，更新密钥值；

2. 处理生成：截取低8位经S盒代换，再与对应COUNTER常量异或，得到轮密钥；

3. 循环4次，生成4个轮密钥组成列表。

### 加解密流程

1. 加密：明文按顺序使用轮密钥，经4轮Feistel迭代，最终交换高低8位输出密文；

2. 解密：密文逆序使用轮密钥，重复4轮迭代，交换高低8位后还原明文（复用轮结构函数）。

## 2.5 算法小结

ToyCipher 以极简形式实现分组密码核心逻辑，通过 S 盒提供非线性混淆、P 盒实现数据扩散，依托 Feistel 结构保障加解密可逆性。其轻量化设计便于快速部署与调试，是分组密码攻击方法（差分、线性攻击等）实战验证的优秀载体。另外，该算法仅用于攻击方法的验证，仅保证加解密正确性，并没有验证安全性，不能作为实际生产中使用的密码算法。

# 三、各类分组密码攻击的原理、流程及实现

## 3.1 差分密码攻击

差分密码攻击是一种针对分组密码的经典选择明文攻击方法。它通过分析特定输入差分（即两个明文的异或值）与输出差分之间的统计关系，来推测密钥信息。下面以前文所述的玩具算法`ToyCipher`为例，介绍差分攻击的基本概念、流程和具体实现。

### 3.1.1 基本概念

- **差分**：指两个明文或中间状态之间的异或结果。例如，若明文为 $x_1$ 和 $x_2$，则它们的差分为 $\alpha = x_1 \oplus x_2$。
- **S盒差分分布表（DDT）**：记录了S盒对所有可能输入差分 $\alpha$ 产生输出差分 $\beta$ 的次数。通过DDT可以知道某个差分路径发生的概率。
- **高概率差分路径**：如果某条从输入到输出的差分路径具有较高的发生概率（远高于随机猜测的 $1/2^n$），就可以被用来进行密钥恢复。


### 3.1.2 攻击流程

差分密码攻击的主要步骤如下：

1. **构建S盒的差分分布表（DDT）**  
   遍历所有可能的输入对，统计每个输入差分对应的输出差分出现的次数，从而得到每个S盒的DDT。

2. **搜索高概率的差分路径**  
   从选定的输入差分 $\alpha$ 出发，通过递归方式模拟差分在各轮中的传播，计算到达第3轮输出时的差分 $\beta$ 及其对应概率。由于Feistel结构的特性，差分传播主要受S盒和置换影响，而轮密钥加操作不影响差分。

3. **收集明密文对并筛选候选密钥**  
   - 随机生成大量满足输入差分 $\alpha$ 的明文对 $(x_1, x_2)$，并获取对应的密文 $(y_1, y_2)$。
   - 对最后一轮进行逆操作（即部分解密），尝试所有可能的8位轮密钥。
   - 若部分解密后的中间状态差分等于预期的 $\beta$，则认为该密钥“有效”，计数加一。
   - 最终选择计数最高的密钥作为真实轮密钥的猜测。

### 3.1.3 具体实现

代码主要分为三个部分：

#### （1）计算S盒的差分分布表（DDT）

```python
def ddt_calculate(s_box):
    ddt = [[0 for _ in range(1<<4)] for _ in range(1<<4)]
    for alpha in range(1<<4):
        for x0 in range(1<<4):
            x1 = x0 ^ alpha
            ddt[alpha][s_box[x0] ^ s_box[x1]] += 1
    return ddt
```
该函数遍历所有输入对，统计每个输入差分 $\alpha$ 对应的输出差分 $\beta$ 的出现次数，生成一个 $16 \times 16$ 的 DDT。

#### （2）递归计算差分路径的概率
```python
def difference_transmission(alpha:int,delta:int,p:float,r:int,difference:dict)->None:
    #最初的输入差分alpha、当前差分delta、当前概率p、当前轮数r、存储结果的字典difference
    # 2.3终止条件
    if r == 4:  # 当进入第四轮时，说明前三轮差分路径已经完成，故将计算的概率累加到邻接表difference中返回即可
        difference[alpha][delta] = difference[alpha].get(delta, 0) + p
        return

    #2.1 初始工作
    msb,lsb=(delta>>8)&0xff,delta&0xff  #首先分离高低8比特差分
    next_msb=lsb    #事先预存下一轮的高8比特差分

    #2.2 轮结构
    #2.2.1 轮密钥加
    #根据异或的数学特性，轮密钥加不影响差分值，故没有相关代码

    #2.2.2 S盒代换
    for next_lsb in range(1<<8):    #遍历所有可能的S盒代换输出，2个4bits输出S盒对应2^8种可能的输出
        next_p=p
        for i in range(2):    #从低到高依次分析两个S盒
            input_beta,output_beta=(lsb>>(i*4))&0xf,(next_lsb>>(i*4))&0xf   #当前S盒的输入输出
            if DDTs[i][input_beta][output_beta]==0:break   #如果当前输入输出对应的差分概率为0，则没有意义，当前输出直接排除
            next_p*=DDTs[i][input_beta][output_beta]/(1<<4)   #将当前S盒输入输出对应的差分概率加入列表
            if i==1:    #如果成功到达最后一个S盒，说明一种可能的输出对应的概率已经计算完成
                #2.2.3 置换
                next_lsb=toycipher.permutation(next_lsb,toycipher.P_BOX)    #最后进行置换，根据数学性质，两个输入进行相同置换后，差分值也会进行同样的置换

                #2.3 与高8比特异或
                next_lsb^=msb    #根据异或的数学性质，两个输入与各自的高8比特异或后，差分值为与二者高8比特差分值异或后的值

                next_delta=(next_msb<<8)|next_lsb
                difference_transmission(alpha,next_delta,next_p,r+1,difference)
```
`difference_transmission` 函数从初始差分 $\alpha$ 开始，逐轮模拟差分传播：
- 分离当前轮的高低字节；
- 遍历所有可能的 S 盒输出组合；
- 利用 DDT 查询每一步的概率，并累乘；
- 经过置换和异或后，进入下一轮；
- 到达第 4 轮（即完成 3 轮加密）时，将最终差分 $\delta$ 和对应概率 $p$ 记录下来。

> **注意**：由于多条路径可能产生相同的输出差分，因此不能提前剪枝，需累加所有路径的概率。

#### （3）执行差分攻击并恢复密钥
```python
def differential_cryptanalysis(alpha:int,beta:int,round_keys:list,n:int)->tuple:
    #高概率差分对alpha、beta、真实密钥key、测试规模n
    probable_keys_counter=[0 for _ in range(0,1<<8)]
    for _ in range(n):  #随机生成n次明文
        x1=random.randint(0,1<<16)
        x2=x1^alpha #生成搭档明文
        y1_5,y2_5=toycipher.encrypt(x1,round_keys),toycipher.encrypt(x2,round_keys)    #加密的得到第r轮密文

        #进行最后一轮加密的逆向操作
        y1_4,y2_4=((y1_5&0xff)<<8)|((y1_5>>8)&0xff),((y2_5&0xff)<<8)|((y2_5>>8)&0xff)   #先进行左右交换
        msb1_4,lsb1_4=(y1_4>>8)&0xff,y1_4&0xff      #再分离成高低比特进行后续操作
        msb2_4,lsb2_4=(y2_4>>8)&0xff,y2_4&0xff
        for probable_key in range(1<<8):     #轮密钥只有8bits，候选密钥空间为2^8
            lsb1_3,lsb2_3=msb1_4,msb2_4
            msb1_3=toycipher.round_function(lsb1_3,probable_key)^lsb1_4
            msb2_3=toycipher.round_function(lsb2_3,probable_key)^lsb2_4
            y1_3,y2_3=(msb1_3<<8)|lsb1_3,(msb2_3<<8)|lsb2_3
            if y1_3^y2_3==beta:     #如果解密后第三轮输出差分恰好为beta，则增加计数值
                probable_keys_counter[probable_key]+=1
    max_probable_keys = [key for key in range(1<<8) if probable_keys_counter[key] == max(probable_keys_counter)]
    #将所有次数等于最大值的候选密钥放在一个集合里
    return probable_keys_counter,max_probable_keys
```

`differential_cryptanalysis` 函数是攻击的主逻辑：
- 输入高概率差分对 $(\alpha, \beta)$、真实轮密钥列表 `round_keys` 和测试样本数 $n$；
- 随机生成 $n$ 对明文，满足 $x_1 \oplus x_2 = \alpha$；
- 对每对密文，尝试所有 $2^8 = 256$ 个可能的第 4 轮密钥；
- 对每个候选密钥，逆向执行最后一轮操作，检查中间状态差分是否等于 $\beta$；
- 统计每个密钥的“命中”次数，返回计数最高的密钥作为猜测结果。

该方法利用了差分路径的非均匀性——正确密钥会使得中间差分更频繁地匹配 $\beta$，因此在统计上会脱颖而出。

> **提示**：实际攻击中，通常需要先通过分析找到一条概率显著高于随机的差分路径（如 $\alpha \rightarrow \beta$ 概率为 $1/4$ 而非 $1/256$），才能保证攻击效率。

## 3.2 线性密码攻击

线性密码攻击是一种经典的已知明文攻击方法，它通过寻找密码算法中输入比特、输出比特与密钥比特之间存在的**高偏差线性逼近关系**（即概率显著偏离 0.5 的线性表达式），利用大量明密文对进行统计分析，从而恢复部分或全部密钥。下面以前文所述的玩具算法`ToyCipher`为例，介绍线性攻击的基本概念、流程和具体实现。

### 3.2.1 基本概念

- **线性掩码（Linear Mask）**：用于选择参与线性关系的比特位。例如，掩码 $\alpha$ 与明文 $x$ 的内积 $\alpha \cdot x$ 表示对 $x$ 中被 $\alpha$ 选中的比特做异或。
- **内积（Dot Product）**：定义为两个整数在二进制下对应位相乘再异或的结果，即 $\alpha \cdot x = \bigoplus_{i} (\alpha_i \land x_i)$。
- **偏差（Bias）**：线性表达式成立的概率 $p$ 与 0.5 的偏离程度，定义为 $\varepsilon = p - 0.5$。偏差越大（绝对值），该线性关系越“有用”。
- **堆积引理（Piling-up Lemma）**：用于计算多个独立线性近似组合后的总偏差。若各子偏差为 $\varepsilon_1, \varepsilon_2, \dots, \varepsilon_n$，则总偏差为  
  $$
  \varepsilon = 2^{n-1} \cdot \varepsilon_1 \varepsilon_2 \cdots \varepsilon_n
  $$
- **线性逼近表（LAT）**：记录 S 盒所有输入掩码 $\alpha$ 与输出掩码 $\beta$ 对应的偏差（或计数），是构建线性路径的基础。


### 3.2.2 攻击流程

线性密码攻击的主要步骤如下：

1. **构建 S 盒的线性逼近表（LAT）**  
   遍历所有输入 $x$ 和所有掩码对 $(\alpha, \beta)$，统计满足 $\alpha \cdot x = \beta \cdot S(x)$ 的次数，转换为偏差形式存储。

2. **搜索高偏差的线性壳（Linear Hull）**  
   从选定的输入掩码 $\alpha$ 出发，递归模拟掩码在各轮中的传播：
   - 利用 Feistel 结构特性，确定每轮 S 盒的有效输出掩码；
   - 遍历所有可能的分支掩码组合；
   - 利用 LAT 查询每一步的偏差，并通过堆积引理计算路径总偏差；
   - 同时记录该路径对轮密钥的线性表达式（即轮密钥系数）；
   - 多条路径若产生相同的轮密钥系数，则其偏差可累加。

3. **利用高偏差线性关系恢复密钥**  
   - 随机生成大量明密文对；
   - 对每个候选轮密钥，逆向执行最后一轮操作，得到第 3 轮的中间状态；
   - 计算线性表达式 $\alpha \cdot P \oplus \beta \cdot C_3$ 的值；
   - 统计结果为 0 或 1 的频次；
   - 根据偏差符号判断表达式更倾向于等于 0 还是 1，从而筛选出最可能的密钥。

### 3.2.3 具体实现

以下是线性攻击的核心模块说明：

#### （1）辅助函数：内积与堆积引理

```python
def dp(x: int, y: int) -> int:
    v, l = 0, max(x.bit_length(), y.bit_length())
    for i in range(l):
        v ^= ((x >> i) & 1) & ((y >> i) & 1)
    return v

def pu(biases: list) -> float:
    n = len(biases)
    final_bias = 1 << (n - 1)
    for bias in biases:
        final_bias *= bias
    return final_bias
```
`dp` 函数计算两个整数的二进制内积（即对应位相与后再异或）。`pu` 函数根据堆积引理，将多个归一化偏差（如 $0.125$）组合成总偏差。

#### （2）计算 S 盒的线性逼近表（LAT）

```python
def lat_calculate(s_box: list) -> list:
    lat = [[-((1 << 4) // 2) for _ in range(1 << 4)] for _ in range(1 << 4)]
    for alpha in range(1 << 4):
        for x in range(1 << 4):
            y = s_box[x]
            for beta in range(1 << 4):
                if dp(alpha, x) == dp(beta, y):
                    lat[alpha][beta] += 1
    return lat
```
该函数遍历所有输入 $x$，对每对掩码 $(\alpha, \beta)$，检查是否满足 $\alpha \cdot x = \beta \cdot S(x)$。初始值设为 $-8$（即 $-16/2$），每满足一次就加 1，最终得到的是偏差（而非原始计数）。

#### （3）递归搜索高偏差线性壳
```python
def find_linear_characteristic(alpha,delta,r,bias,keys_coefficient,linear_hulls):
    #最初的输入掩码alpha、当前掩码delta、循环轮数r、当前路径偏差bias、当前轮密钥参数keys_coefficient、存储线性壳及其轮密钥系数和偏差的字典linear_hulls
    if r==4:#终止条件：当循环到达第r轮（玩具算法的第四轮），说明该r-1轮线性壳已经找到，记录当前路径的线性壳以及轮密钥系数和概率
        if delta not in list(linear_hulls[alpha].keys()):linear_hulls[alpha][delta]={}
        if tuple(keys_coefficient) not in list(linear_hulls[alpha][delta].keys()):
            linear_hulls[alpha][delta][tuple(keys_coefficient)]=0
        linear_hulls[alpha][delta][tuple(keys_coefficient)]+=bias
        #为了恢复表达式右边的值，我们要保存线性壳对应的系数列表并累加其对应的偏差，因为即使这些路径不同，但它们的轮密钥系数相同，贡献可以累加
        #而如果偏差值正负波动比较大，那么累加之后的结果更趋向于0，恰恰说明该轮密钥系数对应表达式的值不稳定，所以不能使用
        return

    #3.1 分为高低比特掩码
    msb,lsb=(delta>>8)&0xff,delta&0xff

    # 注意：因为异或操作要求参与异或的双方掩码必须相等，才能得到固定的输出，
    # 而轮函数得到的结果将与高8比特掩码进行异或，因此，输出掩码的lsb（next_lsb）一定等于输入掩码的msb（msb），同时也是轮函数的输出掩码
    # 由此可以反推S盒有效的输出掩码为P^-1(msb)，其中P^-1是置换的逆运算
    # 该运算的结果在输入传递进来之后就已经注定，所以只计算一次，节省计算资源
    effective_s_output = toycipher.permutation(msb, toycipher.INV_P_BOX)  # 用逆置换表进行置换运算，逆向推出S盒的有效输出
    next_lsb=msb

    #3.2 分支运算
    for beta1 in range(1<<8):    #beta1代表进入轮函数分支的掩码
        beta2=lsb^beta1     #分支运算满足alpha=beta1^beta2
        next_msb=beta2    #beta2代表传递到下一轮高比特的掩码

        #3.3 轮函数
        #3.3.1 轮密钥加
        #轮密钥本身就是线性表达式要恢复的一部分，在做异或操作时获得了密钥表达式的系数（参与异或运算的另一个线性掩码），因此更新轮密钥系数列表
        next_keys_coefficient=keys_coefficient[:]#注意使用切片形式，不然会深拷贝
        next_keys_coefficient.append(beta1)#将系数添加到轮密钥系数列表中

        #3.3.2 S盒代换
        biases=[bias]
        for i in range(2):    #从低到高遍历每个S盒输入输出
            s_input,s_output=(beta1>>(i*4))&0xf,(effective_s_output>>(i*4))&0xf    #当前S盒的输入输出
            if LATs[i][s_input][s_output]==0:break
            biases.append(LATs[i][s_input][s_output]/(1<<4))    #将偏差加入列表，方便后续堆积引理计算
            if i==1:    #如果成功进入最后一个S盒，说明当前输出掩码对应的偏差计算已经完成
                next_bias=pu(biases)

                #3.3.3 置换
                #3.4 异或运算
                #函数体开头部分已经叙述了原因并给出了next_lsb的值，此处省略

                next_delta=(next_msb<<8)|next_lsb
                find_linear_characteristic(alpha, next_delta, r+1, next_bias, next_keys_coefficient, linear_hulls)
```
`find_linear_characteristic` 函数从输入掩码 $\alpha$ 开始，逐轮传播掩码：
- 利用 Feistel 结构，推导出 S 盒的有效输出掩码为 `permutation(msb, toycipher.INV_P_BOX)`；
- 遍历所有可能的轮函数输入掩码 `beta1`，并计算对应的 `beta2 = lsb ^ beta1`；
- 将 `beta1` 作为当前轮密钥在线性表达式中的系数，加入 `keys_coefficient` 列表；
- 查询 LAT 获取每个 S 盒的偏差，用堆积引理计算路径总偏差；
- 到达第 4 轮时，将结果存入字典 `linear_hulls[alpha][delta][tuple(keys_coefficient)]`，相同密钥系数的偏差会累加。

> **注意**：多条不同路径可能对应相同的轮密钥线性表达式（即系数元组相同），此时它们的偏差应合并，这体现了“线性壳”的核心思想——总偏差是所有路径贡献之和。

#### （4）执行线性攻击并恢复密钥
```python
def linear_cryptanalysis(alpha,beta,bias,round_keys,n):#高偏差线性壳(alpha,beta)、偏差bias、真实轮密钥round_keys
    plaintexts,ciphertexts=[],[]
    for i in range(n):#首先随机生成n个明密文对
        p0=random.randint(0,1<<16)
        c5=toycipher.encrypt(p0,round_keys)
        plaintexts.append(p0)
        ciphertexts.append(c5)

    keys_counter=[0 for _ in range(1<<8)]#初始化候选轮密钥的计数表
    for k in range(1<<8):#遍历所有候选轮密钥
        for i in range(n):#然后遍历所有的明密文对，并进行如下操作：
            p0,c5=plaintexts[i],ciphertexts[i]

            #先进行最后一轮加密的逆向操作
            c5_msb,c5_lsb=(c5>>8)&0xff,c5&0xff
            c4_msb,c4_lsb=c5_lsb,c5_msb#恢复交换的位置
            c3_lsb=c4_msb
            c3_msb=c4_lsb^toycipher.round_function(c3_lsb,k)
            c3=c3_msb<<8|c3_lsb

            #再计算表达式的值，如果等于0，则该密钥对应计数器值+1
            if dp(alpha,p0)^dp(beta,c3)==0:keys_counter[k]+=1
    max_count,min_count=max(keys_counter),min(keys_counter)#找到计数器中的最大和最小值
    if abs(max_count-n/2)>abs(min_count-n/2):#如果最大值的偏差比最小值的偏差大
        probable_keys=[k for k in range(1<<8) if keys_counter[k]==max_count]#将计数等于最大值的密钥作为正确密钥
        #同时也说明，左边的值倾向于0
        if bias>0:#如果偏差大于0（概率大于0.5），说明表达式更倾向于相等，所以右边的值倾向于0
            tendency=0
        else:tendency=1#否则表达式更倾向于不相等，所以右边的值倾向于1
    else:#如果最小值的偏差比最大值的偏差大
        probable_keys=[k for k in range(1<<8) if keys_counter[k]==min_count]#将计数等于最小值的密钥作为正确密钥
        #同时也说明，左边的值倾向于1
        if bias>0:#如果偏差大于0（概率大于0.5），说明表达式更倾向于相等，所以右边的值倾向于1
            tendency=1
        else:tendency=0#否则表达式更倾向于不相等，所以右边的值倾向于0
    return probable_keys,tendency
```
`linear_cryptanalysis` 函数是攻击的主逻辑：
- 输入高偏差线性壳 $(\alpha, \beta)$、其偏差 `bias`、真实轮密钥 `round_keys` 和样本数 $n$；
- 随机生成 $n$ 个明密文对；
- 对每个候选密钥 $k \in [0, 255]$：
  - 逆向执行最后一轮（包括左右交换和轮函数逆运算），得到第 3 轮中间状态 $C_3$；
  - 计算线性表达式 $\alpha \cdot P \oplus \beta \cdot C_3$ 的值；
  - 若结果为 0，则对应密钥的计数器加 1；
- 统计完成后，比较最大值和最小值哪个离 $n/2$ 更远：
  - 若最大值偏差更大，且 `bias > 0`，说明表达式倾向于等于 0；
  - 若最大值偏差更大，但 `bias < 0`，说明表达式倾向于等于 1；
  - 反之亦然；
- 返回计数极值对应的密钥列表和表达式的倾向值 `tendency`。

该方法有效的原因是：只有正确的轮密钥才能使线性表达式表现出与理论偏差一致的统计倾向，而错误密钥的统计结果会接近随机（即约 $n/2$ 次为 0）。

> **提示**：实际攻击中，通常先通过搜索找出偏差绝对值较大的线性壳（如 $|\varepsilon| \geq 0.03$），并优先使用偏差最高的前几条路径联合投票，可显著提高密钥恢复的成功率。

# 四、使用说明
本项目基于标准 Python 实现，无需安装第三方依赖，适用于教学演示与实验验证。

## 4.1环境要求
- Python 3.7 或更高版本
- 操作系统：Windows / macOS / Linux 均可

## 4.2项目结构
```
block-cipher-attack/
├── toycipher.py # ToyCipher 加解密与密钥扩展实现
├── differential_attack.py # 差分攻击核心逻辑
├── linear_attack.py # 线性攻击核心逻辑
└── tests/
    ├── toycipher_test # 玩具算法功能测试脚本
    ├── differential_attack_test.py # 差分攻击测试脚本
    └── linear_attack_test.py # 线性攻击测试脚本
```
所有测试脚本通过相对路径自动导入 `src` 模块，**无需手动配置环境变量**。
## 4.3快速开始

### 4.3.1运行玩具算法功能测试
在项目根目录执行：
```bash
python tests/toycipher_test.py
```
该测试将：
- 随机生成 50 个主密钥；
- 每个密钥下加密 50 个随机明文（共 2500 次）；
- 验证 decrypt(encrypt(P)) == P 是否恒成立；
- 前 3 个密钥展示完整流程（轮密钥、明文、密文、解密结果）；
- 最终输出成功率统计。

预期结果：成功率 100%，否则说明核心实现存在 bug。
### 4.3.2运行差分攻击测试
在项目根目录执行：
```bash
python tests/differential_attack_test.py
```
该测试将：
- 构建并打印两个 S 盒的差分分布表（DDT）；
- 使用 16 个单比特翻转输入差分（覆盖明文全部 16 位）；
- 搜索概率 ≥ 5% 的高概率差分路径；
- 选取前 5 条路径，在 10k / 20k / 50k 三种样本规模下分别攻击；
- 对每条路径的候选密钥进行投票计数；
- 输出正确密钥得票比例，并判定是否成功恢复第 4 轮密钥（rk3）。

预计耗时：1～3 分钟（取决于 CPU 性能）

预期结果：在所有样本下，正确密钥应进入最高票候选列表。

### 4.3.3运行线性攻击测试
在项目根目录执行：
```bash
python tests/linear_attack_test.py
```
该测试将：
- 构建并打印两个 S 盒的线性逼近表（LAT）；
- 搜索 |偏差| ≥ 0.05 的高偏差线性壳；
- 选取前 10 条路径，在 10k / 20k / 50k 三种样本规模下分别攻击；
- 对每条路径：
  - 显示线性表达式（如 ⟨α,P⟩ ⊕ ⟨β,C₃⟩ = ⟨k₀,rk₀⟩ ⊕ ⟨k₁,rk₁⟩）；
  - 验证表达式右边实际值与统计倾向是否一致；
  - 输出所有候选密钥（标记真实密钥）；
  - 采用投票机制汇总结果，输出正确密钥得票比例。

预计耗时：2～5 分钟（因路径更多、计算更复杂）

预期结果：在所有样本下，正确密钥应获得显著高票。

## 4.4注意事项
所有攻击均针对 `ToyCipher` 的第 4 轮密钥（8 位），非完整 16 位主密钥；

攻击成功率依赖于差分/线性路径的质量，理论成功率 > 90%（在足够样本下）；

本项目仅用于教学与研究目的，不可用于实际密码系统；

若攻击失败，可尝试：
- 增大样本量（修改测试脚本中的 n 值）；
- 降低路径筛选阈值（如将 threshold=0.05 改为 0.03）。

# 五、总结与展望
本次实验围绕分组密码的两种经典分析方法——差分密码攻击与线性密码攻击，完成了从理论理解、算法推导到代码实现的完整流程。通过对简化版密码算法 `ToyCipher` 的攻击实践，不仅加深了对 S 盒差分分布表（DDT）、线性逼近表（LAT）、高概率路径搜索、密钥恢复统计等核心概念的理解，也锻炼了将密码分析理论转化为可运行代码的能力。

尽管当前实现已在小规模玩具密码上验证有效，但仍存在诸多可改进之处，例如：攻击效率较低、未支持多路径联合分析、缺乏自动化最优路径选择机制等。

未来，我将继续深入学习现代密码分析技术（如积分攻击、不可能差分、代数攻击等），并逐步优化现有代码结构，提升其通用性与可扩展性。同时，我会持续维护本项目的代码仓库，修复潜在问题，补充文档说明，并尝试适配更多教学级密码算法，以期构建一个便于学习与实验的轻量级密码分析工具集。

欢迎同行交流与指正！
