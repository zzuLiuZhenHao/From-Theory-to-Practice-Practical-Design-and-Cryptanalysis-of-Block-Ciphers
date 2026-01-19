import toycipher
import random
import heapq

#1.子模块
#dp为dot_product缩写，内积函数
def dp(x:int,y:int)->int:
    v,l=0,max(x.bit_length(),y.bit_length())
    for i in range(l):#内积的标准定义
        v^=((x>>i)&1)&((y>>i)&1)
    return v

#pu为piling_up缩写，堆积引理计算公式（偏差版）
def pu(biases:list)->float:    #参与异或运算的偏差列表
    n=len(biases)    #参与异或运算的偏差个数
    final_bias=1<<(n-1)
    for bias in biases:
        final_bias*=bias
    return final_bias

#2.计算S盒的线性逼近表，全局只计算一次
#求S盒的线性逼近表
def lat_calculate(s_box:list)->list:
    #玩具算法S盒的输入输出分别为4bits、4bits
    lat=[[-((1<<4)//2) for _ in range(1<<4)] for _ in range(1<<4)]#用偏差表示，因此初始化时减m/2
    for alpha in range(1<<4):
        for x in range(1<<4):
            y=s_box[x]
            for beta in range(1<<4):
                if dp(alpha,x)==dp(beta,y):lat[alpha][beta]+=1
    return lat

LATs=[]
for i in range(2):
    LATs.append(lat_calculate(toycipher.S_BOXES[i]))    #计算S的线性逼近表，全局只计算一次

#3.线性壳的搜索算法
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

#4.进行算法2攻击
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

# #5.测试攻击是否有效
# def test():
#     #先生成本次攻击的真实密钥及其扩展密钥
#     key=random.randint(0,1<<16)  #随机生成本次加密使用的密钥
#     round_keys=toycipher.key_expansion(key)
#
#     #然后计算所有超出偏差阈值的线性壳及其轮密钥系数和偏差存入字典，然后按照偏差大小存入堆中，方便后续调取
#     h=[]    #最大堆，存放     -prob(α,β)，(α,β)
#     probable_alpha= [
#     # 单S盒激活（低4位或高4位）
#     0x0001, 0x0002, 0x0004, 0x0008,  # 右分支低4位
#     0x0010, 0x0020, 0x0040, 0x0080,  # 右分支高4位
#     0x0100, 0x0200, 0x0400, 0x0800,  # 左分支低4位
#     0x1000, 0x2000, 0x4000, 0x8000,  # 左分支高4位
#     ]
#     linear_hulls={alpha:{} for alpha in probable_alpha}  #用邻接表linear_nulls存储所有线性壳、对应的轮密钥系数以及概率
#     for alpha in probable_alpha:
#         find_linear_characteristic(alpha,alpha,1,0.5,[],linear_hulls)
#     # print("所有的线性壳以及其对应的轮密钥系数和偏差为：")
#     # print(linear_hulls)
#     THRESHOLD=0.03
#     for alpha in probable_alpha:
#         for beta in linear_hulls[alpha]:
#             for kc in linear_hulls[alpha][beta]:    #遍历所有轮密钥系数列表
#                 bias=linear_hulls[alpha][beta][kc]    #字典存储的是偏差
#                 if abs(bias)>=THRESHOLD and kc!=(0,0,0):
#                     #如果偏差绝对值大于等于阈值，并且轮密钥系数不是全0（这种系数没有体现出轮密钥任何比特间的关系），就把偏差绝对值及其本身存进去，按照偏差绝对值大小来排列
#                     heapq.heappush(h,(-abs(bias),bias,alpha,beta,kc))#heapq默认实现最小堆，所以存放负值来实现最大堆
#     print("存储高概率线性壳的堆为：")
#     print(h)
#
#     #最后选择堆中偏差排名前5的线性壳及其轮函数系数作为攻击使用的高概率线性壳和轮函数系数
#     probable_keys_counter=[0 for i in range(1<<8)]#初始计数器
#     print("真实轮密钥为：",round_keys)
#     for i in range(5):#只使用偏差最高的前五个差分对
#         inv_bias,bias,alpha,beta,kc=heapq.heappop(h)   #弹出堆顶元素
#         probable_keys,tendency=linear_cryptanalysis(alpha,beta,bias,round_keys,50000)
#         print(f"第{i+1}个线性壳恢复的轮密钥列表为：",probable_keys)
#         print(f"第{i+1}个线性壳对应的轮函数表达式为{kc[0]}·k1⊕{kc[1]}·k2⊕{kc[2]}·k3={tendency}：")
#         if dp(kc[0],round_keys[0])^dp(kc[1],round_keys[1])^dp(kc[2],round_keys[2])==tendency:print("验证成功")
#         else:print("验证失败")
#         for k in probable_keys:probable_keys_counter[k]+=1#对所有可能的密钥累加计数器值
#     max_count=max(probable_keys_counter)
#     final_probable_keys=[k for k in range(1<<8) if probable_keys_counter[k]==max_count]
#     print("最终确定的可能轮密钥列表为：",final_probable_keys)
#     if round_keys[3] in final_probable_keys:print("线性攻击成功！！！")
#     else: print("线性攻击失败QAQ")
#
# test()


