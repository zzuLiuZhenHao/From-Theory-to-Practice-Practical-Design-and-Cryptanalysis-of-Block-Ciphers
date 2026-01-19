#differential_attack.py
import toycipher
import random
import heapq
#1.计算S盒的差分分布表
def ddt_calculate(s_box):#传入S盒
    ddt=[[0 for _ in range(1<<4)] for _ in range(1<<4)]#玩具算法S盒的输入输出分别为4bits、4bits
    for alpha in range(1<<4):
        for x0 in range(1<<4):
            x1=x0^alpha
            ddt[alpha][s_box[x0]^s_box[x1]]+=1
    return ddt

DDTs=[]
for i in range(2):  #共2个S盒
    DDTs.append(ddt_calculate(toycipher.S_BOXES[i]))  #全局计算每个S盒的ddt，整个攻击只用计算一次

#2.计算每轮概率传播
#注意：相同输入差分和输出差分的差分路径概率可以累加，因此不能根据概率阈值剪枝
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

#3.实施差分密码攻击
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

# #测试攻击是否有效
# def test():
#     #先生成本次攻击的真实密钥及其扩展密钥
#     key=random.randint(0,1<<16)  #随机生成本次加密使用的密钥
#     round_keys=toycipher.key_expansion(key)
#
#     #然后计算所有超出概率阈值的差分对及其概率，并将其概率和输入输出差分对存入堆中，方便后续调取
#     h=[]    #最大堆，存放     -prob(α,β)，(α,β)
#     probable_alpha=[0x1000,0x0001,0x0010,0x0100]
#     difference={alpha:{} for alpha in probable_alpha}  #用邻接表difference存储所有差分对及其累加后的概率
#     for alpha in probable_alpha:
#         difference_transmission(alpha,alpha,1.0,1,difference)
#     # print(difference)
#     THRESHOLD=0.05
#     for alpha in probable_alpha:
#         for beta in difference[alpha].keys():
#             if difference[alpha][beta]>=THRESHOLD:
#                 heapq.heappush(h,(-difference[alpha][beta],alpha,beta))#heapq默认实现最小堆，所以存放负值来实现最大堆
#     print(h)
#
#     #最后，利用选定的差分对进行差分攻击，并求这些可能轮密钥的交集
#     final_probable_keys=set([i for i in range(256)])    #初始交集
#     print("真实轮密钥为：",round_keys)
#     for i in range(5):#只使用概率最高的前五个差分对
#         inv_p,alpha,beta=heapq.heappop(h)   #弹出堆顶元素
#         probable_keys_counter,max_probable_keys=differential_cryptanalysis(alpha, beta, round_keys,10000)
#         print(f"第{i+1}个差分对对应的可能轮密钥统计结果为：",probable_keys_counter)
#         print(f"第{i+1}个差分对恢复的最大概率轮密钥列表为：",max_probable_keys)
#         final_probable_keys&=set(max_probable_keys)
#     print("最终确定的可能轮密钥列表为：",final_probable_keys)
#     if round_keys[3] in final_probable_keys:print("差分攻击成功！！！")
#     else: print("差分攻击失败QAQ")
#
# test()
