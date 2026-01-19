# tests/test_differential_attack.py
"""
差分密码分析攻击的独立测试模块（最终版）。

特性：
- 使用完整的 16 个初始输入差分 α（覆盖明文所有 16 位单比特翻转）；
- 对每条高概率差分路径的最可能密钥进行投票计数；
- 在三种数据规模（10k/20k/50k）下分别评估攻击效果；
- 通过正确密钥得票比例判定攻击是否成功。
"""

import os
import sys
import random
import heapq

sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

import toycipher
from differential_attack import (
    DDTs,
    difference_transmission,
    differential_cryptanalysis
)

def format_hex8(value: int) -> str:
    return f"{value:02x}"

def format_hex16(value: int) -> str:
    return f"{value:04x}"

def display_ddts():
    print("S 盒差分分布表（DDT）")
    print("说明：表中数值表示满足输入差分 Δin → 输出差分 Δout 的输入对数量（共 16 对）。\n")

    for s_idx, ddt in enumerate(DDTs):
        print(f"S 盒 {s_idx} (Δin 行, Δout 列):")
        print("     ", end="")
        for dout in range(16):
            print(f"{dout:2x} ", end="")
        print()

        for din in range(16):
            print(f"{din:2x}: ", end="")
            for dout in range(16):
                count = ddt[din][dout]
                if count == 0:
                    print("-- ", end="")
                else:
                    print(f"{count:2d} ", end="")
            print()
        print()

def test_differential_attack():
    print("=" * 90)
    print("差分密码分析攻击测试")
    print("=" * 90)

    random.seed(2026)
    master_key = random.randint(0, 0xFFFF)
    round_keys = toycipher.key_expansion(master_key)
    target_rk3 = round_keys[3]

    print(f"\n真实主密钥: {format_hex16(master_key)}")
    print(f"轮密钥序列: {[format_hex8(rk) for rk in round_keys]}")
    print(f"目标轮密钥 (rk3): {format_hex8(target_rk3)}\n")

    display_ddts()

    # 完整的 16 个单比特翻转 α（覆盖明文所有 16 位）
    probable_alpha = [
        0x0001, 0x0002, 0x0004, 0x0008,  # 右分支低4位（R₀[0] ～ R₀[3]）
        0x0010, 0x0020, 0x0040, 0x0080,  # 右分支高4位（R₀[4] ～ R₀[7]）
        0x0100, 0x0200, 0x0400, 0x0800,  # 左分支低4位（L₀[0] ～ L₀[3]）
        0x1000, 0x2000, 0x4000, 0x8000,  # 左分支高4位（L₀[4] ～ L₀[7]）
    ]
    difference = {alpha: {} for alpha in probable_alpha}

    print("正在搜索高概率差分路径（从第 1 轮开始传播）...")
    for idx, alpha in enumerate(probable_alpha, start=1):
        print(f"  进度: {idx}/{len(probable_alpha)} (α = {format_hex16(alpha)})")
        difference_transmission(alpha, alpha, 1.0, 1, difference)

    # 构建最大堆，筛选概率 ≥ 5% 的差分路径
    heap = []
    probability_threshold = 0.05
    for alpha in probable_alpha:
        for beta, prob in difference[alpha].items():
            if prob >= probability_threshold:
                heapq.heappush(heap, (-prob, alpha, beta))

    print(f"\n共找到 {len(heap)} 条概率不低于 {probability_threshold:.2%} 的差分路径。")
    sorted_paths = sorted(heap)
    print("高概率差分对列表（按概率降序）：")
    for neg_prob, alpha, beta in sorted_paths:
        print(f"  α = {format_hex16(alpha)}, β = {format_hex16(beta)}, 概率 = {-neg_prob:.4f}")

    # 使用前5条路径进行攻击
    top_k = min(5, len(heap))
    if top_k == 0:
        print("\n未找到满足阈值的差分路径，攻击终止。")
        return

    selected_paths = [heapq.heappop(heap) for _ in range(top_k)]

    # 三种测试规模
    test_sizes = [10000, 20000, 50000]

    for n in test_sizes:
        print(f"\n{'-' * 60}")
        print(f"使用 {n:,} 个明文对进行差分攻击")
        print(f"{'-' * 60}")

        key_vote_counter = [0] * 256  # 初始化投票计数器

        for i, (neg_prob, alpha, beta) in enumerate(selected_paths):
            prob = -neg_prob
            _, max_keys = differential_cryptanalysis(alpha, beta, round_keys, n=n)

            print(f"\n第 {i + 1} 条差分路径:")
            print(f"  α = {format_hex16(alpha)}, β = {format_hex16(beta)}, 概率 = {prob:.4f}")
            print(f"  最大概率候选密钥数量: {len(max_keys)}")
            if len(max_keys) <= 8:
                print(f"  候选密钥: {[format_hex8(k) for k in sorted(max_keys)]}")

            # 投票：所有最大概率密钥均获得一票
            for k in max_keys:
                key_vote_counter[k] += 1

        # 分析结果
        max_votes = max(key_vote_counter)
        final_candidates = [k for k in range(256) if key_vote_counter[k] == max_votes]
        correct_key_votes = key_vote_counter[target_rk3]
        success_ratio = correct_key_votes / top_k

        print(f"\n投票结果汇总（共 {top_k} 条路径）:")
        print(f"  正确密钥 {format_hex8(target_rk3)} 获得票数: {correct_key_votes}")
        print(f"  得票比例: {success_ratio:.2%}")
        print(f"  最高票密钥数量: {len(final_candidates)}")
        if len(final_candidates) <= 8:
            print(f"  最高票密钥: {[format_hex8(k) for k in sorted(final_candidates)]}")

        if target_rk3 in final_candidates:
            print(f"\n在 {n:,} 规模下，差分攻击成功恢复 rk3。")
        else:
            print(f"\n在 {n:,} 规模下，差分攻击未能恢复 rk3。")

    print("\n" + "=" * 90)
    print("测试完成。")

if __name__ == "__main__":
    test_differential_attack()