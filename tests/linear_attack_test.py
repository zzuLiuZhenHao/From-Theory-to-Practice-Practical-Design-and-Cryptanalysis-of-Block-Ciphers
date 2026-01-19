# tests/test_linear_attack.py
"""
线性密码分析攻击测试 —— 独立、规范、工程化实现

功能说明：
1. 展示 S 盒线性逼近表（LAT）；
2. 搜索满足偏差阈值的线性壳，取前 10 条高偏差路径；
3. 对每条路径，在三种数据规模（10k/20k/50k）下执行攻击；
4. 每次攻击输出：
   - 所有候选密钥；
   - 轮密钥系数与表达式；
   - 倾向一致性验证；
5. 采用投票机制：每条路径对其候选密钥投票；
6. 最终根据正确密钥得票比例综合判定攻击是否成功。
"""

import os
import sys
import random
import heapq
from collections import defaultdict

sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

import toycipher
from linear_attack import (
    LATs,
    find_linear_characteristic,
    linear_cryptanalysis,
    dp
)


def format_hex8(value: int) -> str:
    return f"{value:02x}"


def format_hex16(value: int) -> str:
    return f"{value:04x}"


def display_lats():
    """打印两个 S 盒的线性逼近表（LAT），值为 count - 8。"""
    print("S 盒线性逼近表（LAT）")
    print("说明：表中数值 = 满足 ⟨α,x⟩=⟨β,S(x)⟩ 的 x 数量 - 8。\n")

    for s_idx, lat in enumerate(LATs):
        print(f"S 盒 {s_idx} (α 行 → β 列):")
        print("     ", end="")
        for beta in range(16):
            print(f"{beta:2x} ", end="")
        print()

        for alpha in range(16):
            print(f"{alpha:2x}: ", end="")
            for beta in range(16):
                val = lat[alpha][beta]
                if val == 0:
                    print("-- ", end="")
                else:
                    print(f"{val:2d} ", end="")
            print()
        print()


def search_high_bias_hulls(threshold: float = 0.05, top_k: int = 10):
    """
    搜索高偏差线性壳，并返回前 top_k 条路径。

    参数:
        threshold: 偏差绝对值阈值（默认 0.05）
        top_k: 返回的路径数量上限

    返回:
        List[Tuple[alpha, beta, bias, key_coeffs]]
    """
    print(f"搜索高偏差线性壳（|偏差| ≥ {threshold}）")

    # 完整的 16 个单比特翻转 α（覆盖明文所有位）
    probable_alpha = [
        0x0001, 0x0002, 0x0004, 0x0008,  # 右分支低4位
        0x0010, 0x0020, 0x0040, 0x0080,  # 右分支高4位
        0x0100, 0x0200, 0x0400, 0x0800,  # 左分支低4位
        0x1000, 0x2000, 0x4000, 0x8000,  # 左分支高4位
    ]

    max_heap = []  # (-abs(bias), bias, alpha, beta, key_coeffs)

    for idx, alpha in enumerate(probable_alpha, start=1):
        print(f"  进度: {idx}/{len(probable_alpha)} (α = {format_hex16(alpha)})")
        linear_hulls = defaultdict(lambda: defaultdict(dict))
        find_linear_characteristic(alpha, alpha, 1, 0.5, [], linear_hulls)

        for beta, coeff_map in linear_hulls[alpha].items():
            for key_coeffs, total_bias in coeff_map.items():
                if abs(total_bias) >= threshold and any(key_coeffs):
                    heapq.heappush(
                        max_heap,
                        (-abs(total_bias), total_bias, alpha, beta, tuple(key_coeffs))
                    )

    # 去重并取 top_k
    seen = set()
    top_hulls = []
    while max_heap and len(top_hulls) < top_k:
        _, bias, alpha, beta, coeffs = heapq.heappop(max_heap)
        key = (alpha, beta, coeffs)
        if key in seen:
            continue
        seen.add(key)
        top_hulls.append((alpha, beta, bias, list(coeffs)))

    print(f"\n共找到 {len(seen)} 条满足阈值的线性壳，选取 |偏差| 最高的 {len(top_hulls)} 条：")
    for i, (a, b, bias, coeffs) in enumerate(top_hulls, start=1):
        tendency = "0" if bias > 0 else "1"
        print(f"  {i:2d}. α = {format_hex16(a)} → β = {format_hex16(b)}, 偏差 = {bias:+.4f}（倾向 → {tendency}）")
        print(f"       轮密钥系数: {[format_hex8(c) for c in coeffs]}")
    return top_hulls


def build_expression_str(key_coeffs):
    """根据轮密钥系数生成线性表达式字符串。"""
    terms = []
    for i, coeff in enumerate(key_coeffs):
        if coeff != 0:
            terms.append(f"⟨{format_hex8(coeff)}, rk{i}⟩")
    return " ⊕ ".join(terms) if terms else "0"


def test_linear_attack():
    print("=" * 90)
    print("线性密码分析攻击测试")
    print("=" * 90)

    random.seed(2026)
    master_key = random.randint(0, 0xFFFF)
    round_keys = toycipher.key_expansion(master_key)
    true_rk3 = round_keys[3]

    print(f"\n真实主密钥: {format_hex16(master_key)}")
    print(f"轮密钥序列: {[format_hex8(rk) for rk in round_keys]}")
    print(f"目标轮密钥 (rk3): {format_hex8(true_rk3)}\n")

    # 1. 展示 LAT
    display_lats()

    # 2. 搜索高偏差线性壳
    high_bias_hulls = search_high_bias_hulls(threshold=0.05, top_k=10)
    if not high_bias_hulls:
        print("未找到满足阈值的线性壳，测试终止。")
        return

    # 3. 多规模攻击 + 投票
    data_sizes = [10000, 20000, 50000]
    top_k = len(high_bias_hulls)

    for n in data_sizes:
        print(f"\n{'-' * 60}")
        print(f"使用 {n:,} 个明文对进行线性攻击")
        print(f"{'-' * 60}")

        key_vote_counter = [0] * 256  # 投票计数器

        for idx, (alpha, beta, bias, key_coeffs) in enumerate(high_bias_hulls):
            print(f"\n第 {idx + 1} 条线性壳:")
            print(f"  α = {format_hex16(alpha)}, β = {format_hex16(beta)}, 偏差 = {bias:+.4f}")

            # 执行攻击
            probable_keys, tendency = linear_cryptanalysis(alpha, beta, bias, round_keys, n)

            # 构造表达式并验证
            expr = build_expression_str(key_coeffs)
            rhs_value = 0
            for i, coeff in enumerate(key_coeffs):
                rhs_value ^= dp(coeff, round_keys[i])
            consistent = (rhs_value == tendency)

            print(f"  表达式: ⟨{format_hex16(alpha)}, P⟩ ⊕ ⟨{format_hex16(beta)}, C₃⟩ = {expr}")
            print(f"  倾向: 左边 ≈ {tendency}（因偏差 {'>' if bias > 0 else '<'} 0）")
            print(f"  右边实际值: {rhs_value}（{'一致' if consistent else '不一致'}）")

            # 输出候选密钥
            print(f"  候选密钥列表（共 {len(probable_keys)} 个）:")
            for k in sorted(probable_keys):
                mark = "[真实]" if k == true_rk3 else ""
                print(f"    rk = {format_hex8(k)} {mark}")

            # 投票：所有候选密钥均获得一票
            for k in probable_keys:
                key_vote_counter[k] += 1

        # 分析投票结果
        max_votes = max(key_vote_counter)
        final_candidates = [k for k in range(256) if key_vote_counter[k] == max_votes]
        correct_key_votes = key_vote_counter[true_rk3]
        success_ratio = correct_key_votes / top_k

        print(f"\n投票结果汇总（共 {top_k} 条路径）:")
        print(f"  正确密钥 {format_hex8(true_rk3)} 获得票数: {correct_key_votes}")
        print(f"  得票比例: {success_ratio:.2%}")
        print(f"  最高票密钥数量: {len(final_candidates)}")
        if len(final_candidates) <= 8:
            print(f"  最高票密钥: {[format_hex8(k) for k in sorted(final_candidates)]}")

        if true_rk3 in final_candidates:
            print(f"\n在 {n:,} 规模下，线性攻击成功恢复 rk3。")
        else:
            print(f"\n在 {n:,} 规模下，线性攻击未能恢复 rk3。")

    print("\n" + "=" * 90)
    print("测试完成。")


if __name__ == "__main__":
    test_linear_attack()