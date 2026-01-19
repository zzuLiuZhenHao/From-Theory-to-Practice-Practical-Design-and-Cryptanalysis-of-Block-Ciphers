"""
玩具密码算法 (toycipher.py) 大规模功能验证测试

本脚本进行高强度验证：
- 50 个随机主密钥
- 每个密钥下 50 个随机明文（共 2500 明密文对）
- 验证 encrypt / decrypt 完全可逆
- 前3个密钥展示完整流程（轮密钥、明文、密文、解密）
- 其余仅显示通过状态
- 最终输出统计摘要（中文）

无任何第三方依赖，仅使用标准库。
"""

import os
import sys
import random

sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

from toycipher import key_expansion, encrypt, decrypt

def hex8(x): return f"{x:02x}"
def hex16(x): return f"{x:04x}"

def test_permutation():
    from toycipher import permutation, INV_P_BOX, P_BOX
    for _ in range(100):
        x = random.randint(0, 255)
        y = permutation(x, P_BOX)
        x2 = permutation(y, INV_P_BOX)
        assert x == x2

def test_substitution():
    from toycipher import substitution, S_BOXES
    for _ in range(100):
        x = random.randint(0, 255)
        low = x & 0xF
        high = (x >> 4) & 0xF
        expected = (S_BOXES[1][high] << 4) | S_BOXES[0][low]
        assert substitution(x) == expected

def test_round_function():
    from toycipher import round_function
    # 简单验证不崩溃即可，逻辑由子模块保证
    for _ in range(10):
        x = random.randint(0, 255)
        rk = random.randint(0, 255)
        out = round_function(x, rk)
        assert 0 <= out <= 255

def test_round_structure():
    from toycipher import round_structure
    for _ in range(10):
        state = random.randint(0, 0xFFFF)
        rk = random.randint(0, 255)
        out = round_structure(state, rk)
        assert 0 <= out <= 0xFFFF

def test_key_expansion():
    rks = key_expansion(0x1234)
    assert len(rks) == 4
    for rk in rks:
        assert 0 <= rk <= 255

def test_large_scale_encrypt_decrypt():
    print("\n🔍【大规模加解密测试】")
    print("  生成 50 个主密钥，每个密钥加密 50 个明文，共 2500 次往返测试\n")

    total_tests = 0
    success_count = 0
    NUM_KEYS = 50
    PLAINTEXTS_PER_KEY = 50

    for key_idx in range(NUM_KEYS):
        master_key = random.randint(0, 0xFFFF)
        rks = key_expansion(master_key)

        key_success = True
        local_success = 0

        for pt_idx in range(PLAINTEXTS_PER_KEY):
            plaintext = random.randint(0, 0xFFFF)
            ciphertext = encrypt(plaintext, rks)
            decrypted = decrypt(ciphertext, rks)

            total_tests += 1
            if decrypted == plaintext:
                success_count += 1
                local_success += 1
            else:
                key_success = False
                if key_idx < 3:  # 前3个密钥打印错误详情
                    print(f"    ❌ 密钥 {key_idx+1} 明文 {pt_idx+1} 失败:")
                    print(f"        主密钥: {hex16(master_key)}")
                    print(f"        明文: {hex16(plaintext)} → 密文: {hex16(ciphertext)} → 解密: {hex16(decrypted)}")

        # 展示前3个密钥的完整信息
        if key_idx < 3:
            print(f"  🔑 密钥 {key_idx + 1}/{NUM_KEYS}: 主密钥 = {hex16(master_key)}")
            print(f"      轮密钥: {[hex8(rk) for rk in rks]}")
            sample_pt = random.randint(0, 0xFFFF)
            sample_ct = encrypt(sample_pt, rks)
            sample_dt = decrypt(sample_ct, rks)
            print(f"      示例明文: {hex16(sample_pt)}")
            print(f"      对应密文: {hex16(sample_ct)}")
            print(f"      解密结果: {hex16(sample_dt)} {'✅' if sample_dt == sample_pt else '❌'}")
            print(f"      本密钥下 {local_success}/{PLAINTEXTS_PER_KEY} 成功")

        # 显示进度
        status = "✅" if key_success else "❌"
        print(f"  [{key_idx + 1:2d}/{NUM_KEYS}] 主密钥 {hex16(master_key)} → {status}")

    # 最终统计
    print("\n" + "=" * 60)
    print("📊 测试结果汇总:")
    print(f"  总测试次数: {total_tests}")
    print(f"  成功次数:   {success_count}")
    print(f"  失败次数:   {total_tests - success_count}")
    print(f"  成功率:     {success_count / total_tests * 100:.2f}%")
    print("=" * 60)

    assert success_count == total_tests, "存在加解密不一致的情况！"

if __name__ == "__main__":
    print("=" * 60)
    print("🧪 开始 toycipher.py 大规模功能验证测试")
    print("   - 基础模块单元测试")
    print("   - 50 密钥 × 50 明文 = 2500 次加解密往返")
    print("=" * 60)

    # 基础模块测试
    test_permutation()
    test_substitution()
    test_round_function()
    test_round_structure()
    test_key_expansion()
    print("✅ 所有基础模块测试通过！")

    # 大规模加解密测试
    test_large_scale_encrypt_decrypt()

    print("\n🎉 全部测试通过！toycipher 实现稳定可靠。")