#!/usr/bin/env python3
import json
import sys
from collections import Counter

def extract_keys_with_frequency(log_file_path, output_file_path):
    """从sysdig日志文件中提取所有key并统计出现频率（排除null值）"""
    key_counter = Counter()
    total_records = 0
    
    try:
        with open(log_file_path, 'r', encoding='utf-8') as f:
            line_count = 0
            for line in f:
                line = line.strip()
                if line:
                    try:
                        data = json.loads(line)
                        # 只统计值不为null的字段
                        for key, value in data.items():
                            if value is not None:
                                key_counter[key] += 1
                        total_records += 1
                        line_count += 1
                        if line_count % 100000 == 0:
                            print(f"已处理 {line_count} 行，当前发现 {len(key_counter)} 个有效字段")
                    except json.JSONDecodeError as e:
                        print(f"第 {line_count + 1} 行JSON解析失败: {e}")
                        continue
        
        # 计算频率百分比并写入输出文件
        with open(output_file_path, 'w', encoding='utf-8') as f:
            f.write(f"总记录数: {total_records}\n")
            f.write(f"有效字段数（排除null值）: {len(key_counter)}\n")
            f.write("=" * 70 + "\n")
            f.write(f"{'字段名':<35} {'出现次数':<15} {'频率百分比':<15}\n")
            f.write("=" * 70 + "\n")
            
            # 按字段名排序
            for key in sorted(key_counter.keys()):
                count = key_counter[key]
                percentage = (count / total_records) * 100
                f.write(f"{key:<35} {count:<15} {percentage:<14.2f}%\n")
            
            f.write("\n" + "=" * 70 + "\n")
            f.write("按频率排序（从高到低）:\n")
            f.write("=" * 70 + "\n")
            f.write(f"{'字段名':<35} {'出现次数':<15} {'频率百分比':<15}\n")
            f.write("=" * 70 + "\n")
            
            # 按频率排序
            for key, count in key_counter.most_common():
                percentage = (count / total_records) * 100
                f.write(f"{key:<35} {count:<15} {percentage:<14.2f}%\n")
        
        print(f"处理完成！总共处理了 {total_records} 条记录")
        print(f"发现 {len(key_counter)} 个有效字段（排除null值）")
        print(f"结果已写入: {output_file_path}")
        
    except FileNotFoundError:
        print(f"错误: 找不到文件 {log_file_path}")
        sys.exit(1)
    except Exception as e:
        print(f"处理过程中发生错误: {e}")
        sys.exit(1)

if __name__ == "__main__":
    log_file = "../data/CVE-2017-12629-RCE/dataset-0/sysdig/web.log"
    output_file = "keys_frequency.txt"
    
    extract_keys_with_frequency(log_file, output_file)