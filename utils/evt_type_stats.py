#!/usr/bin/env python3
import json
import sys
from collections import Counter

def analyze_evt_types(log_file_path, output_file_path):
    """统计evt.type字段的不同值及其出现次数"""
    evt_type_counter = Counter()
    total_records = 0
    
    try:
        with open(log_file_path, 'r', encoding='utf-8') as f:
            line_count = 0
            for line in f:
                line = line.strip()
                if line:
                    try:
                        data = json.loads(line)
                        total_records += 1
                        
                        # 检查是否有evt.type字段且不为null
                        if 'evt.type' in data and data['evt.type'] is not None:
                            evt_type_counter[data['evt.type']] += 1
                        
                        line_count += 1
                        if line_count % 100000 == 0:
                            print(f"已处理 {line_count} 行，发现 {len(evt_type_counter)} 个不同的evt.type值")
                    except json.JSONDecodeError as e:
                        print(f"第 {line_count + 1} 行JSON解析失败: {e}")
                        continue
        
        # 写入统计结果
        with open(output_file_path, 'w', encoding='utf-8') as f:
            f.write(f"总记录数: {total_records}\n")
            f.write(f"不同evt.type值的数量: {len(evt_type_counter)}\n")
            f.write("=" * 60 + "\n")
            
            # 按出现次数排序（从高到低）
            f.write("按出现次数排序（从高到低）:\n")
            f.write("=" * 60 + "\n")
            f.write(f"{'evt.type':<20} {'出现次数':<15} {'百分比':<10}\n")
            f.write("=" * 60 + "\n")
            
            for evt_type, count in evt_type_counter.most_common():
                percentage = (count / total_records) * 100
                f.write(f"{evt_type:<20} {count:<15} {percentage:<9.2f}%\n")
            
            f.write("\n" + "=" * 60 + "\n")
            f.write("按evt.type字母排序:\n")
            f.write("=" * 60 + "\n")
            f.write(f"{'evt.type':<20} {'出现次数':<15} {'百分比':<10}\n")
            f.write("=" * 60 + "\n")
            
            # 按evt.type字母排序
            for evt_type in sorted(evt_type_counter.keys()):
                count = evt_type_counter[evt_type]
                percentage = (count / total_records) * 100
                f.write(f"{evt_type:<20} {count:<15} {percentage:<9.2f}%\n")
        
        print(f"处理完成！总共处理了 {total_records} 条记录")
        print(f"发现 {len(evt_type_counter)} 个不同的evt.type值")
        print(f"结果已写入: {output_file_path}")
        
    except FileNotFoundError:
        print(f"错误: 找不到文件 {log_file_path}")
        sys.exit(1)
    except Exception as e:
        print(f"处理过程中发生错误: {e}")
        sys.exit(1)

if __name__ == "__main__":
    log_file = "../data/CVE-2017-12629-RCE/dataset-0/sysdig/web.log"
    output_file = "evt_type_stats.txt"
    
    analyze_evt_types(log_file, output_file)