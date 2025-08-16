#!/usr/bin/env python3
"""
将graph.jsonl转换为Gephi GEXF格式，用于大图可视化
"""

import json
import networkx as nx
import argparse
import os
from typing import Dict, Set

def load_graph_from_jsonl(jsonl_path: str) -> nx.MultiDiGraph:
    """从JSONL文件加载图"""
    print(f"Loading graph from {jsonl_path}")
    graph = nx.MultiDiGraph()
    
    with open(jsonl_path, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
                
            try:
                record = json.loads(line)
                
                if record['type'] == 'metadata':
                    print(f"Graph metadata: {record.get('statistics', {})}")
                    continue
                
                elif record['type'] == 'node':
                    node_id = record['id']
                    attributes = record['attributes']
                    graph.add_node(node_id, **attributes)
                
                elif record['type'] == 'edge':
                    source = record['source']
                    target = record['target']
                    key = record['key']
                    attributes = record['attributes']
                    graph.add_edge(source, target, key=key, **attributes)
                    
            except json.JSONDecodeError as e:
                print(f"Warning: Invalid JSON on line {line_num}: {e}")
                continue
            except Exception as e:
                print(f"Warning: Error processing line {line_num}: {e}")
                continue
    
    print(f"Loaded graph with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges")
    return graph

def simplify_for_visualization(graph: nx.MultiDiGraph, max_nodes: int = None) -> nx.DiGraph:
    """
    简化图用于可视化
    1. 转换为简单有向图（合并重复边）
    """
    print("Simplifying graph for visualization...")
    
    # 转换为简单有向图，合并重复边
    simple_graph = nx.DiGraph()
    
    # 复制节点
    for node, data in graph.nodes(data=True):
        simple_graph.add_node(node, **data)
    
    # 合并边：统计每对节点间的边
    edge_stats = {}  # (source, target) -> {'types': set, 'count': int, 'first_timestamp': float}
    
    for source, target, key, data in graph.edges(data=True, keys=True):
        edge_key = (source, target)
        event_type = data.get('event_type', 'unknown')
        timestamp = data.get('timestamp', 0)
        count = data.get('count', 1)  # 如果已经是合并过的边
        
        if edge_key not in edge_stats:
            edge_stats[edge_key] = {
                'types': set(),
                'count': 0,
                'first_timestamp': float('inf'),
                'sample_data': data
            }
        if target == "file#/opt/solr/server/solr/configsets/_default/conf/lang":
            print(1111111)
        edge_stats[edge_key]['types'].add(event_type)
        edge_stats[edge_key]['count'] += count
        edge_stats[edge_key]['first_timestamp'] = min(edge_stats[edge_key]['first_timestamp'], timestamp)
    
    # 添加合并后的边
    for (source, target), stats in edge_stats.items():
        edge_types = sorted(list(stats['types']))
        primary_type = edge_types[0] if edge_types else 'unknown'
        
        simple_graph.add_edge(
            source, target,
            event_type=primary_type,
            all_types=','.join(edge_types),
            count=stats['count'],
            timestamp=stats['first_timestamp'],
            weight=min(stats['count'], 10)  # 限制权重用于布局
        )
    
    print(f"Simplified to {simple_graph.number_of_nodes()} nodes and {simple_graph.number_of_edges()} edges")
    
    
    return simple_graph

def prepare_gephi_attributes(graph: nx.DiGraph) -> nx.DiGraph:
    """
    为Gephi准备节点和边属性
    """
    print("Preparing attributes for Gephi...")
    
    # 节点属性 - 重新调整颜色方案
    node_type_colors = {
        'process': '#3498DB',  # 蓝色 - 进程
        'file': '#2ECC71',     # 绿色 - 文件
        'socket': '#9B59B6',   # 紫色 - socket
        'unknown': '#95A5A6'   # 灰色 - 未知
    }
    
    for node, data in graph.nodes(data=True):
        node_type = data.get('type', 'unknown')
        
        # 清理None值并设置默认值，同时重命名可能冲突的属性
        clean_data = {}
        for key, value in data.items():
            # 重命名可能被Gephi误解为层次结构的属性
            if key == 'pid':
                key = 'process_id'  # 避免pid被误认为parent id
            elif key == 'vpid':
                key = 'virtual_process_id'
            
            # 特殊处理数值属性，确保类型正确
            if key in ['local_port', 'remote_port'] and value is not None:
                try:
                    clean_data[key] = int(value) if str(value).isdigit() else 0
                except:
                    clean_data[key] = 0
            elif value is not None:
                # 对于其他属性，保持原有类型或转为字符串
                if isinstance(value, (int, float, bool)):
                    clean_data[key] = value
                else:
                    clean_data[key] = str(value)
            else:
                # None值的默认处理
                if key in ['local_port', 'remote_port']:
                    clean_data[key] = 0
                else:
                    clean_data[key] = 'unknown'
        
        # 设置颜色
        clean_data['color'] = node_type_colors.get(node_type, '#95A5A6')
        
        # 设置大小（基于连接度）
        degree = graph.degree(node)
        clean_data['size'] = int(min(max(degree * 2, 5), 50))  # 大小在5-50之间
        
        # 设置标签
        if node_type == 'process':
            clean_data['label'] = clean_data.get('name', 'unknown_process')
        elif node_type == 'file':
            path = clean_data.get('path', 'unknown_file')
            clean_data['label'] = os.path.basename(path) if '/' in str(path) else str(path)
        elif node_type == 'socket':
            remote_ip = clean_data.get('remote_ip', '?')
            remote_port = clean_data.get('remote_port', '?')
            local_ip = clean_data.get('local_ip', '?')
            local_port = clean_data.get('local_port', '?')
            
            # 避免显示None值，优先显示远程地址
            if remote_ip not in ['?', 'unknown', 'None'] and remote_port not in ['?', 'unknown', 'None', 0]:
                clean_data['label'] = f"{remote_ip}:{remote_port}"
            elif local_ip not in ['?', 'unknown', 'None'] and local_port not in ['?', 'unknown', 'None', 0]:
                clean_data['label'] = f"local_{local_ip}:{local_port}"
            else:
                clean_data['label'] = "socket_unknown"
        else:
            clean_data['label'] = str(node)[:20]  # 截断长标签
        
        # 恶意节点特殊标记 - 使用醒目的红色和更大尺寸
        if clean_data.get('malicious', False):
            clean_data['color'] = '#E74C3C'  # 鲜红色 - 恶意节点最突出
            clean_data['size'] = int(clean_data['size'] * 2)  # 恶意节点更大
            clean_data['label'] = f"🚨 {clean_data['label']}"  # 添加警告标识
        
        # 确保节点类型为字符串
        clean_data['node_type'] = str(node_type)
        
        # 更新节点数据
        graph.nodes[node].clear()
        graph.nodes[node].update(clean_data)
    
    # 边属性 - 优化边颜色方案
    edge_type_colors = {
        'read': '#27AE60',     # 深绿色 - 读操作
        'write': '#E67E22',    # 橙色 - 写操作
        'openat': '#F39C12',   # 金黄色 - 文件打开
        'close': '#BDC3C7',    # 浅灰色 - 关闭操作
        'connect': '#8E44AD',  # 深紫色 - 网络连接
        'bind': '#9B59B6',     # 紫色 - 网络绑定
        'fork': '#2C3E50',     # 深蓝灰 - 进程创建
        'vfork': '#34495E',    # 蓝灰 - 虚拟进程创建
        'clone': '#4A4A4A',    # 深灰 - 克隆操作
        'fstat': '#7F8C8D',    # 中灰色 - 状态查询
        'fcntl': '#95A5A6',    # 灰色 - 文件控制
    }
    
    for source, target, data in graph.edges(data=True):
        event_type = data.get('event_type', 'unknown')
        
        # 清理边属性的None值，特别处理数值类型
        clean_edge_data = {}
        for key, value in data.items():
            if value is not None:
                # 特殊处理时间戳和计数，确保为正确的数值类型
                if key == 'timestamp':
                    try:
                        clean_edge_data[key] = float(value)
                    except:
                        clean_edge_data[key] = 0.0
                elif key == 'count':
                    try:
                        clean_edge_data[key] = int(value)
                    except:
                        clean_edge_data[key] = 1
                elif key == 'weight':
                    try:
                        clean_edge_data[key] = float(value)
                    except:
                        clean_edge_data[key] = 1.0
                elif isinstance(value, (int, float, bool)):
                    clean_edge_data[key] = value
                else:
                    clean_edge_data[key] = str(value)
            else:
                # None值默认处理
                if key == 'timestamp':
                    clean_edge_data[key] = 0.0
                elif key == 'count':
                    clean_edge_data[key] = 1
                elif key == 'weight':
                    clean_edge_data[key] = 1.0
                else:
                    clean_edge_data[key] = 'unknown'
        
        # 设置颜色
        clean_edge_data['color'] = edge_type_colors.get(event_type, '#BDC3C7')  # 默认灰色
        
        # 设置粗细（基于计数）
        count = clean_edge_data.get('count', 1)
        if isinstance(count, str):
            try:
                count = int(count)
            except:
                count = 1
        clean_edge_data['thickness'] = float(min(max(count * 0.5, 0.5), 5.0))
        
        # 确保边类型为字符串
        clean_edge_data['edge_type'] = str(event_type)
        
        # 更新边数据
        graph.edges[source, target].clear()
        graph.edges[source, target].update(clean_edge_data)
    
    return graph

def filter_malicious_nodes(graph: nx.DiGraph) -> nx.DiGraph:
    """
    过滤掉恶意节点及其相关边，创建正常图
    
    Args:
        graph: 原始图
        
    Returns:
        过滤后的正常图
    """
    print("Filtering malicious nodes to create normal graph...")
    
    # 找出所有非恶意节点
    normal_nodes = []
    malicious_count = 0
    
    for node, data in graph.nodes(data=True):
        if not data.get('malicious', False):
            normal_nodes.append(node)
        else:
            malicious_count += 1
    
    print(f"Removed {malicious_count} malicious nodes, keeping {len(normal_nodes)} normal nodes")
    
    # 创建子图（包含正常节点和它们之间的边）
    normal_graph = graph.subgraph(normal_nodes).copy()
    
    print(f"Normal graph has {normal_graph.number_of_nodes()} nodes and {normal_graph.number_of_edges()} edges")
    
    return normal_graph

def convert_to_gexf(jsonl_path: str, output_path: str, max_nodes: int = None):
    """
    将JSONL图文件转换为Gephi GEXF格式，同时生成全图和正常图
    
    Args:
        jsonl_path: 输入JSONL文件路径
        output_path: 输出GEXF文件路径  
        max_nodes: 最大节点数限制（可选）
    """
    
    # 1. 加载图
    multi_graph = load_graph_from_jsonl(jsonl_path)
    
    if multi_graph.number_of_nodes() == 0:
        print("Warning: No nodes found in graph!")
        return
    
    # 2. 简化图
    simple_graph = simplify_for_visualization(multi_graph, max_nodes)
    
    # 3. 准备全图的Gephi属性
    full_gephi_graph = prepare_gephi_attributes(simple_graph.copy())
    
    # 4. 创建正常图（过滤恶意节点）
    normal_graph = filter_malicious_nodes(simple_graph)
    normal_gephi_graph = prepare_gephi_attributes(normal_graph)
    
    # 5. 生成输出文件名
    base_name = output_path.rsplit('.', 1)[0]  # 移除扩展名
    extension = output_path.rsplit('.', 1)[1] if '.' in output_path else 'gexf'
    
    full_output = f"{base_name}_full.{extension}"
    normal_output = f"{base_name}_normal.{extension}"
    
    # 6. 导出全图GEXF
    print(f"\nWriting full graph GEXF file to {full_output}")
    try:
        nx.write_gexf(full_gephi_graph, full_output)
        print(f"Successfully converted full graph! Graph has {full_gephi_graph.number_of_nodes()} nodes and {full_gephi_graph.number_of_edges()} edges")
        
        # 输出全图统计信息
        print_graph_statistics(full_gephi_graph, "Full Graph")
        
    except Exception as e:
        print(f"Error writing full graph GEXF file: {e}")
    
    # 7. 导出正常图GEXF
    print(f"\nWriting normal graph GEXF file to {normal_output}")
    try:
        nx.write_gexf(normal_gephi_graph, normal_output)
        print(f"Successfully converted normal graph! Graph has {normal_gephi_graph.number_of_nodes()} nodes and {normal_gephi_graph.number_of_edges()} edges")
        
        # 输出正常图统计信息
        print_graph_statistics(normal_gephi_graph, "Normal Graph")
        
    except Exception as e:
        print(f"Error writing normal graph GEXF file: {e}")
    
    return full_output, normal_output

def print_graph_statistics(graph: nx.DiGraph, graph_name: str):
    """
    打印图统计信息
    
    Args:
        graph: 要统计的图
        graph_name: 图的名称
    """
    node_types = {}
    edge_types = {}
    malicious_count = 0
    
    for node, data in graph.nodes(data=True):
        node_type = data.get('type', 'unknown')
        node_types[node_type] = node_types.get(node_type, 0) + 1
        if data.get('malicious', False):
            malicious_count += 1
    
    for source, target, data in graph.edges(data=True):
        event_type = data.get('event_type', 'unknown')
        edge_types[event_type] = edge_types.get(event_type, 0) + 1
    
    print(f"\n{graph_name} Statistics:")
    print(f"Node types: {dict(node_types)}")
    print(f"Edge types: {dict(sorted(edge_types.items(), key=lambda x: x[1], reverse=True)[:10])}")
    print(f"Malicious nodes: {malicious_count}")

def main():
    parser = argparse.ArgumentParser(description="Convert graph.jsonl to Gephi GEXF format - generates both full and normal graphs")
    parser.add_argument('--input', '-i', default='../graph.jsonl', 
                       help='Input JSONL file path (default: ../graph.jsonl)')
    parser.add_argument('--output', '-o', default='graph.gexf',
                       help='Output GEXF file path base name (default: graph.gexf)')
    parser.add_argument('--max-nodes', type=int, default=None,
                       help='Maximum number of nodes to include (for large graphs)')
    # python /Users/zzz/projects/sysdig_parser/visualization/convert_to_gephi.py --input /Users/zzz/projects/sysdig_parser/output/json/dataset-0.jsonl --output graph.gexf
    args = parser.parse_args()
    
    # 检查输入文件
    if not os.path.exists(args.input):
        print(f"Error: Input file {args.input} not found")
        return
    
    # 转换
    full_output, normal_output = convert_to_gexf(args.input, args.output, args.max_nodes)
    
    print(f"\n=== Conversion completed ===")
    print(f"Input: {args.input}")
    print(f"Full graph output: {full_output}")
    print(f"Normal graph output: {normal_output}")
    print(f"You can now open both {full_output} and {normal_output} in Gephi for visualization!")

if __name__ == "__main__":
    main()