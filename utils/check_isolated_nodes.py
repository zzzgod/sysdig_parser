import json
from collections import defaultdict

def find_zero_degree_nodes(jsonl_file_path):
    """
    找出JSONL文件中度数为0的节点
    
    Args:
        jsonl_file_path: JSONL文件路径
    
    Returns:
        set: 度数为0的节点ID集合
    """
    # 存储所有节点
    all_nodes = set()
    # 存储有边连接的节点
    connected_nodes = set()
    
    try:
        with open(jsonl_file_path, 'r', encoding='utf-8') as file:
            for line in file:
                line = line.strip()
                if not line:
                    continue
                
                try:
                    data = json.loads(line)
                    
                    if data.get('type') == 'node':
                        # 收集所有节点
                        node_id = data.get('id')
                        if node_id:
                            all_nodes.add(node_id)
                    
                    elif data.get('type') == 'edge':
                        # 收集有边连接的节点
                        source = data.get('source')
                        target = data.get('target')
                        if source:
                            connected_nodes.add(source)
                        if target:
                            connected_nodes.add(target)
                
                except json.JSONDecodeError as e:
                    print(f"JSON解析错误: {e}")
                    continue
    
    except FileNotFoundError:
        print(f"文件未找到: {jsonl_file_path}")
        return set()
    except Exception as e:
        print(f"读取文件时出错: {e}")
        return set()
    
    # 找出度数为0的节点（存在于节点集合但不在连接节点集合中）
    zero_degree_nodes = all_nodes - connected_nodes
    
    return zero_degree_nodes

def analyze_zero_degree_nodes(jsonl_file_path):
    """
    分析并输出度数为0的节点详细信息
    """
    zero_degree_nodes = find_zero_degree_nodes(jsonl_file_path)
    
    print(f"找到 {len(zero_degree_nodes)} 个度数为0的节点:")
    print("-" * 50)
    
    if not zero_degree_nodes:
        print("没有找到度数为0的节点")
        return
    
    # 按节点类型分组统计
    node_types = defaultdict(list)
    
    try:
        with open(jsonl_file_path, 'r', encoding='utf-8') as file:
            for line in file:
                line = line.strip()
                if not line:
                    continue
                
                try:
                    data = json.loads(line)
                    
                    if data.get('type') == 'node':
                        node_id = data.get('id')
                        if node_id in zero_degree_nodes:
                            node_type = data.get('attributes', {}).get('type', 'unknown')
                            node_name = data.get('attributes', {}).get('name', 'unknown')
                            node_types[node_type].append({
                                'id': node_id,
                                'name': node_name,
                                'attributes': data.get('attributes', {})
                            })
                
                except json.JSONDecodeError:
                    continue
    
    except Exception as e:
        print(f"分析节点详情时出错: {e}")
        return
    
    # 输出统计结果
    for node_type, nodes in node_types.items():
        print(f"{node_type.upper()} 类型节点 ({len(nodes)} 个):")
        for node in nodes:
            print(f"  - ID: {node['id']}")
            print(f"    Name: {node['name']}")
            if 'pid' in node['attributes']:
                print(f"    PID: {node['attributes']['pid']}")
            print()

# 如果您的数据在字符串中，可以使用这个版本
def find_zero_degree_nodes_from_string(jsonl_string):
    """
    从字符串中找出度数为0的节点
    """
    all_nodes = set()
    connected_nodes = set()
    
    lines = jsonl_string.strip().split(' ')
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
        
        try:
            data = json.loads(line)
            
            if data.get('type') == 'node':
                node_id = data.get('id')
                if node_id:
                    all_nodes.add(node_id)
            
            elif data.get('type') == 'edge':
                source = data.get('source')
                target = data.get('target')
                if source:
                    connected_nodes.add(source)
                if target:
                    connected_nodes.add(target)
        
        except json.JSONDecodeError:
            continue
    
    zero_degree_nodes = all_nodes - connected_nodes
    return zero_degree_nodes

# 使用示例
if __name__ == "__main__":
    # 方法1: 从文件读取
    jsonl_file = "/Users/zzz/projects/sysdig_parser/output/json/dataset-0.jsonl"  # 替换为您的文件路径
    analyze_zero_degree_nodes(jsonl_file)
