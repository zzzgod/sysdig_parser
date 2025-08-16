import json
from collections import defaultdict, Counter

def find_low_degree_nodes(jsonl_file_path, max_degree=1):
    """
    找出JSONL文件中度数小于等于指定值的节点
    
    Args:
        jsonl_file_path: JSONL文件路径
        max_degree: 最大度数阈值，默认为1
    
    Returns:
        dict: {度数: [节点ID列表]}
    """
    # 存储所有节点
    all_nodes = set()
    # 统计每个节点的度数
    node_degree = Counter()
    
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
                        # 统计每个节点的度数
                        source = data.get('source')
                        target = data.get('target')
                        if source:
                            node_degree[source] += 1
                        if target:
                            node_degree[target] += 1
                
                except json.JSONDecodeError as e:
                    print(f"JSON解析错误: {e}")
                    continue
    
    except FileNotFoundError:
        print(f"文件未找到: {jsonl_file_path}")
        return {}
    except Exception as e:
        print(f"读取文件时出错: {e}")
        return {}
    
    # 按度数分组低度数节点
    low_degree_nodes = defaultdict(list)
    
    for node in all_nodes:
        degree = node_degree.get(node, 0)  # 如果节点没有边，度数为0
        if degree <= max_degree:
            low_degree_nodes[degree].append(node)
    
    return dict(low_degree_nodes)

def analyze_low_degree_nodes(jsonl_file_path, max_degree=1):
    """
    分析并输出低度数节点的详细信息
    """
    low_degree_nodes = find_low_degree_nodes(jsonl_file_path, max_degree)
    
    total_low_degree = sum(len(nodes) for nodes in low_degree_nodes.values())
    print(f"找到 {total_low_degree} 个度数 ≤ {max_degree} 的节点:")
    print("=" * 60)
    
    if not low_degree_nodes:
        print("没有找到低度数节点")
        return
    
    # 按度数输出统计
    for degree in sorted(low_degree_nodes.keys()):
        nodes = low_degree_nodes[degree]
        print(f"📊 度数为 {degree} 的节点: {len(nodes)} 个")
        print("-" * 40)
        
        if len(nodes) > 20:  # 如果节点太多，只显示前20个
            print(f"(显示前20个，共{len(nodes)}个)")
            display_nodes = nodes[:20]
        else:
            display_nodes = nodes
        
        # 获取节点详细信息
        node_details = get_node_details(jsonl_file_path, display_nodes)
        
        # 按类型分组显示
        node_types = defaultdict(list)
        for node_id in display_nodes:
            if node_id in node_details:
                node_type = node_details[node_id].get('type', 'unknown')
                node_types[node_type].append({
                    'id': node_id,
                    'details': node_details[node_id]
                })
            else:
                node_types['unknown'].append({
                    'id': node_id,
                    'details': {}
                })
        
        # 输出各类型节点
        for node_type, type_nodes in node_types.items():
            print(f"🔸 {node_type.upper()} 类型 ({len(type_nodes)} 个):")
            for node in type_nodes:
                print(f"    - ID: {node['id']}")
                if 'name' in node['details']:
                    print(f"      Name: {node['details']['name']}")
                if 'pid' in node['details']:
                    print(f"      PID: {node['details']['pid']}")
                if 'malicious' in node['details']:
                    print(f"      Malicious: {node['details']['malicious']}")

def get_node_details(jsonl_file_path, target_nodes):
    """
    获取指定节点的详细信息
    """
    node_details = {}
    target_set = set(target_nodes)
    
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
                        if node_id in target_set:
                            node_details[node_id] = data.get('attributes', {})
                
                except json.JSONDecodeError:
                    continue
    
    except Exception as e:
        print(f"获取节点详情时出错: {e}")
    
    return node_details

def find_low_degree_nodes_from_string(jsonl_string, max_degree=1):
    """
    从字符串中找出低度数节点
    """
    all_nodes = set()
    node_degree = Counter()
    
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
                    node_degree[source] += 1
                if target:
                    node_degree[target] += 1
        
        except json.JSONDecodeError:
            continue
    
    # 按度数分组低度数节点
    low_degree_nodes = defaultdict(list)
    
    for node in all_nodes:
        degree = node_degree.get(node, 0)
        if degree <= max_degree:
            low_degree_nodes[degree].append(node)
    
    return dict(low_degree_nodes)

def get_degree_distribution(jsonl_file_path):
    """
    获取图的度数分布统计
    """
    all_nodes = set()
    node_degree = Counter()
    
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
                        if node_id:
                            all_nodes.add(node_id)
                    
                    elif data.get('type') == 'edge':
                        source = data.get('source')
                        target = data.get('target')
                        if source:
                            node_degree[source] += 1
                        if target:
                            node_degree[target] += 1
                
                except json.JSONDecodeError:
                    continue
    
    except Exception as e:
        print(f"读取文件时出错: {e}")
        return {}
    
    # 统计度数分布
    degree_distribution = Counter()
    for node in all_nodes:
        degree = node_degree.get(node, 0)
        degree_distribution[degree] += 1
    
    return degree_distribution

def show_degree_distribution(jsonl_file_path, max_show=10):
    """
    显示度数分布统计
    """
    distribution = get_degree_distribution(jsonl_file_path)
    
    print("📈 度数分布统计:")
    print("=" * 40)
    
    total_nodes = sum(distribution.values())
    print(f"总节点数: {total_nodes}")
    print("-" * 40)
    
    # 按度数排序显示
    sorted_degrees = sorted(distribution.items())
    
    for i, (degree, count) in enumerate(sorted_degrees):
        if i >= max_show and degree > 5:  # 只显示前max_show个或度数≤5的
            remaining = len(sorted_degrees) - i
            print(f"... (还有{remaining}个不同度数)")
            break
        
        percentage = (count / total_nodes) * 100
        print(f"度数 {degree:2d}: {count:4d} 个节点 ({percentage:5.1f}%)")

# 使用示例
if __name__ == "__main__":
    # 方法1: 从文件读取
    jsonl_file = "/Users/zzz/projects/sysdig_parser/output/json/dataset-0.jsonl"  # 替换为您的文件路径
    
    # 显示度数分布
    # show_degree_distribution(jsonl_file)
    
    # 分析度数≤1的节点
    analyze_low_degree_nodes(jsonl_file, max_degree=1)
    
    # 方法2: 从字符串读取
#     jsonl_data = """{"type": "metadata", "statistics": {"total_nodes": 2074, "total_edges": 19066, "merged_edges": 3550, "node_types": {"process": 716, "file": 978, "socket": 380}, "edge_types": {"fcntl": 154, "close": 5263, "openat": 4880, "fstat": 4278, "lseek": 832, "write": 196, "getdents64": 74, "writev": 12, "read": 2165, "recvfrom": 124, "shutdown": 6, "ioctl": 30, "connect": 394, "dup2": 11, "clone": 119, "bind": 126, "getsockname": 7, "pread": 1, "sendto": 123, "dup": 25, "accept": 2, "listen": 3, "vfork": 122, "getpeername": 119}}, "timestamp": "2025-08-13 22:29:39.832345"}
# {"type": "node", "id": "process#qtp252480153-33#919618", "attributes": {"type": "process", "name": "qtp252480153-33", "pid": "919618", "vpid": "286", "malicious": false}}
# {"type": "edge", "source": "process#curl#921756", "target": "file#/usr/lib/locale/C.UTF-8/LC_MESSAGES/SYS_LC_MESSAGES", "key": 0, "attributes": {"event_type": "openat", "timestamp": 1736718626.036756}}"""
    
#     low_degree_nodes = find_low_degree_nodes_from_string(jsonl_data, max_degree=1)
    
#     print("🔍 低度数节点分析结果:")
#     for degree, nodes in sorted(low_degree_nodes.items()):
#         print(f"度数 {degree}: {len(nodes)} 个节点")
#         for node in nodes[:5]:  # 只显示前5个
#             print(f"  - {node}")
#         if len(nodes) > 5:
#             print(f"  ... (还有{len(nodes)-5}个)")
