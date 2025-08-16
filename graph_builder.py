import networkx as nx
from datetime import datetime
import re
from typing import Dict, List, Set, Tuple, Optional


class GraphBuilder:
    """
    Simplified graph builder for sysdig logs without session-specific logic.
    Focuses on converting system call logs to provenance graphs.
    """
    
    def __init__(self):
        self.graph = nx.MultiDiGraph()
        self.vpid_map = {}  # process_vpid -> node_name mapping
        
        # 性能优化：缓存已存在的节点
        self._node_cache = set()  # 缓存已存在的节点ID
        
        # 性能优化：缓存边的计数器，避免重复计算
        self._edge_counters = {}  # (source, target) -> next_key
        
        # Noise filtering patterns - common system files to ignore
        self.noise_patterns = {
            ".so.", ".so",
        }
    
    def clear(self):
        """Clear the current graph and mappings"""
        self.graph.clear()
        self.vpid_map.clear()
        self._node_cache.clear()
        self._edge_counters.clear()
    
    def is_noise(self, node_name: str) -> bool:
        """Check if a node should be filtered as noise"""
        return any(pattern in node_name for pattern in self.noise_patterns)
    
    def add_process_node(self, proc_name: str, pid: str, vpid: str, malicious: bool) -> str:
        """Add a process node and return its identifier"""
        node_id = f"process#{proc_name}#{pid}"
        if self.is_noise(node_id):
            return None
        if node_id not in self._node_cache:
            self.graph.add_node(
                node_id, 
                type='process', 
                name=proc_name, 
                pid=pid,
                vpid=vpid,
                malicious=malicious
            )
            self._node_cache.add(node_id)
        elif malicious:
            self.graph.nodes[node_id]['malicious'] = True
        return node_id
    
    def add_file_node(self, file_path: str, malicious: bool) -> str:
        """Add a file node and return its identifier"""
        node_id = f"file#{file_path}"
        if self.is_noise(node_id):
            return None
        if node_id not in self._node_cache:
            self.graph.add_node(
                node_id, 
                type='file', 
                path=file_path,
                malicious=malicious
            )
            self._node_cache.add(node_id)
        elif malicious:
            self.graph.nodes[node_id]['malicious'] = True
        return node_id
    
    def add_socket_node(self, local_ip: str, local_port: str, remote_ip: str, remote_port: str, malicious: bool) -> str:
        """Add a socket node and return its identifier"""
        # Create socket identifier based on available information
        node_id = f"socket#{local_ip}:{local_port}-{remote_ip}:{remote_port}"
        if self.is_noise(node_id):
            return None
        if node_id not in self._node_cache:
            self.graph.add_node(
                node_id, 
                type='socket',
                local_ip=local_ip,
                local_port=local_port, 
                remote_ip=remote_ip,
                remote_port=remote_port,
                malicious=malicious
            )
            self._node_cache.add(node_id)
        elif malicious:
            self.graph.nodes[node_id]['malicious'] = True
        return node_id
    
    def add_edge(self, source: str, target: str, event_type: str, 
                timestamp: float, event_data: dict = None):
        """Add an edge representing a system call relationship"""
        if self.is_noise(source) or self.is_noise(target):
            return
            
        # 性能优化：使用缓存的边计数器而不是重复计算
        edge_pair = (source, target)
        if edge_pair not in self._edge_counters:
            self._edge_counters[edge_pair] = 0
        edge_key = self._edge_counters[edge_pair]
        self._edge_counters[edge_pair] += 1
        
        self.graph.add_edge(source, target, key=edge_key,
                          event_type=event_type,
                          timestamp=timestamp, 
                          **{} if event_data is None else event_data)
    
    def save_pickle(self, filename: str):
        """Save graph as pickle file - preserves all data types and structures"""
        import pickle
        with open(filename, 'wb') as f:
            pickle.dump(self.graph, f)
    
    def save_jsonl(self, filename: str):
        """Save graph as JSONL format for easy viewing and processing"""
        import json
        
        with open(filename, 'w', encoding='utf-8') as f:
            # Write metadata
            stats = self.get_statistics()
            f.write(json.dumps({
                'type': 'metadata',
                'statistics': stats,
                'timestamp': str(datetime.now())
            }) + '\n')
            
            # Write nodes
            for node, data in self.graph.nodes(data=True):
                node_record = {
                    'type': 'node',
                    'id': node,
                    'attributes': data
                }
                f.write(json.dumps(node_record) + '\n')
            
            # Write edges
            for source, target, key, data in self.graph.edges(data=True, keys=True):
                edge_record = {
                    'type': 'edge',
                    'source': source,
                    'target': target, 
                    'key': key,
                    'attributes': data
                }
                f.write(json.dumps(edge_record) + '\n')
    
    def load_pickle(self, filename: str):
        """Load graph from pickle file"""
        import pickle
        with open(filename, 'rb') as f:
            self.graph = pickle.load(f)
    
    def save_dot(self, filename: str):
        """Save graph in DOT format"""
        # Create a copy of the graph without problematic attributes
        graph_copy = self.graph.copy()
        
        # Remove or rename attributes that conflict with pydot
        for node, data in graph_copy.nodes(data=True):
            # Remove 'name' attribute as it conflicts with pydot Node constructor
            if 'name' in data:
                data['proc_name'] = data.pop('name')  # Rename to avoid conflict
            
            # Quote node names containing colons
            if ':' in str(node):
                # This is complex to handle in pydot, skip for now
                pass
            
            # Ensure all attribute values are strings for DOT format
            for key, value in list(data.items()):
                data[key] = str(value)
        
        # Clean edge attributes too
        for u, v, data in graph_copy.edges(data=True):
            for key, value in list(data.items()):
                data[key] = str(value)
        
        try:
            nx.drawing.nx_pydot.write_dot(graph_copy, filename)
        except ImportError:
            # Fallback: save as GraphML if pydot is not available
            print("Warning: pydot not available, saving as GraphML instead")
            nx.write_graphml(graph_copy, filename.replace('.dot', '.graphml'))
        except Exception as e:
            print(f"Error saving DOT file: {e}")
            # Try alternative format
            print("Attempting to save as edge list...")
            nx.write_edgelist(graph_copy, filename.replace('.dot', '.edgelist'))
    
    def simplify_graph(self, merge_identical_edges=True):
        """
        简化图：合并相同的边
        相同边定义：端点相同且边的类型相同
        
        Args:
            merge_identical_edges: 是否合并相同的边
        
        Returns:
            Dict: 简化统计信息
        """
        if not merge_identical_edges:
            return {'merged_edges': 0, 'original_edges': self.graph.number_of_edges()}
        
        original_edge_count = self.graph.number_of_edges()
        merged_count = 0
        
        # 收集需要合并的边
        edges_to_merge = {}  # (source, target, event_type) -> [edge_data_list]
        
        # 遍历所有边，按(source, target, event_type)分组
        for source, target, key, data in self.graph.edges(data=True, keys=True):
            event_type = data.get('event_type', 'unknown')
            edge_key = (source, target, event_type)
            
            if edge_key not in edges_to_merge:
                edges_to_merge[edge_key] = []
            edges_to_merge[edge_key].append((key, data))
        
        # 合并相同的边
        for (source, target, event_type), edge_list in edges_to_merge.items():
            if len(edge_list) > 1:
                merged_count += len(edge_list) - 1
                self._merge_edges(source, target, event_type, edge_list)
        
        final_edge_count = self.graph.number_of_edges()

        # 第二步：删除度数为0的孤立节点
        # 找到所有度数为0的节点
        removed_nodes = 0
        isolated_nodes = [node for node in self.graph.nodes() if self.graph.degree(node) == 0]
        
        # 删除孤立节点
        for node in isolated_nodes:
            self.graph.remove_node(node)
            removed_nodes += 1
        
        print(f"删除了 {removed_nodes} 个孤立节点: {isolated_nodes[:10]}{'...' if len(isolated_nodes) > 10 else ''}")
        
        print(f"图简化完成: 原始边数={original_edge_count}, 最终边数={final_edge_count}, 合并边数={merged_count}")
        
        return {
            'original_edges': original_edge_count,
            'final_edges': final_edge_count, 
            'merged_edges': merged_count
        }
    
    def _merge_edges(self, source: str, target: str, event_type: str, edge_list: List[Tuple[int, Dict]]):
        """
        合并具有相同端点和类型的边
        
        Args:
            source: 源节点
            target: 目标节点  
            event_type: 事件类型
            edge_list: 边数据列表 [(key, data), ...]
        """
        if len(edge_list) <= 1:
            return
        
        # 移除所有旧边
        for key, _ in edge_list:
            if self.graph.has_edge(source, target, key):
                self.graph.remove_edge(source, target, key)
        
        # 收集所有边的时间戳
        timestamps = []
        all_data = {}
        
        for _, data in edge_list:
            if 'timestamp' in data:
                timestamps.append(data['timestamp'])
            # 合并其他数据
            for k, v in data.items():
                if k != 'timestamp':
                    all_data[k] = v
        
        # 创建合并后的边
        merged_data = {
            'event_type': event_type,
            'count': len(edge_list),  # 记录合并的边数量
            'first_timestamp': min(timestamps) if timestamps else 0.0,
            'last_timestamp': max(timestamps) if timestamps else 0.0,
            **all_data
        }
        
        # 添加新的合并边
        new_key = 0
        self.graph.add_edge(source, target, key=new_key, **merged_data)

    def get_statistics(self) -> Dict[str, int]:
        """Get basic graph statistics"""
        node_types = {}
        for node, data in self.graph.nodes(data=True):
            node_type = data.get('type', 'unknown')
            node_types[node_type] = node_types.get(node_type, 0) + 1
        
        # 统计边类型
        edge_types = {}
        merged_edges_count = 0
        for _, _, data in self.graph.edges(data=True):
            event_type = data.get('event_type', 'unknown')
            edge_types[event_type] = edge_types.get(event_type, 0) + 1
            if data.get('count', 1) > 1:
                merged_edges_count += 1
        
        return {
            'total_nodes': self.graph.number_of_nodes(),
            'total_edges': self.graph.number_of_edges(),
            'merged_edges': merged_edges_count,
            'node_types': node_types,
            'edge_types': edge_types
        }