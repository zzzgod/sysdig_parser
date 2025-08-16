import json
import pickle
import torch
import networkx as nx
import dgl
from collections import defaultdict
from sentence_transformers import SentenceTransformer
from sklearn.decomposition import PCA
import numpy as np
from typing import Dict, List, Tuple, Any
import argparse
import os
from sysdig_parser import (
    FILE_READ_TYPES, FILE_WRITE_TYPES, FILE_CTRL_TYPES,
    NET_READ_TYPES, NET_WRITE_TYPES, NET_CTRL_TYPES, PROCESS_CTRL_TYPES
)

class GraphEncoder:
    """
    图编码器，用于将graph.jsonl文件转换为sentence-transformers编码的pkl文件
    """
    
    def __init__(self, model_name: str = 'all-MiniLM-L6-v2', reduced_dim: int = None):
        """
        初始化编码器
        
        Args:
            model_name: sentence-transformers模型名称
            reduced_dim: 降维后的维度，如果为None则不降维
        """
        print(f"Loading sentence-transformers model: {model_name}")
        self.model = SentenceTransformer(model_name)
        self.reduced_dim = reduced_dim
        self.pca = None  # PCA降维器，会在第一次使用时训练
        
        # 设置设备
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model.to(self.device)
        print(f"Using device: {self.device}")
        if reduced_dim:
            print(f"Will reduce embeddings from {self.model.get_sentence_embedding_dimension()} to {reduced_dim} dimensions")
    
    def load_graph_from_jsonl(self, jsonl_path: str) -> nx.MultiDiGraph:
        """从JSONL文件加载图"""
        print(f"Loading graph from {jsonl_path}")
        graph = nx.MultiDiGraph()
        
        with open(jsonl_path, 'r', encoding='utf-8') as f:
            for line in f:
                record = json.loads(line.strip())
                
                if record['type'] == 'node':
                    node_id = record['id']
                    attributes = record['attributes']
                    graph.add_node(node_id, **attributes)
                
                elif record['type'] == 'edge':
                    source = record['source']
                    target = record['target']
                    key = record['key']
                    attributes = record['attributes']
                    graph.add_edge(source, target, key=key, **attributes)
        
        print(f"Loaded graph with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges")
        return graph
    
    def extract_node_text(self, node_id: str, node_data: dict) -> str:
        """
        根据节点类型提取用于编码的文本
        
        Args:
            node_id: 节点ID
            node_data: 节点属性
            
        Returns:
            用于编码的文本
        """
        node_type = node_data.get('type', 'unknown')
        
        if node_type == 'process':
            # 进程节点：只考虑进程名
            proc_name = node_data.get('name', 'UNKNOWN_PROCESS')
            return f"process {proc_name}"
            
        elif node_type == 'file':
            # 文件节点：只考虑文件路径
            file_path = node_data.get('path', 'UNKNOWN_FILE')
            return f"file {file_path}"
            
        elif node_type == 'socket':
            # Socket节点：只考虑网络连接
            local_ip = node_data.get('local_ip', 'UNKNOWN_LOCAL_IP')
            local_port = node_data.get('local_port', 'UNKNOWN_LOCAL_PORT')
            remote_ip = node_data.get('remote_ip', 'UNKNOWN_REMOTE_IP')
            remote_port = node_data.get('remote_port', 'UNKNOWN_LOCAL_PORT')
            connection = f"{local_ip}:{local_port}-{remote_ip}:{remote_port}"
            return f"socket {connection}"
            
        else:
            return f"UNKNOWN_NODE_TYPE"
    
    def deduplicate_texts(self, texts: List[str], node_ids: List[str]) -> Tuple[List[str], Dict[str, int]]:
        """
        对文本进行去重，返回唯一文本和映射关系
        
        Args:
            texts: 文本列表
            node_ids: 对应的节点ID列表
            
        Returns:
            (unique_texts, text_to_idx_mapping)
        """
        print(f"Deduplicating {len(texts)} texts...")
        
        # 创建文本到首次出现索引的映射
        text_to_first_idx = {}
        unique_texts = []
        
        for i, text in enumerate(texts):
            if text not in text_to_first_idx:
                text_to_first_idx[text] = len(unique_texts)
                unique_texts.append(text)
        
        # 创建从原始索引到去重后索引的映射
        text_mapping = {}
        for i, text in enumerate(texts):
            text_mapping[i] = text_to_first_idx[text]
        
        print(f"Reduced to {len(unique_texts)} unique texts (reduction: {len(texts) - len(unique_texts)})")
        return unique_texts, text_mapping
    
    def encode_texts(self, texts: List[str], batch_size: int = 32) -> torch.Tensor:
        """
        使用sentence-transformers对文本进行批量编码，可选降维
        
        Args:
            texts: 文本列表
            batch_size: 批处理大小
            
        Returns:
            编码后的特征张量 (num_texts, final_dim)
        """
        print(f"Encoding {len(texts)} texts with sentence-transformers...")
        
        # 使用sentence-transformers进行编码
        embeddings = self.model.encode(
            texts,
            batch_size=batch_size,
            convert_to_tensor=True,
            show_progress_bar=True,
            normalize_embeddings=True  # 确保BERT输出是归一化的
        )
        
        embeddings = embeddings.cpu()
        original_dim = embeddings.shape[1]
        print(f"Original embeddings shape: {embeddings.shape}")
        
        # 可选降维
        if self.reduced_dim and self.reduced_dim < original_dim:
            print(f"Applying PCA dimensionality reduction: {original_dim} -> {self.reduced_dim}")
            
            # 转换为numpy进行PCA
            embeddings_np = embeddings.numpy()
            
            # 第一次使用时训练PCA
            if self.pca is None:
                self.pca = PCA(n_components=self.reduced_dim, random_state=42)
                reduced_embeddings = self.pca.fit_transform(embeddings_np)
                print(f"PCA explained variance ratio: {self.pca.explained_variance_ratio_.sum():.4f}")
            else:
                reduced_embeddings = self.pca.transform(embeddings_np)
            
            # 转回tensor
            embeddings = torch.from_numpy(reduced_embeddings).float()
            
            # 重新归一化（PCA后向量不再是单位向量）
            embeddings = torch.nn.functional.normalize(embeddings, p=2, dim=1)
            
            print(f"Reduced embeddings shape: {embeddings.shape}")
            print(f"Embeddings normalized (L2 norm check): {torch.norm(embeddings[0]).item():.4f}")
        
        return embeddings
    
    def analyze_edge_type_distribution(self, graph: nx.MultiDiGraph, threshold_percent: float = 5.0) -> tuple:
        """
        分析边类型分布，返回高频系统调用和分类后的低频系统调用
        
        Args:
            graph: 多重有向图
            threshold_percent: 阈值百分比，超过此比例的系统调用类型会被单独返回
            
        Returns:
            (high_freq_syscalls, low_freq_categories, syscall_to_category): 
            - high_freq_syscalls: 占比超过阈值的系统调用类型列表
            - low_freq_categories: 低频系统调用的大类列表
            - syscall_to_category: 所有系统调用到大类的映射字典（包括高频的）
        """
        print(f"Analyzing edge type distribution with threshold {threshold_percent}%...")
        
        # 统计每种边类型的出现次数（不考虑count，每条边算1次）
        edge_type_counts = defaultdict(int)
        total_edges = 0
        
        for source, target, key, data in graph.edges(data=True, keys=True):
            event_type = data.get('event_type', 'unknown')
            edge_type_counts[event_type] += 1
            total_edges += 1
        
        if total_edges == 0:
            print("Warning: No edges found in graph")
            return [], ["file_rw", "file_ctrl", "net_rw", "net_ctrl", "process_ctrl"], {}
        
        # 计算每种类型的占比
        edge_type_percentages = {
            event_type: (count / total_edges) * 100
            for event_type, count in edge_type_counts.items()
        }
        
        # 找出超过阈值的系统调用类型
        high_freq_syscalls = [
            event_type for event_type, percentage in edge_type_percentages.items()
            if percentage >= threshold_percent
        ]
        
        # 所有系统调用到大类的映射
        syscall_to_category = {}
        
        # 为所有系统调用分类（包括高频和低频）
        all_syscalls = list(edge_type_counts.keys())
        
        categorized_low_freq = {
            "file_rw": [],
            "file_ctrl": [],
            "net_rw": [],
            "net_ctrl": [],
            "process_ctrl": []
        }
        
        for syscall in all_syscalls:
            # 根据预定义的类型集合进行分类
            if syscall in FILE_READ_TYPES or syscall in FILE_WRITE_TYPES:
                syscall_to_category[syscall] = "file_rw"
                if syscall not in high_freq_syscalls:
                    categorized_low_freq["file_rw"].append(syscall)
            elif syscall in FILE_CTRL_TYPES:
                syscall_to_category[syscall] = "file_ctrl"
                if syscall not in high_freq_syscalls:
                    categorized_low_freq["file_ctrl"].append(syscall)
            elif syscall in NET_READ_TYPES or syscall in NET_WRITE_TYPES:
                syscall_to_category[syscall] = "net_rw"
                if syscall not in high_freq_syscalls:
                    categorized_low_freq["net_rw"].append(syscall)
            elif syscall in NET_CTRL_TYPES:
                syscall_to_category[syscall] = "net_ctrl"
                if syscall not in high_freq_syscalls:
                    categorized_low_freq["net_ctrl"].append(syscall)
            elif syscall in PROCESS_CTRL_TYPES:
                syscall_to_category[syscall] = "process_ctrl"
                if syscall not in high_freq_syscalls:
                    categorized_low_freq["process_ctrl"].append(syscall)
            else:
                # 未知类型，默认归类到进程控制
                syscall_to_category[syscall] = "process_ctrl"
                if syscall not in high_freq_syscalls:
                    categorized_low_freq["process_ctrl"].append(syscall)
        
        # 获取有系统调用的大类列表
        low_freq_categories = [category for category, syscalls in categorized_low_freq.items() if syscalls]
        
        # 输出统计信息
        print(f"Total edges: {total_edges}")
        print(f"Unique edge types: {len(edge_type_counts)}")
        print(f"High frequency syscalls (>={threshold_percent}%): {len(high_freq_syscalls)}")
        
        for syscall in high_freq_syscalls:
            percentage = edge_type_percentages[syscall]
            count = edge_type_counts[syscall]
            category = syscall_to_category[syscall]
            print(f"  {syscall}: {percentage:.2f}% ({count} edges) -> category: {category}")
        
        print("Low frequency syscalls categorization:")
        for category in low_freq_categories:
            syscalls = categorized_low_freq[category]
            total_count = sum(edge_type_counts[sc] for sc in syscalls)
            total_percentage = sum(edge_type_percentages[sc] for sc in syscalls)
            print(f"  {category}: {len(syscalls)} types, {total_percentage:.2f}% ({total_count} edges)")
            print(f"    Types: {syscalls}")
        
        return high_freq_syscalls, syscall_to_category

    def simplify_edges(self, graph: nx.MultiDiGraph, high_freq_syscalls: List[str], syscall_to_category: Dict[str, str]) -> nx.DiGraph:
        """
        简化边：为边添加type和category属性，高频系统调用保持event_type，低频系统调用归类为大类
        
        Args:
            graph: 多重有向图
            high_freq_syscalls: 高频系统调用列表
            low_freq_categories: 低频系统调用的大类列表
            syscall_to_category: 所有系统调用到大类的映射字典
            
        Returns:
            简化后的有向图
        """
        print("Simplifying edges with type classification...")
        simplified_graph = nx.DiGraph()
        
        # 复制节点
        for node, data in graph.nodes(data=True):
            simplified_graph.add_node(node, **data)
        
        # 记录用到的大类，用于后续处理
        used_categories = set()
        
        # 统计每对节点之间的边
        edge_counts = defaultdict(list)  # (source, target) -> [(event_type, count, other_data), ...]
        
        for source, target, key, data in graph.edges(data=True, keys=True):
            edge_key = (source, target)
            event_type = data.get('event_type', 'unknown')
            count = data.get('count', 1)
            
            # 保存边信息
            edge_info = {
                'event_type': event_type,
                'count': count,
                'data': data
            }
            edge_counts[edge_key].append(edge_info)
        
        # 为每对节点保留所有边，但添加type和category属性
        for (source, target), edge_list in edge_counts.items():
            for edge_info in edge_list:
                event_type = edge_info['event_type']
                edge_data = edge_info['data'].copy()
                
                # 确定边的type属性
                if event_type in high_freq_syscalls:
                    edge_data['type'] = event_type
                elif event_type in syscall_to_category:
                    category = syscall_to_category[event_type]
                    edge_data['type'] = category
                    used_categories.add(category)
                else:
                    raise Exception(f"Unknown event type: {event_type}")
                
                # 添加category属性（所有边都有大类信息）
                if event_type in syscall_to_category:
                    edge_data['category'] = syscall_to_category[event_type]
                else:
                    raise Exception(f"Unknown event type: {event_type}")
                
                # 添加到简化图中
                simplified_graph.add_edge(source, target, **edge_data)
        
        print(f"Processed {graph.number_of_edges()} edges, created {simplified_graph.number_of_edges()} edges with type classification")
        print(f"Used categories: {sorted(used_categories)}")
        return simplified_graph
    
    def create_edge_type_mapping(self, graph: nx.DiGraph) -> Tuple[Dict[str, int], List[str]]:
        """
        创建边类型到整数的映射
        
        Returns:
            (edge_type_to_idx, idx_to_edge_type)
        """
        edge_types = set()
        for _, _, data in graph.edges(data=True):
            edge_type = data.get('type', 'unknown')
            edge_types.add(edge_type)
        
        edge_type_list = sorted(list(edge_types))
        edge_type_to_idx = {et: idx for idx, et in enumerate(edge_type_list)}
        
        print(f"Found {len(edge_type_list)} edge types: {edge_type_list[:10]}{'...' if len(edge_type_list) > 10 else ''}")
        return edge_type_to_idx, edge_type_list
    
    def create_node_type_mapping(self) -> Tuple[Dict[str, int], List[str]]:
        """
        创建节点类型映射：进程/文件/网络
        """
        node_types = ['process', 'file', 'socket']
        node_type_to_idx = {nt: idx for idx, nt in enumerate(node_types)}
        return node_type_to_idx, node_types
    
    def create_node_mapping(self, graph: nx.DiGraph) -> Tuple[Dict[str, int], List[str]]:
        """
        创建节点ID到索引的映射
        
        Returns:
            (node_to_idx, idx_to_node)
        """
        nodes = list(graph.nodes())
        node_to_idx = {node: idx for idx, node in enumerate(nodes)}
        return node_to_idx, nodes
    
    def create_dgl_graph(self, simplified_graph: nx.DiGraph, node_to_idx: Dict[str, int], 
                        edge_type_to_idx: Dict[str, int], node_embeddings: torch.Tensor) -> dgl.DGLGraph:
        """
        创建DGL图
        
        Returns:
            DGL图对象
        """
        # 创建边列表和边类型
        src_nodes = []
        dst_nodes = []
        edge_types = []
        
        for source, target, data in simplified_graph.edges(data=True):
            src_idx = node_to_idx[source]
            dst_idx = node_to_idx[target]
            edge_type = data.get('event_type', 'unknown')
            edge_type_idx = edge_type_to_idx.get(edge_type, 0)
            
            src_nodes.append(src_idx)
            dst_nodes.append(dst_idx)
            edge_types.append(edge_type_idx)
        
        # 创建DGL图
        if src_nodes:
            graph = dgl.graph((src_nodes, dst_nodes), num_nodes=len(node_to_idx))
        else:
            graph = dgl.graph(([], []), num_nodes=len(node_to_idx))
        
        # 添加节点特征
        node_type_to_idx, _ = self.create_node_type_mapping()
        node_types = []
        
        for node_id in [k for k in node_to_idx.keys()]:
            node_data = simplified_graph.nodes[node_id]
            node_type = node_data.get('type', 'unknown')
            if node_type in node_type_to_idx:
                node_types.append(node_type_to_idx[node_type])
            else:
                raise Exception(f'Unknown Node Type: {node_type}')
        
        # 设置节点数据
        graph.ndata['type'] = torch.tensor(node_types, dtype=torch.long)
        graph.ndata['attr'] = node_embeddings
        
        # 设置边数据
        if edge_types:
            graph.edata['type'] = torch.tensor(edge_types, dtype=torch.long)
        else:
            graph.edata['type'] = torch.empty(0, dtype=torch.long)
        
        return graph
    
    def encode_graph(self, jsonl_path: str, exclude_malicious: bool, high_freq_syscalls = None, syscall_to_category=None) -> Dict[str, Any]:
        """
        编码图数据
        
        Args:
            jsonl_path: JSONL文件路径
            exclude_malicious: 是否排除恶意节点
                             - True: 排除恶意节点（用于无监督训练）
                             - False: 包含所有节点（用于预测）
            
        Returns:
            编码后的图数据字典
        """
        # 1. 加载图
        graph = self.load_graph_from_jsonl(jsonl_path)
        
        # 2. 可选：过滤恶意节点
        if exclude_malicious:
            print("Filtering out malicious nodes for unsupervised training...")
            nodes_to_remove = []
            for node, data in graph.nodes(data=True):
                if data.get('malicious', False):
                    nodes_to_remove.append(node)
            
            graph.remove_nodes_from(nodes_to_remove)
            print(f"Removed {len(nodes_to_remove)} malicious nodes")
            print(f"Clean graph: {graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges")
        
        # 3. 分析边类型分布
        if high_freq_syscalls is None or syscall_to_category is None:
            high_freq_syscalls, syscall_to_category = self.analyze_edge_type_distribution(graph, threshold_percent=5.0)
        
        # 4. 简化边
        simplified_graph = self.simplify_edges(graph, high_freq_syscalls, syscall_to_category)
        
        # 5. 创建节点映射
        node_to_idx, idx_to_node = self.create_node_mapping(simplified_graph)
        
        # 6. 提取节点文本
        node_texts = []
        node_types = []
        node_labels = []  # 恶意标签（过滤后应该全为0）
        
        for node_id in idx_to_node:
            node_data = simplified_graph.nodes[node_id]
            text = self.extract_node_text(node_id, node_data)
            node_texts.append(text)
            node_types.append(node_data.get('type', 'unknown'))
            node_labels.append(1 if node_data.get('malicious', False) else 0)
        
        # 7. 文本去重
        unique_texts, text_mapping = self.deduplicate_texts(node_texts, idx_to_node)
        
        # 8. 编码唯一文本
        unique_embeddings = self.encode_texts(unique_texts)
        
        # 9. 根据映射创建完整的节点特征
        node_features = torch.zeros(len(idx_to_node), unique_embeddings.size(1))
        for original_idx, unique_idx in text_mapping.items():
            node_features[original_idx] = unique_embeddings[unique_idx]
        
        # 10. 创建边类型映射
        edge_type_to_idx, edge_type_list = self.create_edge_type_mapping(simplified_graph)
        
        # 11. 创建DGL图
        dgl_graph = self.create_dgl_graph(simplified_graph, node_to_idx, edge_type_to_idx, node_features)
        
        # 12. 构造结果数据
        encoded_data = {
            'graph': dgl_graph,              # DGL图对象
            'edge_type_mapping': edge_type_to_idx,  # 边类型映射
            'edge_types': edge_type_list,    # 边类型列表
            'node_to_idx': node_to_idx,      # 节点映射
            'idx_to_node': idx_to_node,      # 节点列表
            'unique_texts': unique_texts,    # 唯一文本
            'text_mapping': text_mapping,    # 文本映射关系
            'exclude_malicious': exclude_malicious,  # 记录过滤设置
            'high_freq_syscalls': high_freq_syscalls, 
            'syscall_to_category': syscall_to_category
        }
        
        # 统计信息
        malicious_count = sum(node_labels)
        print(f"Encoded graph: {dgl_graph.num_nodes()} nodes, {dgl_graph.num_edges()} edges")
        print(f"Node features shape: {dgl_graph.ndata['attr'].shape}")
        print(f"Edge types: {len(edge_type_list)}")
        print(f"Unique texts: {len(unique_texts)}")
        print(f"Malicious nodes: {malicious_count}")
        if exclude_malicious and malicious_count > 0:
            print(f"Warning: Found {malicious_count} malicious nodes despite filtering!")
        
        return encoded_data
    
    def save_encoded_graph(self, encoded_data: Dict[str, Any], output_path: str):
        """保存编码后的图数据 - 直接保存DGL图对象"""
        print(f"Saving DGL graph to {output_path}")
        with open(output_path, 'wb') as f:
            pickle.dump(encoded_data['graph'], f)  # 只保存DGL图对象
        print("Saved successfully!")

def main():
    parser = argparse.ArgumentParser(description="Encode graph.jsonl to sentence-transformers encoded pkl file")
    parser.add_argument('--input', '-i', required=True, help='Input graph.jsonl file path')
    parser.add_argument('--output', '-o', required=True, help='Output pkl file path')
    parser.add_argument('--model', default='all-MiniLM-L6-v2', 
                       help='sentence-transformers model name (default: all-MiniLM-L6-v2)')
    parser.add_argument('--batch-size', type=int, default=32, 
                       help='Batch size for encoding (default: 32)')
    parser.add_argument('--exclude-malicious', action='store_true',
                       help='Exclude malicious nodes for unsupervised training (default: False)')
    parser.add_argument('--reduced-dim', type=int, default=None,
                       help='Reduce embedding dimensions using PCA (default: None, no reduction)')
    
    args = parser.parse_args()
    
    # 检查输入文件
    if not os.path.exists(args.input):
        print(f"Error: Input file {args.input} not found")
        return
    
    # 创建输出目录
    output_dir = os.path.dirname(args.output)
    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir)
    
    # 编码图
    encoder = GraphEncoder(model_name=args.model, reduced_dim=args.reduced_dim)
    encoded_data = encoder.encode_graph(args.input, exclude_malicious=args.exclude_malicious)
    encoder.save_encoded_graph(encoded_data, args.output)
    
    # 输出统计信息
    print(f"\n=== Encoding completed ===")
    print(f"Input: {args.input}")
    print(f"Output: {args.output}")
    print(f"Mode: {'Clean (no malicious nodes)' if args.exclude_malicious else 'Full (with malicious nodes)'}")
    print(f"Nodes: {encoded_data['graph'].num_nodes()}")
    print(f"Edges: {encoded_data['graph'].num_edges()}")
    print(f"Feature dimension: {encoded_data['graph'].ndata['attr'].shape[1]}")
    print(f"Edge types: {len(encoded_data['edge_types'])}")
    print(f"Unique texts: {len(encoded_data['unique_texts'])}")
    reduction_ratio = (encoded_data['graph'].num_nodes() - len(encoded_data['unique_texts'])) / encoded_data['graph'].num_nodes()
    print(f"Deduplication ratio: {reduction_ratio:.2%}")

if __name__ == "__main__":
    main()