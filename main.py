import os
import json
import pickle
from sysdig_parser import SysdigParser
from graph_encoder import GraphEncoder

def generate_metadata(pkl_dir, json_dir, output_dir):
    """
    生成metadata.json，包含训练/测试数据的统计信息
    """
    print("🔄 Generating metadata.json...")
    
    # 统计变量
    n_train = 0  # 训练图数量 (dataset-0 to dataset-14)
    n_test = 0   # 测试图数量 (dataset-15 to dataset-19)
    node_feature_dim = None
    malicious_nodes = []  # 异常节点的全局编号
    
    # 全局节点计数器（只对测试数据）
    global_node_idx = 0
    
    # 遍历所有数据集
    for i in range(20):
        pkl_file = os.path.join(pkl_dir, f"dataset-{i}.pkl")
        jsonl_file = os.path.join(json_dir, f"dataset-{i}.jsonl")
        
        if not os.path.exists(pkl_file) or not os.path.exists(jsonl_file):
            continue
            
        # 加载DGL图获取特征维度
        with open(pkl_file, 'rb') as f:
            graph = pickle.load(f)
        
        # 获取节点特征维度（第一次遇到时记录）
        if node_feature_dim is None:
            node_feature_dim = graph.ndata['attr'].shape[1]
        
        # 统计训练/测试数据
        if i < 15:  # 训练数据 (dataset-0 to dataset-14)
            n_train += 1
        else:       # 测试数据 (dataset-15 to dataset-19)
            n_test += 1
            
            # 从JSONL读取节点信息，找出恶意节点
            node_malicious_list = get_malicious_flags_from_jsonl(jsonl_file)
            
            # 记录恶意节点的全局编号
            for local_idx, is_malicious in enumerate(node_malicious_list):
                if is_malicious:
                    malicious_nodes.append(global_node_idx + local_idx)
            
            # 更新全局节点计数器
            global_node_idx += len(node_malicious_list)
    
    # 生成metadata
    metadata = {
        'node_feature_dim': int(node_feature_dim),
        'malicious': malicious_nodes,
        'n_train': n_train,
        'n_test': n_test
    }
    
    # 保存metadata.json
    metadata_file = os.path.join(output_dir, "metadata.json")
    with open(metadata_file, 'w') as f:
        json.dump(metadata, f)
    
    print(f"✅ Generated metadata.json:")
    print(f"   📁 {metadata_file}")
    print(f"   📊 Training graphs: {n_train}")
    print(f"   📊 Test graphs: {n_test}")
    print(f"   📊 Node feature dim: {node_feature_dim}")
    print(f"   📊 Malicious nodes: {len(malicious_nodes)}")
    
    return metadata

def get_malicious_flags_from_jsonl(jsonl_file):
    """
    从生成的JSONL文件中按顺序提取节点的malicious标签
    
    Returns:
        List[bool]: 每个节点是否为恶意节点（按JSONL中的节点顺序）
    """
    malicious_flags = []
    
    try:
        with open(jsonl_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                
                record = json.loads(line)
                
                # 只处理节点记录
                if record['type'] == 'node':
                    malicious = record['attributes'].get('malicious', False)
                    malicious_flags.append(malicious)
        
        return malicious_flags
        
    except Exception as e:
        print(f"Warning: Could not read malicious flags from {jsonl_file}: {e}")
        return []

def main():
    # 数据集根目录
    data_root = "/Users/zzz/projects/sysdig_parser/data/CVE-2017-12629-RCE"
    output_dir = "/Users/zzz/projects/sysdig_parser/output"
    
    # 创建输出子目录
    json_dir = os.path.join(output_dir, "json")
    pkl_dir = os.path.join(output_dir, "pkl")
    os.makedirs(json_dir, exist_ok=True)
    os.makedirs(pkl_dir, exist_ok=True)
    
    print("=== Processing CVE-2017-12629-RCE Dataset ===\n")
    
    # 初始化图编码器（降维到16维）
    encoder = GraphEncoder(reduced_dim=64)
    
    # 处理20个数据集 (dataset-0 到 dataset-19)
    for i in range(20):
        dataset_name = f"dataset-{i}"
        log_path = os.path.join(data_root, dataset_name, "sysdig", "web.log")
        
        # 检查文件是否存在
        if not os.path.exists(log_path):
            print(f"❌ Skipping {dataset_name}: File not found - {log_path}")
            continue
        
        print(f"🔄 Processing {dataset_name}...")
        high_freq_syscalls, syscall_to_category = None, None

        try:
            # 检查输出文件是否已存在
            jsonl_file = os.path.join(json_dir, f"{dataset_name}.jsonl")
            pkl_file = os.path.join(pkl_dir, f"{dataset_name}.pkl")
            
            # 如果两个文件都已存在，跳过处理
            if os.path.exists(jsonl_file) and os.path.exists(pkl_file):
                print(f"⏭️  Skipping {dataset_name}: Files already exist")
                print(f"   JSONL: {jsonl_file}")
                print(f"   PKL: {pkl_file}\n")
                continue
            
            # 1. 解析sysdig日志生成图（如果JSONL不存在）
            if not os.path.exists(jsonl_file):
                parser = SysdigParser()
                parser.parse_file(log_path, simplify_graph=True)
                # 2. 保存JSONL到json文件夹
                parser.save_graph(jsonl_file, format='jsonl')
                print(f"   Generated JSONL: {jsonl_file}")
            else:
                print(f"   Using existing JSONL: {jsonl_file}")
            
            # 3. 编码为DGL格式并保存到pkl文件夹（如果PKL不存在）
            if not os.path.exists(pkl_file):
                # 前15个数据集：正常数据，排除恶意节点
                # 后5个数据集：异常数据，包含恶意节点
                exclude_malicious = i < 15  # dataset-0到dataset-14排除恶意节点
                
                encoded_data = encoder.encode_graph(jsonl_file, exclude_malicious, high_freq_syscalls, syscall_to_category)
                high_freq_syscalls, syscall_to_category = encoded_data["high_freq_syscalls"], encoded_data["syscall_to_category"]

                encoder.save_encoded_graph(encoded_data, pkl_file)
                print(f"   Generated PKL: {pkl_file}")
            else:
                print(f"   Using existing PKL: {pkl_file}")
                # 如果PKL已存在，仍需要读取以获取统计信息
                with open(pkl_file, 'rb') as f:
                    encoded_data = pickle.load(f)
            
            # 输出统计
            graph_type = "Normal (clean)" if i < 15 else "Anomaly (with malicious)"
            print(f"✅ {dataset_name}: {graph_type}")
            print(f"   Nodes: {encoded_data['graph'].num_nodes()}, Edges: {encoded_data['graph'].num_edges()}")
            print(f"   JSONL: {jsonl_file}")
            print(f"   PKL: {pkl_file}\n")
            
        except Exception as e:
            print(f"❌ Error processing {dataset_name}: {e}\n")
            continue
    
    print("=== Processing completed ===")
    print(f"Output structure:")
    print(f"  📁 {json_dir}/ - JSONL graph files")
    print(f"  📁 {pkl_dir}/ - DGL encoded files")
    print("Dataset types:")
    print("  📁 dataset-0 to dataset-14: Normal data (no malicious nodes)")
    print("  📁 dataset-15 to dataset-19: Anomaly data (with malicious nodes)")
    
    # 生成metadata.json（包含文件存在性检查）
    metadata_file = os.path.join(output_dir, "metadata.json")
    if os.path.exists(metadata_file):
        print(f"\n⏭️  Metadata already exists: {metadata_file}")
    else:
        print(f"\n🔄 Generating metadata.json...")
        generate_metadata(pkl_dir, json_dir, output_dir)
        print(f"✅ Generated metadata.json: {metadata_file}")
    
    print("\n🎉 All processing completed!")

if __name__ == "__main__":
    main()