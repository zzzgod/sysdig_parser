import json
import os
from datetime import datetime
from typing import Dict
from graph_builder import GraphBuilder
import networkx as nx


FILE_READ_TYPES = {
    "read", "readv", "pread", "preadv", "preadv2",
    "splice", "tee",
}

FILE_WRITE_TYPES = {
    "write", "writev", "pwrite", "pwritev", "pwritev2",
    "splice", "fsync", "fdatasync", "sync_file_range",
}

FILE_CTRL_TYPES = {
    "open", "openat", "close",
    "creat",
    "lseek",
    "fcntl",
    "ioctl",
    "stat", "lstat", "fstat", "newfstatat",
    "chmod", "fchmod", "fchmodat",
    "chown", "fchown", "fchownat", "lchown",
    "truncate", "ftruncate",
    "access", "faccessat", "faccessat2",
    "utime", "utimes", "futimesat", "utimensat",
    "rename", "renameat", "renameat2",
    "link", "linkat",
    "unlink", "unlinkat",
    "symlink", "symlinkat",
    "readlink", "readlinkat",
    "mkdir", "mkdirat",
    "rmdir",
    "mknod", "mknodat",
    "getdents", "getdents64",
    "getcwd", "chdir", "fchdir",
    "statx",
    "dup",
    "dup2",
}

NET_READ_TYPES = {
    "read", "readv", "pread",
    "recv", "recvfrom", "recvmsg", "recvmmsg",
    "splice", "tee",
}

NET_WRITE_TYPES = {
    "write", "writev", "pwrite",
    "send", "sendto", "sendmsg", "sendmmsg",
    "splice",
}

NET_CTRL_TYPES = {
    "socket", "shutdown", "close",
    "connect", "connectat", "accept", "accept4", "bind", "listen",
    "getsockname", "getpeername", "getsockopt", "setsockopt",
    "poll", "ppoll", "select", "pselect6",
    "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait",
    "ioctl", "fcntl"
}

PROCESS_CTRL_TYPES = {
    "fork", "vfork", "clone", "clone3", "execve", "exit", "exit_group",
    "wait", "wait4", "waitpid", "waitid",
    "kill", "tkill", "tgkill",
    "ptrace", "prctl"
}

class SysdigParser:
    """
    Simplified Sysdig log parser for anomaly detection.
    Parses JSON format sysdig logs and builds provenance graphs.
    """
    
    def __init__(self):
        self.graph_builder = GraphBuilder()
        self.fork_relations = {}  # {child_pid: (parent_node_id, event_type, timestamp)} fork关系记录
    
    @staticmethod
    def parse_timestamp(timestamp_str: str) -> float:
        """Parse timestamp string to float"""
        # 注意：这里不添加计时，因为会影响准确性
        try:
            # Handle different timestamp formats
            if '.' in timestamp_str:
                # Format: "2025-01-13 05:48:15.241784286"
                dt = datetime.strptime(timestamp_str.split('.')[0], "%Y-%m-%d %H:%M:%S")
                # Add microseconds
                microsec_str = timestamp_str.split('.')[1][:6]  # Take first 6 digits
                microseconds = int(microsec_str.ljust(6, '0'))
                return dt.timestamp() + microseconds / 1_000_000
            else:
                # Simple format without microseconds
                dt = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
                return dt.timestamp()
        except:
            return 0.0
    
    def parse_log_entry(self, log_entry: dict):
        try:
            # 1. Extract
            event_category = log_entry['evt.category']
            event_type = log_entry['evt.type']
            timestamp = self.parse_timestamp(log_entry['evt.datetime'])
            
            # Process info
            proc_name = log_entry['proc.name']
            proc_pid = str(log_entry['proc.pid'])
            proc_vpid = str(log_entry['proc.vpid'])
            malicious = log_entry['malicious']
            ret = log_entry['evt.rawres']
            
            # 2. Process
            # Record vpid
            self.graph_builder.vpid_map[proc_vpid] = f"process#{proc_name}#{proc_pid}"

            # Create process node
            proc_node = self.graph_builder.add_process_node(proc_name, proc_pid, proc_vpid, malicious)
            if proc_node is None:
                return

            # Handle different categories
            if event_category == 'file':
                self._handle_file_operations(log_entry, proc_node, event_type, timestamp, malicious)
            elif event_category == 'net':
                self._handle_network_operations(log_entry, proc_node, event_type, timestamp, malicious)
            elif event_category == 'process':
                self._handle_process_operations(log_entry, proc_node, event_type, timestamp, ret)
            else:
                raise Exception(f"Unexpected event type: {event_category}")
                
        except Exception as e:
            print(log_entry)
            print(f"Warning: Failed to parse log entry: {e}")
            # Continue processing other entries
    
    def _handle_file_operations(self, log_entry: dict, proc_node: str, event_type: str, timestamp: float, malicious: bool):
        """处理文件操作"""
        fd_name = log_entry.get('fd.name')
        if fd_name and fd_name != 'null':
            file_node = self.graph_builder.add_file_node(fd_name, malicious)
            if file_node is None:
                return
            
            # 优化：直接检查I/O标志
            is_read = log_entry.get('evt.is_io_read', False)
            is_write = log_entry.get('evt.is_io_write', False)
            
            if is_read or event_type in FILE_READ_TYPES:
                self.graph_builder.add_edge(file_node, proc_node, event_type, timestamp)
            elif is_write or event_type in FILE_WRITE_TYPES:
                self.graph_builder.add_edge(proc_node, file_node, event_type, timestamp)
            elif event_type in FILE_CTRL_TYPES:
                self.graph_builder.add_edge(proc_node, file_node, event_type, timestamp)
            else:
                print(f"Unexpected file event type: {event_type}")
                self.graph_builder.add_edge(proc_node, file_node, event_type, timestamp)
    
    def _handle_network_operations(self, log_entry: dict, proc_node: str, event_type: str, timestamp: float, malicious: bool):
        """处理网络操作"""
        socket_node = self.graph_builder.add_socket_node(
            log_entry["fd.sip"], log_entry["fd.sport"], 
            log_entry["fd.cip"], log_entry["fd.cport"], malicious
        )
        if socket_node is None:
            return
        # 优化：直接检查I/O标志
        is_read = log_entry.get('evt.is_io_read', False)
        is_write = log_entry.get('evt.is_io_write', False)

        if is_read or event_type in NET_READ_TYPES:
            self.graph_builder.add_edge(socket_node, proc_node, event_type, timestamp)
        elif is_write or event_type in NET_WRITE_TYPES:
            self.graph_builder.add_edge(proc_node, socket_node, event_type, timestamp)
        elif event_type in NET_CTRL_TYPES:
            self.graph_builder.add_edge(proc_node, socket_node, event_type, timestamp)
        else:
            print(f"Unprocessed net event type: {event_type}")
            self.graph_builder.add_edge(proc_node, socket_node, event_type, timestamp)
    
    def _handle_process_operations(self, log_entry: dict, proc_node: str, event_type: str, timestamp: float, ret: int):
        """处理进程操作"""
        if event_type in ('fork', 'vfork', 'clone', 'clone3'):
            if ret > 0:
                # 父进程：记录fork关系，等第二次扫描时处理
                self.fork_relations[str(ret)] = (proc_node, event_type, timestamp)
    
    def parse_file(self, file_path: str, simplify_graph: bool = True):
        """Parse a single sysdig log file"""
        self.graph_builder.clear()
        self.fork_relations = {}
        
        print(f"Parsing sysdig log: {file_path}")
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                line_count = 0
                
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    try:
                        log_entry = json.loads(line)
                        self.parse_log_entry(log_entry)
                        line_count += 1
                        
                        if line_count % 10000 == 0:
                            print(f"Processed {line_count} log entries...")
                            
                    except json.JSONDecodeError as e:
                        print(f"Warning: Invalid JSON on line {line_count + 1}: {e}")
                        continue
                
                # 第二次扫描：处理fork关系
                self._process_fork_relations()

                # 图简化（可选）
                if simplify_graph:
                    print("正在进行图简化...")
                    simplify_stats = self.graph_builder.simplify_graph()
                    print(f"简化统计: {simplify_stats}")
                
                print(f"Parsing completed. Processed {line_count} log entries.")
                stats = self.graph_builder.get_statistics()
                print(f"Graph statistics: {stats}")
                
        except FileNotFoundError:
            print(f"Error: File not found: {file_path}")
            raise
        except Exception as e:
            print(f"Error parsing file {file_path}: {e}")
            raise
    
    def _process_fork_relations(self):
        """第二次扫描：根据收集的fork关系添加连接"""
        matched_count = 0
        
        # 遍历所有进程节点，查找匹配的fork关系
        for node_id, node_data in self.graph_builder.graph.nodes(data=True):
            if node_data.get('type') == 'process':
                proc_vpid = node_data.get('vpid')  # 使用vpid进行匹配
                
                # 检查是否有对应的fork关系
                if proc_vpid in self.fork_relations:
                    parent_node, event_type, timestamp = self.fork_relations[proc_vpid]
                    
                    # 添加父进程到子进程的连接
                    self.graph_builder.add_edge(parent_node, node_id, event_type, timestamp)
                    matched_count += 1
                    
                    # 清理已处理的关系
                    del self.fork_relations[proc_vpid]
        
        # 剩余的fork_relations中的可能是线程创建或者找不到对应进程
        unmatched_count = len(self.fork_relations)
        
        print(f"Fork关系处理完成: 匹配={matched_count}, 未匹配={unmatched_count}")
        
        # 清理剩余的记录
        self.fork_relations.clear()
    
    def parse_directory(self, dir_path: str, file_pattern: str = "*.log") -> Dict[str, GraphBuilder]:
        """Parse all matching files in a directory and return separate graphs"""
        import glob
        
        log_files = glob.glob(os.path.join(dir_path, file_pattern))
        graphs = {}
        
        for log_file in log_files:
            file_name = os.path.basename(log_file)
            print(f"\n--- Processing {file_name} ---")
            
            # Create new parser for each file
            parser = SysdigParser()
            parser.parse_file(log_file)
            
            graphs[file_name] = parser.graph_builder
        
        return graphs
    
    def get_graph(self) -> nx.MultiDiGraph:
        """Get the built graph"""
        return self.graph_builder.graph
    
    def save_graph(self, output_path: str, format: str = 'pickle'):
        """Save the graph to file in specified format"""
        if format.lower() == 'pickle':
            self.graph_builder.save_pickle(output_path)
        elif format.lower() == 'jsonl':
            self.graph_builder.save_jsonl(output_path)
        elif format.lower() == 'both':
            # Save both formats
            pickle_path = output_path.replace('.jsonl', '.pkl')
            jsonl_path = output_path.replace('.pkl', '.jsonl')
            self.graph_builder.save_pickle(pickle_path)
            self.graph_builder.save_jsonl(jsonl_path)
        else:
            raise ValueError(f"Unsupported format: {format}. Use 'pickle', 'jsonl', or 'both'")
    
    def get_statistics(self) -> Dict:
        """Get graph statistics"""
        return self.graph_builder.get_statistics()
