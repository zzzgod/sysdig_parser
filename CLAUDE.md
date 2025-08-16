# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

This repository contains a Sysdig audit log parser and provenance graph builder for security analysis and anomaly detection. The system parses JSON-formatted sysdig logs to build provenance graphs representing system behavior, with specific focus on process relationships, file operations, and network activities.

## Core Architecture

### Main Components

- **`sysdig_parser.py`**: Core parser that processes JSON audit logs into structured events
- **`graph_builder.py`**: Graph construction engine using NetworkX MultiDiGraph
- **`graph_encoder.py`**: Converts graphs to DGL format with BERT embeddings for ML analysis
- **`main.py`**: Example usage demonstrating the parsing workflow

### Data Flow

1. **Log Parsing**: Sysdig JSON logs → structured events (file/network/process operations)
2. **Graph Building**: Events → NetworkX MultiDiGraph with nodes (processes/files/sockets) and edges (system calls)
3. **Relationship Processing**: Two-pass scanning to handle vfork parent-child process relationships
4. **Graph Simplification**: Optional edge merging to reduce graph complexity
5. **ML Encoding**: NetworkX → DGL format with BERT embeddings for downstream analysis

### Key Design Patterns

- **Performance Optimization**: Edge counter caching prevents O(E²) complexity in graph building
- **Two-Pass Processing**: First pass collects fork relations, second pass establishes parent-child connections using vpid matching
- **Multi-format Output**: Supports both NetworkX pickle and JSONL formats
- **Defensive Architecture**: Extensive error handling and progress reporting for large log files

## Development Environment

### Python Environment
- Uses conda environment with DGL: `/opt/miniconda3/envs/dgl/bin/python`
- Debug configuration available in `.vscode/launch.json`

### Key Dependencies
- `networkx` for graph representation
- `dgl` for deep learning graph format
- `sentence-transformers` for BERT embeddings
- `torch` for tensor operations

## Common Commands

### Parse Sysdig Logs
```bash
python main.py
```
Default parses CVE-2017-12629-RCE dataset and outputs `graph.jsonl`

### Generate DGL-encoded Graph
```bash
python graph_encoder.py --input graph.jsonl --output encoded_graph.pkl --batch-size 16
```

### Debug Mode
Use VSCode debug configurations:
- "Sysdig Parser - Main": Debug main parsing workflow
- "Graph Encoder": Debug graph encoding with custom arguments

## Data Formats

### Input: Sysdig JSON Logs
Each line contains structured audit log entry with fields:
- `evt.category`: "file", "net", "process" 
- `evt.type`: specific syscall name
- `proc.name`, `proc.pid`, `proc.vpid`: process information
- `malicious`: boolean flag for ground truth labels

### Output Formats
- **JSONL**: Human-readable graph serialization with metadata
- **NetworkX Pickle**: Full graph structure preservation
- **DGL Pickle**: ML-ready format with BERT embeddings

## Performance Considerations

### Critical Optimizations
- **Edge Counter Caching**: `graph_builder.py:98-102` prevents expensive edge enumeration
- **Node Existence Caching**: `_node_cache` avoids redundant node creation checks
- **Text Deduplication**: Before BERT encoding to reduce computation

### Processing Scale
- Handles 100k+ log entries efficiently (~89k entries/sec after optimization)
- Progress reporting every 10k entries for large files

## Fork Relationship Handling

The parser implements special logic for process creation relationships:
- Fork-family syscalls (fork, vfork, clone, clone3) with return value > 0 indicate parent process
- Child processes are matched using `vpid` rather than `pid`
- Two-pass scanning handles cases where child process events appear before parent vfork events

## Graph Types and Structure

### Node Types
- **Process**: `process#{name}#{pid}` with attributes: name, pid, vpid, malicious
- **File**: `file#{path}` with attributes: path, malicious  
- **Socket**: `socket#{local_ip}:{local_port}-{remote_ip}:{remote_port}` with connection details

### Edge Types
- File operations: read/write/control syscalls with directional semantics
- Network operations: socket read/write/control with I/O direction flags
- Process operations: parent→child relationships from fork-family syscalls

### Graph Simplification
Optional merging of identical edges (same endpoints and event type) with count aggregation and timestamp ranges.