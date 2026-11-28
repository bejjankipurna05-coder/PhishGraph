"""Graph Neural Networks written in plain PyTorch (no PyTorch Geometric needed).

Why plain PyTorch? PyTorch Geometric is often hard to install on Windows. Our graphs are small
(tens or hundreds of nodes), so simple message passing with index_add_ is fast enough and easy to read.

A graph is passed around as a dictionary-like object (see GraphBatch):
    x           : [num_nodes, num_features]   node features
    edge_index  : [2, num_edges]              row 0 = source node, row 1 = target node
    batch       : [num_nodes]                 which graph each node belongs to
    num_graphs  : int

All three models do GRAPH CLASSIFICATION: nodes exchange messages for a few layers, then a
"readout" (mean + max over all nodes) gives one vector per graph, and a linear layer gives a risk logit.
"""
from dataclasses import dataclass

import torch
import torch.nn as nn
import torch.nn.functional as F


@dataclass
class GraphBatch:
    x: torch.Tensor
    edge_index: torch.Tensor
    batch: torch.Tensor
    num_graphs: int


def collate(graphs):
    """Merge several small graphs into one big disconnected graph (standard mini-batch trick).

    Each item in `graphs` is a tuple (x, edge_index) of tensors.
    """
    xs, eis, batch, offset = [], [], [], 0
    for gi, (x, ei) in enumerate(graphs):
        xs.append(x)
        eis.append(ei + offset)
        batch.append(torch.full((x.shape[0],), gi, dtype=torch.long))
        offset += x.shape[0]
    return GraphBatch(torch.cat(xs, 0), torch.cat(eis, 1), torch.cat(batch, 0), len(graphs))


def _add_self_loops(edge_index, n):
    loops = torch.arange(n, dtype=torch.long).unsqueeze(0).repeat(2, 1)
    return torch.cat([edge_index, loops], dim=1)


def _make_undirected(edge_index):
    return torch.cat([edge_index, edge_index.flip(0)], dim=1)


class GCNLayer(nn.Module):
    """Graph Convolution (Kipf & Welling): average neighbours with degree normalisation."""

    def __init__(self, d_in, d_out):
        super().__init__()
        self.lin = nn.Linear(d_in, d_out)

    def forward(self, x, edge_index):
        n = x.shape[0]
        ei = _add_self_loops(_make_undirected(edge_index), n)
        src, dst = ei
        deg = torch.zeros(n).index_add_(0, dst, torch.ones(dst.shape[0]))
        norm = (deg[src] * deg[dst]).clamp(min=1).pow(-0.5)
        h = self.lin(x)
        out = torch.zeros_like(h).index_add_(0, dst, h[src] * norm.unsqueeze(1))
        return out


class SAGELayer(nn.Module):
    """GraphSAGE (mean aggregator): combine a node's own vector with the mean of its neighbours."""

    def __init__(self, d_in, d_out):
        super().__init__()
        self.lin_self = nn.Linear(d_in, d_out)
        self.lin_neigh = nn.Linear(d_in, d_out)

    def forward(self, x, edge_index):
        n = x.shape[0]
        src, dst = _make_undirected(edge_index)
        deg = torch.zeros(n).index_add_(0, dst, torch.ones(dst.shape[0])).clamp(min=1)
        mean = torch.zeros_like(x).index_add_(0, dst, x[src]) / deg.unsqueeze(1)
        return self.lin_self(x) + self.lin_neigh(mean)


class GATLayer(nn.Module):
    """Graph Attention (Velickovic et al.): neighbours get learned importance weights (attention)."""

    def __init__(self, d_in, d_out, heads=2):
        super().__init__()
        assert d_out % heads == 0
        self.heads, self.d_head = heads, d_out // heads
        self.lin = nn.Linear(d_in, d_out, bias=False)
        self.att_src = nn.Parameter(torch.randn(heads, self.d_head) * 0.1)
        self.att_dst = nn.Parameter(torch.randn(heads, self.d_head) * 0.1)
        self.last_attention = None  # saved for explanations

    def forward(self, x, edge_index):
        n = x.shape[0]
        ei = _add_self_loops(_make_undirected(edge_index), n)
        src, dst = ei
        h = self.lin(x).view(n, self.heads, self.d_head)
        a_src = (h * self.att_src).sum(-1)  # [n, heads]
        a_dst = (h * self.att_dst).sum(-1)
        e = F.leaky_relu(a_src[src] + a_dst[dst], 0.2)  # [edges, heads]
        # softmax over the incoming edges of every target node
        e_max = torch.full((n, self.heads), -1e9).scatter_reduce(
            0, dst.unsqueeze(1).expand(-1, self.heads), e, reduce="amax", include_self=True)
        w = torch.exp(e - e_max[dst])
        denom = torch.zeros(n, self.heads).index_add_(0, dst, w)
        alpha = w / denom[dst].clamp(min=1e-9)
        self.last_attention = (ei.detach(), alpha.detach().mean(1))
        out = torch.zeros(n, self.heads, self.d_head).index_add_(0, dst, h[src] * alpha.unsqueeze(-1))
        return out.reshape(n, -1)


LAYERS = {"gcn": GCNLayer, "graphsage": SAGELayer, "gat": GATLayer}


class GraphClassifier(nn.Module):
    """Stack of GNN layers + readout + classifier."""

    def __init__(self, kind, d_in, d_hidden=32, n_layers=2, dropout=0.2):
        super().__init__()
        kind = kind.lower()
        if kind not in LAYERS:
            raise ValueError(f"kind must be one of {list(LAYERS)}")
        self.kind = kind
        dims = [d_in] + [d_hidden] * n_layers
        self.layers = nn.ModuleList([LAYERS[kind](dims[i], dims[i + 1]) for i in range(n_layers)])
        self.dropout = dropout
        self.head = nn.Sequential(nn.Linear(2 * d_hidden, d_hidden), nn.ReLU(), nn.Dropout(dropout),
                                  nn.Linear(d_hidden, 1))

    def node_embeddings(self, g: GraphBatch):
        h = g.x
        for layer in self.layers:
            h = F.relu(layer(h, g.edge_index))
            h = F.dropout(h, self.dropout, self.training)
        return h

    def forward(self, g: GraphBatch):
        h = self.node_embeddings(g)
        mean = torch.zeros(g.num_graphs, h.shape[1]).index_add_(0, g.batch, h)
        counts = torch.zeros(g.num_graphs).index_add_(0, g.batch, torch.ones(h.shape[0])).clamp(min=1)
        mean = mean / counts.unsqueeze(1)
        mx = torch.full((g.num_graphs, h.shape[1]), -1e9).scatter_reduce(
            0, g.batch.unsqueeze(1).expand(-1, h.shape[1]), h, reduce="amax", include_self=True)
        return self.head(torch.cat([mean, mx], dim=1)).squeeze(-1)  # one logit per graph

    @torch.no_grad()
    def predict_proba(self, graphs):
        self.eval()
        return torch.sigmoid(self(collate(graphs))).tolist()
