"""Feature 3 (new): edge-type-aware (relational) Graph Neural Network, in plain PyTorch.

The original GCN / GraphSAGE / GAT layers (core/gnn_models.py) treat every edge the same.
Here every edge TYPE (spawned, queried, created, ...) has its OWN weight matrix, so 'process spawned process'
and 'process queried domain' are learned as different kinds of message (R-GCN idea, Schlichtkrull et al., 2018).

    h_i' = ReLU( W_self h_i + sum over relations r of  (1 / |N_i^r|) * sum_{j in N_i^r} W_r h_j )

Each edge type is used in both directions (forward and inverse), so information flows both ways but the model
still knows the direction. The existing models and files are not modified.
"""
import torch
import torch.nn as nn
import torch.nn.functional as F

from core.gnn_models import GraphBatch, collate  # noqa: F401  (collate is reused as is)

EDGE_TYPES = ["spawned", "connected_to", "resolved_to", "queried", "created", "loaded", "modified",
              "opened", "contains", "called", "occurred_before"]
NUM_RELATIONS = 2 * len(EDGE_TYPES)   # forward + inverse


def graph_to_relational_tensors(G):
    """Return (x, edge_index, edge_type, node_keys). x and edge_index are identical to graph_to_tensors."""
    from core.graph_builder import graph_to_tensors
    x, _, keys = graph_to_tensors(G)
    index = {k: i for i, k in enumerate(keys)}
    src, dst, et = [], [], []
    for a, b, d in G.edges(data=True):
        src.append(index[a]); dst.append(index[b]); et.append(EDGE_TYPES.index(d["etype"]))
    if not src:
        return x, torch.zeros(2, 0, dtype=torch.long), torch.zeros(0, dtype=torch.long), keys
    return x, torch.tensor([src, dst], dtype=torch.long), torch.tensor(et, dtype=torch.long), keys


def collate_relational(graphs):
    """graphs: list of (x, edge_index, edge_type). Returns (GraphBatch, edge_type)."""
    g = collate([(x, ei) for x, ei, _ in graphs])
    return g, torch.cat([et for _, _, et in graphs], 0)


class RGCNLayer(nn.Module):
    def __init__(self, d_in, d_out):
        super().__init__()
        self.self_lin = nn.Linear(d_in, d_out)
        self.rel = nn.ModuleList([nn.Linear(d_in, d_out, bias=False) for _ in range(NUM_RELATIONS)])

    def forward(self, x, edge_index, edge_type):
        n = x.shape[0]
        out = self.self_lin(x)
        src, dst = edge_index
        for r in range(NUM_RELATIONS):
            fwd = r < len(EDGE_TYPES)
            mask = edge_type == (r if fwd else r - len(EDGE_TYPES))
            if not mask.any():
                continue
            s, d = (src[mask], dst[mask]) if fwd else (dst[mask], src[mask])   # inverse relation swaps direction
            deg = torch.zeros(n).index_add_(0, d, torch.ones(d.shape[0])).clamp(min=1)
            agg = torch.zeros(n, x.shape[1]).index_add_(0, d, x[s]) / deg.unsqueeze(1)
            out = out + self.rel[r](agg)
        return out


class RelationalGraphClassifier(nn.Module):
    """Stack of R-GCN layers + mean/max readout + classifier (same readout and head as GraphClassifier)."""

    def __init__(self, d_in, d_hidden=32, n_layers=2, dropout=0.2):
        super().__init__()
        dims = [d_in] + [d_hidden] * n_layers
        self.layers = nn.ModuleList([RGCNLayer(dims[i], dims[i + 1]) for i in range(n_layers)])
        self.dropout = dropout
        self.head = nn.Sequential(nn.Linear(2 * d_hidden, d_hidden), nn.ReLU(), nn.Dropout(dropout),
                                  nn.Linear(d_hidden, 1))

    def forward(self, g: GraphBatch, edge_type):
        h = g.x
        for layer in self.layers:
            h = F.dropout(F.relu(layer(h, g.edge_index, edge_type)), self.dropout, self.training)
        mean = torch.zeros(g.num_graphs, h.shape[1]).index_add_(0, g.batch, h)
        counts = torch.zeros(g.num_graphs).index_add_(0, g.batch, torch.ones(h.shape[0])).clamp(min=1)
        mx = torch.full((g.num_graphs, h.shape[1]), -1e9).scatter_reduce(
            0, g.batch.unsqueeze(1).expand(-1, h.shape[1]), h, reduce="amax", include_self=True)
        return self.head(torch.cat([mean / counts.unsqueeze(1), mx], dim=1)).squeeze(-1)

    @torch.no_grad()
    def predict_proba(self, graphs):
        self.eval()
        g, et = collate_relational(graphs)
        return torch.sigmoid(self(g, et)).tolist()
