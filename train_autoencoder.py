import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset, random_split
from scapy.all import rdpcap
import pandas as pd
import tenseal as ts

print("Privacy Preserving IDS Starting")
# replace with your filename
pcap_path = "iit_delhi_packet_sniff.pcap"
packets = rdpcap(pcap_path)
print(f"Loaded {len(packets)} packets")

records = []
packet_number = 0
for pkt in packets:
    packet_number += 1
    rec = {
        "time": int(pkt.time.to_integral_exact()), "length": len(pkt), "protocol": 0, "src_port": None,
        "dst_port": None, "ttl": 0,
        "tcp_flags": 0}

    # IP layer
    if pkt.haslayer("IP"):
        ip = pkt["IP"]
        rec["protocol"] = ip.proto
        rec["ttl"] = ip.ttl
    # TCP
    if pkt.haslayer("TCP"):
        tcp = pkt["TCP"]
        rec["src_port"] = tcp.sport
        rec["dst_port"] = tcp.dport
        rec["tcp_flags"] = tcp.flags.value  # numeric representation
    # UDP
    elif pkt.haslayer("UDP"):
        udp = pkt["UDP"]
        rec["src_port"] = udp.sport
        rec["dst_port"] = udp.dport

    records.append(rec)

df = pd.DataFrame.from_records(records)
print(df.head())

# 1.1. Extract feature matrix (N×F) as a PyTorch tensor
features = ["length", "protocol", "ttl", "src_port", "dst_port", "tcp_flags", "iat", "flag_count"] + \
           [c for c in df if c.startswith("proto_")]
X = torch.tensor(df[features].values, dtype=torch.float32)

# 1.2. Split into train/validation (e.g., 80/20)
dataset = TensorDataset(X, X)  # target = input (autoencoder)
train_size = int(0.8 * len(dataset))
val_size = len(dataset) - train_size
train_ds, val_ds = random_split(dataset, [train_size, val_size], generator=torch.Generator().manual_seed(42))

train_loader = DataLoader(train_ds, batch_size=32, shuffle=True)
val_loader = DataLoader(val_ds, batch_size=32)


class Autoencoder(nn.Module):
    def __init__(self, n_features, latent_dim=4):
        super().__init__()
        # Encoder
        self.encoder = nn.Sequential(
            nn.Linear(n_features, 16),
            nn.ReLU(),
            nn.Linear(16, latent_dim),
            nn.ReLU(),
        )
        # Decoder
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 16),
            nn.ReLU(),
            nn.Linear(16, n_features),
            # no activation (we’ll use MSE loss)
        )

    def forward(self, x):
        z = self.encoder(x)
        return self.decoder(z)


n_features = len(features)
model = Autoencoder(n_features=n_features, latent_dim=4)

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
model.to(device)

optimizer = torch.optim.Adam(model.parameters(), lr=1e-3)
criterion = nn.MSELoss()

n_epochs = 50
best_val_loss = float("inf")

for epoch in range(1, n_epochs + 1):
    # Training
    model.train()
    train_loss = 0
    for xb, _ in train_loader:
        xb = xb.to(device)
        recon = model(xb)
        loss = criterion(recon, xb)
        optimizer.zero_grad()
        loss.backward()
        optimizer.step()
        train_loss += loss.item() * xb.size(0)
    train_loss /= train_size

    # Validation
    model.eval()
    val_loss = 0
    with torch.no_grad():
        for xb, _ in val_loader:
            xb = xb.to(device)
            recon = model(xb)
            val_loss += criterion(recon, xb).item() * xb.size(0)
    val_loss /= val_size

    if val_loss < best_val_loss:
        best_val_loss = val_loss
        torch.save(model.state_dict(), "ae_best.pt")

    if epoch % 10 == 0 or epoch == 1:
        print(f"Epoch {epoch:3d} | Train MSE: {train_loss:.6f} | Val MSE: {val_loss:.6f}")

# 4.1. Load best model
model.load_state_dict(torch.load("ae_best.pt"))
model.eval()

# 4.2. Compute per-sample MSE on train set
errors = []
with torch.no_grad():
    for xb, _ in DataLoader(train_ds, batch_size=64):
        xb = xb.to(device)
        recon = model(xb)
        # MSE per sample
        mse = ((recon - xb) ** 2).mean(dim=1)
        errors.append(mse.cpu())
errors = torch.cat(errors)

# 4.3. Choose threshold (e.g. mean + 3·std)
mean_err = errors.mean().item()
std_err = errors.std().item()
threshold = mean_err + 3 * std_err
print(f"Anomaly threshold set to {threshold:.6f} (mean={mean_err:.6f}, std={std_err:.6f})")


