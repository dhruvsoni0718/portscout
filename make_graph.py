"""Plot benchmark results (numbers measured with benchmark.py)."""
import matplotlib
matplotlib.use("Agg")  # save to file, no window needed
import matplotlib.pyplot as plt

# Firewalled host (172.24.80.1), ports 1-1024
labels = ["portscout\n10 threads", "portscout\n100 threads", "portscout\n500 threads",
          "nmap -T3", "nmap -T4"]
times = [51.67, 5.55, 1.56, 6.48, 4.56]
colors = ["#4c78a8"] * 3 + ["#e45756"] * 2

fig, ax = plt.subplots(figsize=(8, 4.5))
bars = ax.bar(labels, times, color=colors)
ax.bar_label(bars, fmt="%.2fs")
ax.set_ylabel("Scan time (seconds)")
ax.set_title("1024-port scan of a firewalled host: portscout vs Nmap")
plt.tight_layout()
plt.savefig("docs/benchmark_firewalled.png", dpi=150)

# Localhost (127.0.0.1), ports 1-9000
labels = ["portscout\n10 threads", "portscout\n100 threads", "portscout\n500 threads",
          "nmap -T3", "nmap -T4"]
times = [2.41, 2.69, 2.84, 0.16, 0.12]

fig, ax = plt.subplots(figsize=(8, 4.5))
bars = ax.bar(labels, times, color=colors)
ax.bar_label(bars, fmt="%.2fs")
ax.set_ylabel("Scan time (seconds)")
ax.set_title("9000-port scan of localhost: portscout vs Nmap")
plt.tight_layout()
plt.savefig("docs/benchmark_localhost.png", dpi=150)
print("saved graphs to docs/")