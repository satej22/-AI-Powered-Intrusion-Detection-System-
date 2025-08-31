from pdb import run

from Kitsune import Kitsune
import numpy as np
import time
from scipy.stats import norm
import numpy as np
import time
from scapy.all import sniff, wrpcap
from scapy.layers.dns import DNS
from scapy.all import rdpcap

start_time = time.time()


def total_packets_in_pcap(pcap_file):
    packets = rdpcap(pcap_file)
    total_packets = len(packets)
    return total_packets


def run_pcap(path, FMgrace=5000, ADgrace=50000):
    start_time = time.time()

    packet_limit = np.inf

    total_number_of_packets = total_packets_in_pcap(path)

    if FMgrace < 0 or ADgrace < 0:
        FMgrace = int(total_number_of_packets * 0.2)
        ADgrace = int(total_number_of_packets * 0.75)

    maxAE = 10

    # Build Kitsune
    K = Kitsune(path, packet_limit, maxAE, FMgrace, ADgrace)

    print("Running Kitsune:")
    RMSEs = []
    i = 0
    start = time.time()

    counter = 0
    while True or counter < total_number_of_packets:
        i += 1
        rmse = K.proc_next_packet()
        if rmse == -1:
            break
        if i % 1000 == 0:
            print(f"({time.time() - start_time} sec) ({i}/{total_number_of_packets}) : ", rmse)
        RMSEs.append(rmse)
        counter += 1


    # Here we demonstrate how one can fit the RMSE scores to a log-normal distribution (useful for finding/setting a cutoff threshold \phi)

    benignSample = np.log(RMSEs[FMgrace + ADgrace + 1:100000])
    logProbs = norm.logsf(np.log(RMSEs), np.mean(benignSample), np.std(benignSample))

    # plot the RMSE anomaly scores
    print("Plotting results")
    from matplotlib import pyplot as plt

    plt.figure(figsize=(10, 5))
    plt.scatter(range(FMgrace + ADgrace + 1, len(RMSEs)), RMSEs[FMgrace + ADgrace + 1:], s=0.1,
                      c=logProbs[FMgrace + ADgrace + 1:], cmap='RdYlGn')

    plt.yscale("log")
    plt.title("Anomaly Scores from Kitsune's Execution Phase")
    plt.ylabel("RMSE (log scaled)")
    plt.xlabel("Time elapsed [min]")
    figbar = plt.colorbar()
    figbar.ax.set_ylabel('Log Probability\n ', rotation=270)
    plt.show()

    print("Time Elapsed", f"({time.time() - start_time} sec)")


def run_online():

    captured_packets = []
    num_packets = 50000

    def packet_handler(packet):
        captured_packets.append(packet)
        print(f"{time.time() - start_time} sec : Captured packet {len(captured_packets)}")

        # Signatures can go here



        if packet.haslayer(DNS):
            dns_layer = packet[DNS]
            if dns_layer.qr == 0:
                print("ALERT: DNS Query Detected")




    print(f"Starting packet capture for {num_packets} packets...")
    sniff(prn=packet_handler, count=num_packets)

    current_time = time.time()

    pcap_file = f"captured_packets_{current_time}.pcap"
    wrpcap(pcap_file, captured_packets)
    print(f"Saved {len(captured_packets)} packets to {pcap_file}")

    run_pcap(pcap_file, int(num_packets*0.2), int(num_packets*0.75))




inp1 = str(input("Where is the input [online][pcap][example]: "))

if inp1 == "example":
    run_pcap("mirai.pcap")

if inp1 == "pcap":
    path_for_pcap = str(input("Path for pcap: "))

    run_pcap(path_for_pcap, -1, -1)

if inp1 == "online":
    run_online()
