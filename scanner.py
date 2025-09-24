import scapy.all as scapy
import socket
import logging
import threading
from colorama import Fore, Style

# configure logging
logging.basicConfig(level=logging.INFO, format="%(message)s")

# suppress scapy verbosity
scapy.conf.verb = 0

# known vulnerable services
vulnerable_services = {
    "OpenSSH": "Possible OpenSSH vulnerabilities. Update required.",
    "Apache": "Apache version may have known exploits.",
    "Microsoft-IIS": "IIS vulnerabilities detected. Patch recommended.",
    "vsFTPd": "vsFTPd might be outdated. Check for backdoor vulnerabilities."
}

'''arp scanning on the given ip range'''

def scan(ip):
    arp_request = scapy.ARP(pdst=ip) # creates arp packet
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") # create ethernet frame
    arp_request_broadcast = broadcast / arp_request # combines both into single packet
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]
    # send & receive packet at lyr 2 (ethernet lyr) + [0] gives only answrd

    results = []
    for element in answered_list:
        results.append({"ip": element[1].psrc, "mac": element[1].hwsrc})
    return results
    # loops for ip and mac addr from received packet

'''list of ports on given ip address'''

def port_scan(ip, ports):
    open_ports = []
    for port in ports:
        syn_packet = scapy.IP(dst=ip) / scapy.TCP(dport=port, flags="S") # comb. IP TCP packet
        response = scapy.sr1(syn_packet, timeout=1, verbose=False)
        # sends packet & waits for single response
        if response and response.haslayer(scapy.TCP):
            if response[scapy.TCP].flags == 0x12:  # syn-ack (open) = 18
                open_ports.append(port)
                scapy.send(scapy.IP(dst=ip) / scapy.TCP(dport=port, flags="R"), verbose=False)
                # reset connection instead of syn-ack
    return open_ports


'''grab banner of service running on port'''

def banner_grab(ip, port):
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((ip, port))
        banner = s.recv(1024).decode().strip()
        return banner
    except Exception as e:
        return None
    finally:
        if 's' in locals():
            s.close()
    # close socket & free rsrc

'''check banners against a database of vulnerable services'''

def check_vulns(banners):
    vulns = {}
    for port, banner in banners.items():
        for service, vuln in vulnerable_services.items():
            if service in banner:
                vulns[port] = vuln
    return vulns


def display_results(results):
    print(Fore.GREEN + "\nIP Address\t\tMAC Address" + Style.RESET_ALL)
    print(Fore.YELLOW + "-" * 40 + Style.RESET_ALL)
    for result in results:
        print(f"{result['ip']}\t\t{result['mac']}")


def display_port_scan_results(results, ip):
    """Displays open ports on an IP."""
    if results:
        logging.info(Fore.CYAN + f"Open ports on {ip}: {', '.join(map(str, results))}" + Style.RESET_ALL)
    else:
        logging.info(Fore.RED + f"No open ports found on {ip}." + Style.RESET_ALL)


def display_banner_results(ip, banners):
    for port, banner in banners.items():
        logging.info(Fore.YELLOW + f"Port {port} on {ip} - Banner: {banner}" + Style.RESET_ALL)


def display_vulns(vulnerabilities, ip):
    if vulnerabilities:
        print(Fore.RED + f"\nVulnerabilities found on {ip}:" + Style.RESET_ALL)
        for port, vuln in vulnerabilities.items():
            print(f"Port {port}: {vuln}")
    else:
        print(Fore.GREEN + f"No known vulnerabilities found on {ip}." + Style.RESET_ALL)


def scan_host(ip):
    """Full scan workflow for a single IP."""
    logging.info(Fore.BLUE + f"\nScanning {ip}..." + Style.RESET_ALL)
    ports = [21, 22, 80, 443, 8080]  # Extend this list as needed
    open_ports = port_scan(ip, ports)
    display_port_scan_results(open_ports, ip)

    banners = {}
    for port in open_ports:
        banner = banner_grab(ip, port)
        if banner:
            banners[port] = banner
    display_banner_results(ip, banners)

    vulnerabilities = check_vulns(banners)
    display_vulns(vulnerabilities, ip)


def main():
    target_ip = "x.x.x.x" # replace for ea. target
    logging.info(Fore.MAGENTA + f"Scanning network: {target_ip}" + Style.RESET_ALL)

    scan_results = scan(target_ip)
    display_results(scan_results)

    # multi-threaded port scanning for efficiency
    threads = []
    for result in scan_results:
        ip = result["ip"]
        thread = threading.Thread(target=scan_host, args=(ip,)) #pass ip to host
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
