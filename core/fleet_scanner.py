# core/fleet_scanner.py

import socket
import concurrent.futures
import ipaddress
import subprocess
import json
import sys

def probe_host(ip_str, timeout=0.8):
    """Probes a single IP address for active Windows ports (SMB 445, RDP 3389, WinRM 5985, RPC 135)."""
    target_ports = [
        (445, "SMB / File Sharing"),
        (3389, "Remote Desktop (RDP)"),
        (135, "MSRPC Endpoint Mapper"),
        (5985, "WinRM HTTP"),
        (80, "HTTP Web Service")
    ]
    
    open_ports = []
    is_live = False
    
    # Try resolving hostname
    hostname = "Unknown Host"
    try:
        hostname = socket.gethostbyaddr(ip_str)[0]
    except Exception:
        pass
        
    for port, service_name in target_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip_str, port))
        sock.close()
        
        if result == 0:
            is_live = True
            open_ports.append({"port": port, "service": service_name})

    if not is_live:
        return None

    # Determine risk level based on exposed ports
    risk_level = "Low"
    port_nums = [p["port"] for p in open_ports]
    if 445 in port_nums or 3389 in port_nums:
        risk_level = "Medium"
    if 445 in port_nums and 135 in port_nums and 3389 in port_nums:
        risk_level = "High"

    return {
        "ip": ip_str,
        "hostname": hostname,
        "status": "Online",
        "open_ports": open_ports,
        "risk_level": risk_level,
        "inferred_os": "Microsoft Windows Host" if (445 in port_nums or 135 in port_nums or 3389 in port_nums) else "Generic Network Host"
    }

def scan_fleet_subnet(subnet_cidr="127.0.0.1/32", max_threads=25):
    """Scans an IP subnet range for live endpoints and aggregates fleet security posture."""
    try:
        net = ipaddress.ip_network(subnet_cidr, strict=False)
        ip_list = [str(ip) for ip in net.hosts()]
        # Limit subnet scan to 256 hosts max for safety
        if len(ip_list) > 256:
            ip_list = ip_list[:256]
        elif len(ip_list) == 0: # single IP /32
            ip_list = [str(net.network_address)]
    except Exception as e:
        # Fallback to localhost if invalid subnet
        ip_list = ["127.0.0.1"]

    live_nodes = []
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_ip = {executor.submit(probe_host, ip): ip for ip in ip_list}
        for future in concurrent.futures.as_completed(future_to_ip):
            res = future.result()
            if res:
                live_nodes.append(res)

    # Sort by IP
    live_nodes.sort(key=lambda x: [int(p) for p in x["ip"].split(".")])

    total_scanned = len(ip_list)
    total_live = len(live_nodes)
    high_risk_nodes = sum(1 for n in live_nodes if n["risk_level"] == "High")
    
    fleet_health = "Excellent"
    if high_risk_nodes > 0:
        fleet_health = "Action Required"
    elif any(n["risk_level"] == "Medium" for n in live_nodes):
        fleet_health = "Moderate"

    return {
        "subnet": subnet_cidr,
        "total_hosts_evaluated": total_scanned,
        "live_hosts_discovered": total_live,
        "fleet_health_status": fleet_health,
        "nodes": live_nodes
    }
