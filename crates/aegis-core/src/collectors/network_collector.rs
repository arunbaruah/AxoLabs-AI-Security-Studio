use crate::collectors::{compute_asset_id, NormalizedAsset};
use crate::error::AppResult;
use netstat2::{
    get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use sysinfo::{ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListeningSocket {
    pub protocol: String,
    pub bind_address: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub process_name: String,
    pub is_wildcard_bind: bool,
}

/// Checks if an address is bound to all interfaces (`0.0.0.0`, `::`, or `*`).
pub fn is_wildcard_address(addr: &str) -> bool {
    matches!(addr.trim(), "0.0.0.0" | "::" | "[::]" | "*")
}

/// Enumerate listening TCP and bound UDP sockets along with owning process names.
pub fn collect_listening_sockets() -> AppResult<Vec<ListeningSocket>> {
    let mut pid_to_name: HashMap<u32, String> = HashMap::new();
    if let Ok(mut sys) = System::new() {
        sys.refresh_processes(ProcessesToUpdate::All, true);
        for (pid, proc_) in sys.processes() {
            pid_to_name.insert(pid.as_u32(), proc_.name().to_string_lossy().into_owned());
        }
    }

    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let sockets = get_sockets_info(af_flags, proto_flags).unwrap_or_default();

    let mut seen: HashSet<(String, String, u16)> = HashSet::new();
    let mut results = Vec::new();

    for si in sockets {
        let first_pid = si.associated_pids.first().copied();
        let proc_name = first_pid
            .and_then(|p| pid_to_name.get(&p).cloned())
            .unwrap_or_else(|| "unknown".to_string());

        match si.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                if tcp.state != TcpState::Listen {
                    continue;
                }
                let addr = tcp.local_addr.to_string();
                let key = ("TCP".to_string(), addr.clone(), tcp.local_port);
                if seen.insert(key) {
                    results.push(ListeningSocket {
                        protocol: "TCP".to_string(),
                        is_wildcard_bind: is_wildcard_address(&addr),
                        bind_address: addr,
                        port: tcp.local_port,
                        pid: first_pid,
                        process_name: proc_name,
                    });
                }
            }
            ProtocolSocketInfo::Udp(udp) => {
                let addr = udp.local_addr.to_string();
                let key = ("UDP".to_string(), addr.clone(), udp.local_port);
                if seen.insert(key) {
                    results.push(ListeningSocket {
                        protocol: "UDP".to_string(),
                        is_wildcard_bind: is_wildcard_address(&addr),
                        bind_address: addr,
                        port: udp.local_port,
                        pid: first_pid,
                        process_name: proc_name,
                    });
                }
            }
        }
    }

    results.sort_by_key(|s| (s.port, s.protocol.clone(), s.bind_address.clone()));
    Ok(results)
}

pub fn sockets_to_assets(scan_id: &str, sockets: &[ListeningSocket]) -> Vec<NormalizedAsset> {
    sockets
        .iter()
        .map(|s| {
            let location = format!("{}:{}", s.bind_address, s.port);
            let asset_id = compute_asset_id(scan_id, "NETWORK_SOCKET", &s.process_name, &location);
            NormalizedAsset {
                asset_id,
                scan_id: scan_id.to_string(),
                asset_type: "NETWORK_SOCKET".to_string(),
                name: s.process_name.clone(),
                version: None,
                purl: None,
                location: Some(location),
                metadata_json: serde_json::to_string(s).ok(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wildcard_address_detection() {
        assert!(is_wildcard_address("0.0.0.0"));
        assert!(is_wildcard_address("::"));
        assert!(is_wildcard_address("*"));
        assert!(!is_wildcard_address("127.0.0.1"));
        assert!(!is_wildcard_address("::1"));
    }

    #[test]
    fn test_collect_listening_sockets_non_fatal() {
        let sockets = collect_listening_sockets().expect("socket enumeration");
        // Verify deduplication invariant on (protocol, bind_address, port)
        let unique: HashSet<(&str, &str, u16)> = sockets
            .iter()
            .map(|s| (s.protocol.as_str(), s.bind_address.as_str(), s.port))
            .collect();
        assert_eq!(unique.len(), sockets.len());
    }
}
