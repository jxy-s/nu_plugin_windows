use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
    WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

use crate::win_util::from_wide_slice;

struct WinHandle(HANDLE);

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ProtoFilter {
    All,
    Tcp,
    Udp,
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

impl ProtoFilter {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "tcp4" => Ok(Self::Tcp4),
            "tcp6" => Ok(Self::Tcp6),
            "udp4" => Ok(Self::Udp4),
            "udp6" => Ok(Self::Udp6),
            other => Err(format!(
                "invalid --proto '{other}'; expected all, tcp, udp, tcp4, tcp6, udp4, or udp6"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionEntry {
    pub proto: &'static str,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: Option<&'static str>,
    pub pid: u32,
    pub process: String,
}

fn tcp_state_str(state: u32) -> &'static str {
    match state {
        1 => "closed",
        2 => "listen",
        3 => "syn_sent",
        4 => "syn_rcvd",
        5 => "established",
        6 => "fin_wait1",
        7 => "fin_wait2",
        8 => "close_wait",
        9 => "closing",
        10 => "last_ack",
        11 => "time_wait",
        12 => "delete_tcb",
        _ => "unknown",
    }
}

fn proc_name_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let guard = WinHandle(snap);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(guard.0, &mut entry) }.is_err() {
        return map;
    }
    loop {
        map.insert(entry.th32ProcessID, from_wide_slice(&entry.szExeFile));
        if unsafe { Process32NextW(guard.0, &mut entry) }.is_err() {
            break;
        }
    }
    map
}

fn port_from_network(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn fetch_tcp_table(af: u32) -> Result<Vec<u8>, WIN32_ERROR> {
    let mut size = 0u32;
    let first =
        unsafe { GetExtendedTcpTable(None, &mut size, true, af, TCP_TABLE_OWNER_PID_ALL, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return Err(WIN32_ERROR(first));
    }
    let mut buf = vec![0u8; (size as usize).max(64)];
    loop {
        let mut len = buf.len() as u32;
        let res = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut len,
                true,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if res == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((len as usize) + 1024, 0);
            continue;
        }
        if res != ERROR_SUCCESS.0 {
            return Err(WIN32_ERROR(res));
        }
        return Ok(buf);
    }
}

fn fetch_udp_table(af: u32) -> Result<Vec<u8>, WIN32_ERROR> {
    let mut size = 0u32;
    let first = unsafe { GetExtendedUdpTable(None, &mut size, true, af, UDP_TABLE_OWNER_PID, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return Err(WIN32_ERROR(first));
    }
    let mut buf = vec![0u8; (size as usize).max(64)];
    loop {
        let mut len = buf.len() as u32;
        let res = unsafe {
            GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut len,
                true,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if res == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((len as usize) + 1024, 0);
            continue;
        }
        if res != ERROR_SUCCESS.0 {
            return Err(WIN32_ERROR(res));
        }
        return Ok(buf);
    }
}

pub fn list_connections(proto: ProtoFilter) -> Result<Vec<ConnectionEntry>, WIN32_ERROR> {
    let procs = proc_name_map();
    let lookup_proc = |pid: u32| procs.get(&pid).cloned().unwrap_or_default();
    let mut out = Vec::new();

    if matches!(
        proto,
        ProtoFilter::All | ProtoFilter::Tcp | ProtoFilter::Tcp4
    ) {
        let buf = fetch_tcp_table(AF_INET.0 as u32)?;
        let table = unsafe { &*buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
        let rows = unsafe {
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        for r in rows {
            let local_addr = Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).to_string();
            let remote_addr = Ipv4Addr::from(u32::from_be(r.dwRemoteAddr)).to_string();
            let state = tcp_state_str(r.dwState);
            out.push(ConnectionEntry {
                proto: "tcp4",
                local_addr,
                local_port: port_from_network(r.dwLocalPort),
                remote_addr: Some(remote_addr),
                remote_port: Some(port_from_network(r.dwRemotePort)),
                state: Some(state),
                pid: r.dwOwningPid,
                process: lookup_proc(r.dwOwningPid),
            });
        }
    }

    if matches!(
        proto,
        ProtoFilter::All | ProtoFilter::Tcp | ProtoFilter::Tcp6
    ) {
        match fetch_tcp_table(AF_INET6.0 as u32) {
            Ok(buf) => {
                let table = unsafe { &*buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>() };
                let rows = unsafe {
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
                };
                for r in rows {
                    let local_addr = Ipv6Addr::from(r.ucLocalAddr).to_string();
                    let remote_addr = Ipv6Addr::from(r.ucRemoteAddr).to_string();
                    let state = tcp_state_str(r.dwState);
                    out.push(ConnectionEntry {
                        proto: "tcp6",
                        local_addr,
                        local_port: port_from_network(r.dwLocalPort),
                        remote_addr: Some(remote_addr),
                        remote_port: Some(port_from_network(r.dwRemotePort)),
                        state: Some(state),
                        pid: r.dwOwningPid,
                        process: lookup_proc(r.dwOwningPid),
                    });
                }
            }
            Err(e) if matches!(proto, ProtoFilter::Tcp6) => return Err(e),
            Err(e)
                if e != windows::Win32::Foundation::ERROR_NOT_SUPPORTED
                    && e != windows::Win32::Foundation::ERROR_NO_DATA =>
            {
                return Err(e);
            }
            Err(_) => {}
        }
    }

    if matches!(
        proto,
        ProtoFilter::All | ProtoFilter::Udp | ProtoFilter::Udp4
    ) {
        let buf = fetch_udp_table(AF_INET.0 as u32)?;
        let table = unsafe { &*buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>() };
        let rows = unsafe {
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        for r in rows {
            let local_addr = Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).to_string();
            out.push(ConnectionEntry {
                proto: "udp4",
                local_addr,
                local_port: port_from_network(r.dwLocalPort),
                remote_addr: None,
                remote_port: None,
                state: None,
                pid: r.dwOwningPid,
                process: lookup_proc(r.dwOwningPid),
            });
        }
    }

    if matches!(
        proto,
        ProtoFilter::All | ProtoFilter::Udp | ProtoFilter::Udp6
    ) {
        match fetch_udp_table(AF_INET6.0 as u32) {
            Ok(buf) => {
                let table = unsafe { &*buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>() };
                let rows = unsafe {
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
                };
                for r in rows {
                    let local_addr = Ipv6Addr::from(r.ucLocalAddr).to_string();
                    out.push(ConnectionEntry {
                        proto: "udp6",
                        local_addr,
                        local_port: port_from_network(r.dwLocalPort),
                        remote_addr: None,
                        remote_port: None,
                        state: None,
                        pid: r.dwOwningPid,
                        process: lookup_proc(r.dwOwningPid),
                    });
                }
            }
            Err(e) if matches!(proto, ProtoFilter::Udp6) => return Err(e),
            Err(e)
                if e != windows::Win32::Foundation::ERROR_NOT_SUPPORTED
                    && e != windows::Win32::Foundation::ERROR_NO_DATA =>
            {
                return Err(e);
            }
            Err(_) => {}
        }
    }

    Ok(out)
}
