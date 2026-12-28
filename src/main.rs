use clap::Parser;
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use std::os::unix::io::AsRawFd;

#[derive(Parser, Debug)]
#[command(name = "portscan", about = "Rust port scanner")]
struct Args {
    targets: Vec<String>,
    #[arg(short = 'p', long, default_value = "top1000")]
    ports: String,
    #[arg(short = 'O', long)]
    os_detect: bool,
    #[arg(long = "service")]
    service: bool,
    #[arg(short, long)]
    open_only: bool,
    #[arg(short = 'o', long)]
    output: Option<String>,
    #[arg(long, default_value_t = 1000)]
    timeout: u64,
    #[arg(short = 'c', long, default_value_t = 512)]
    concurrency: usize,
    #[arg(long)]
    iface: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Row {
    host: String,
    port: u16,
    state: String,
    service: Option<String>,
    rtt_ms: Option<u64>,
    ttl: Option<u8>,
    os_guess: Option<String>,
}

const TOP1000: &str = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443,9090,9200";

fn parse_ports(s: &str) -> Vec<u16> {
    if s == "top1000" { return TOP1000.split(',').filter_map(|x| x.parse().ok()).collect(); }
    if s == "all" { return (1u16..=65535).collect(); }
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let mut it = part.split('-');
            let a: u16 = it.next().unwrap_or("1").parse().unwrap_or(1);
            let b: u16 = it.next().unwrap_or("65535").parse().unwrap_or(65535);
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            for p in lo..=hi { out.push(p); }
        } else if !part.is_empty() {
            if let Ok(p) = part.parse::<u16>() { out.push(p); }
        }
    }
    out.sort(); out.dedup(); out
}

fn expand_targets(targets: &[String]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for t in targets {
        if let Ok(ip) = t.parse::<Ipv4Addr>() { out.push(ip); continue; }
        if t.contains('/') {
            if let Ok(net) = t.parse::<ipnet::Ipv4Net>() {
                for ip in net.hosts() { out.push(ip); }
                continue;
            }
        }
        if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(t.as_str(), 0)) {
            for a in addrs {
                if let IpAddr::V4(v4) = a.ip() { out.push(v4); }
            }
        }
    }
    out
}

fn service_name(port: u16) -> Option<&'static str> {
    match port {
        21=>Some("ftp"),22=>Some("ssh"),23=>Some("telnet"),25=>Some("smtp"),53=>Some("dns"),80=>Some("http"),110=>Some("pop3"),
        143=>Some("imap"),443=>Some("https"),445=>Some("smb"),3306=>Some("mysql"),3389=>Some("rdp"),5432=>Some("postgres"),
        6379=>Some("redis"),8080=>Some("http-proxy"),27017=>Some("mongodb"),8443=>Some("https-alt"),9200=>Some("elasticsearch"),_=>None
    }
}

fn os_guess(ttl: u8, window: u16) -> &'static str {
    match (ttl, window) {
        (64, 65535) => "Linux 5.x/6.x",
        (64, 29200) => "Linux 2.4/2.6",
        (64, 14600) => "FreeBSD/macOS",
        (128, 65535) => "Windows 10/11",
        (128, 8192) => "Windows 7/8",
        (255, _) => "Cisco/Network device",
        (32, _) => "Windows (old)",
        _ => "Unknown",
    }
}

fn scan_port(target: Ipv4Addr, port: u16, timeout_ms: u64) -> (u16, &'static str, Option<u8>, Option<u64>) {
    let sock = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(_) => return (port, "error", None, None),
    };
    let _ = sock.set_nonblocking(true);
    let addr = SocketAddr::new(IpAddr::V4(target), port);
    let sa = SockAddr::from(addr);
    let t0 = Instant::now();
    let _ = sock.connect(&sa);
    let to = Duration::from_millis(timeout_ms);
    let deadline = Instant::now() + to;
    loop {
        if Instant::now() > deadline { break; }
        let mut fds = [libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLOUT, revents: 0 }];
        unsafe { libc::poll(fds.as_mut_ptr(), 1, 10); }
        if fds[0].revents & libc::POLLOUT != 0 {
            let mut err: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            unsafe {
                libc::getsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR,
                    &mut err as *mut _ as *mut _, &mut len);
            }
            if err == 0 {
                let rtt = t0.elapsed().as_millis() as u64;
                let mut ttl: libc::c_int = 0;
                let mut tlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                unsafe {
                    libc::getsockopt(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TTL,
                        &mut ttl as *mut _ as *mut _, &mut tlen);
                }
                let _ = sock.close();
                return (port, "open", Some(ttl as u8), Some(rtt));
            } else {
                let _ = sock.close();
                return (port, "closed", None, None);
            }
        }
    }
    let _ = sock.close();
    (port, "filtered", None, None)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if unsafe { libc::geteuid() } != 0 {
        eprintln!("{}", "ERROR: requires root. Run with sudo.".red().bold());
        std::process::exit(1);
    }

    let targets = expand_targets(&args.targets);
    let ports = parse_ports(&args.ports);

    println!("{}", "PORTSCAN v0.4 — TCP connect + OS fingerprint (root)".bold().cyan());
    println!("Targets: {}  Ports: {}  Concurrency: high", targets.len(), ports.len());

    let mut all_rows: Vec<Row> = Vec::new();

    for ip in &targets {
        println!("\n{} {}", "Scanning".bold(), ip.to_string().green().bold());

        let pb = ProgressBar::new(ports.len() as u64);
        pb.set_style(ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})").unwrap()
            .progress_chars("#>-"));

        let mut handles = Vec::new();
        for &port in &ports {
            let ip = *ip;
            let to = args.timeout;
            handles.push(tokio::spawn(async move {
                scan_port(ip, port, to)
            }));
        }

        let mut os_ttl: Option<u8> = None;
        let mut os_window: u16 = 0;

        for h in handles {
            let (port, state, ttl, rtt) = h.await.unwrap();
            pb.inc(1);
            if state == "open" {
                if let Some(t) = ttl { os_ttl = Some(t); }
                let svc = if args.service { service_name(port).map(|s| s.to_string()) } else { None };
                let os = if args.os_detect {
                    Some(os_guess(ttl.unwrap_or(64), os_window).to_string())
                } else { None };
                println!("{}:{:<6} {:<10} {} {}ms {}",
                    ip.to_string().green().bold(), port, "open".green(),
                    svc.clone().unwrap_or_default().yellow(),
                    rtt.unwrap_or(0),
                    os.clone().unwrap_or_default().dimmed());
                all_rows.push(Row {
                    host: ip.to_string(), port, state: state.to_string(),
                    service: svc, rtt_ms: rtt, ttl, os_guess: os,
                });
            }
        }
        pb.finish_and_clear();

        if args.os_detect {
            let guess = os_guess(os_ttl.unwrap_or(64), os_window);
            println!("  {} {} (TTL={})", "OS guess:".bold().yellow(), guess, os_ttl.unwrap_or(0));
        }
    }

    if let Some(path) = &args.output {
        let content = if path == "json" {
            serde_json::to_string_pretty(&all_rows)?
        } else {
            all_rows.iter().map(|r| format!("{}:{}/tcp {}", r.host, r.port, r.state)).collect::<Vec<_>>().join("\n")
        };
        let ext = if path == "json" { "json" } else { "txt" };
        std::fs::write(format!("portscan_out.{}", ext), content)?;
        println!("{}", "Wrote output file.".green());
    }

    let open = all_rows.iter().filter(|r| r.state == "open").count();
    println!("\n{} open ports across {} hosts.", open.to_string().green().bold(), targets.len());
    Ok(())
}
