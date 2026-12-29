//! A dedicated executable for manual GUI tests. No DNS, no background traffic.
use std::{
    io::{self, Write},
    net::{SocketAddrV4, TcpStream, UdpSocket},
    process::Command,
    time::Duration,
};

// Lab only. A fixed helper image also serves as the independent control.
// The leaf makes its first attempt without waiting for UI or service polling.
fn tree_probe(role: &str, transport: &str, target: &str) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "tlprobe --tree-probe parent|grandparent|leaf tcp|udp IPv4:port|--dry-run",
        )
    };
    if !matches!(transport, "tcp" | "udp") {
        return Err(invalid());
    }
    let address = if target == "--dry-run" {
        None
    } else {
        Some(target.parse::<SocketAddrV4>().map_err(|_| invalid())?)
    };
    if role == "leaf" {
        if let Some(addr) = address {
            if transport == "tcp" {
                let stream = TcpStream::connect_timeout(&addr.into(), Duration::from_secs(5))?;
                println!("TCP connected from {}", stream.local_addr()?);
            } else {
                let socket = UdpSocket::bind("0.0.0.0:0")?;
                socket.send_to(b"TunnelLatch first datagram", addr)?;
                println!(
                    "UDP submitted from port {} (verify at receiver)",
                    socket.local_addr()?.port()
                );
            }
        }
        println!("leaf pid={} {transport} {target}", std::process::id());
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let (helper, next) = match role {
        "parent" | "grandparent" => {
            let path = exe
                .parent()
                .ok_or_else(invalid)?
                .join("child")
                .join("tlprobe.exe");
            if std::fs::read(&path)? != std::fs::read(&exe)? {
                return Err(io::Error::other(
                    "child/tlprobe.exe must be a copy of this probe",
                ));
            }
            (path, if role == "parent" { "leaf" } else { "relay" })
        }
        "relay" => (exe, "leaf"),
        _ => return Err(invalid()),
    };
    let mut child = Command::new(helper)
        .args(["--tree-probe", next, transport, target])
        .spawn()?;
    println!("{role} pid={} child={}", std::process::id(), child.id());
    if !child.wait()?.success() {
        return Err(io::Error::other(
            "probe failed, check capture and receiver logs",
        ));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [flag, role, transport, target] = args.as_slice()
        && flag == "--tree-probe"
    {
        return tree_probe(role, transport, target);
    }
    if !args.is_empty() {
        return Err(io::Error::other("invalid probe arguments"));
    }
    println!(
        "TunnelLatch  ·  TCP 测试程序   PID {}\n",
        std::process::id()
    );
    println!("输入受控服务器的 IPv4:端口，例如 192.0.2.10:443。");
    println!("仅建立一次 TCP 连接，不发送应用数据。输入 q 退出。");
    let mut last = None;
    loop {
        if let Some(addr) = last {
            print!("\n目标（回车重试 {addr}）> ");
        } else {
            print!("\n目标 > ");
        }
        io::stdout().flush()?;
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 || line.trim().eq_ignore_ascii_case("q") {
            break;
        }
        let addr = if line.trim().is_empty() {
            last
        } else {
            line.trim().parse::<SocketAddrV4>().ok()
        };
        let Some(addr) = addr else {
            println!("请输入有效的 IPv4:端口");
            continue;
        };
        last = Some(addr);
        match TcpStream::connect_timeout(&addr.into(), Duration::from_secs(5)) {
            Ok(stream) => println!("连接成功    {}  →  {addr}", stream.local_addr()?),
            Err(e) => println!("连接失败    {addr}    {e}"),
        }
        println!("连接结果不能单独证明是否泄漏，请对照抓包和服务器记录。");
    }
    Ok(())
}
