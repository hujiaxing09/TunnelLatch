use anyhow::{Context, Result, bail};
use tunnellatch::{network, pipe, policy, wfp};

const USAGE: &str = "TunnelLatch 标准版。支持独立 TUN 和全隧道 TAP-Windows，不支持纯系统代理。\n\
tlctl doctor | interfaces | route <GUID> <IP> | id <EXE> | status | select <GUID> [auto|IPv4] | add <EXE> | remove <编号> | enable | disable\n\
tlctl package-id <EXE> | add-package 或 replace-package <确认的包族名> <EXE>  包括所有用户、当前及未来版本中具有该包身份的全部进程，不含包外进程。普通 EXE 换路径不受保护。\n\
tlctl loopback <strict|compatible|端口[,端口]> <EXE>    本机回环访问，默认 strict";

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["help" | "--help"] => println!("{USAGE}"),
        ["check-clean"] => wfp::require_clean()?,
        ["interfaces" | "doctor"] => {
            let list = network::adapters()?;
            if list.is_empty() {
                println!("未发现候选接口。纯系统代理不受支持。");
            }
            for a in list {
                println!(
                    "{}  {} ({})  type={} up={} IPv4={} addresses={:?}",
                    a.identity.guid,
                    a.alias,
                    a.identity.description,
                    a.identity.kind,
                    a.up,
                    a.ipv4,
                    a.addresses
                );
            }
            if args[0] == "doctor" {
                let _watch = network::Watch::start(|| {})?;
                println!("IP Helper 接口、路由和单播地址通知注册成功。");
                wfp::inspect().context("无法验证 BFE 层条件，请使用提升的管理员终端检查权限")?;
                println!("BFE 提供所需字段。未写入规则，未验证流量。");
            }
        }
        ["route", guid, dest] => {
            let (index, source) = network::probe_route(guid, dest.parse()?)?;
            println!("ifIndex={index} source={source}");
        }
        ["id", path] => {
            let a = policy::App::resolve(path)?;
            if let wfp::Subject::Path(id) = a.id() {
                println!("{}  App ID {} bytes", a.path, id.len());
            }
        }
        ["package-id", path] => {
            let pfn = tunnellatch::package::resolve(path)?;
            wfp::inspect_package().context("无法验证本机 WFP 包身份支持")?;
            println!(
                "包族名 {pfn}。选择整包会覆盖所有用户及未来版本中具有该身份的进程，不含包外组件。"
            );
        }
        ["add-package" | "replace-package", _, _] => {
            print!("{}", pipe::request(&args.join(" "))?)
        }
        ["status" | "enable" | "disable" | "snapshot"]
        | ["select" | "add" | "remove", _]
        | ["select" | "loopback", _, _] => {
            print!("{}", pipe::request(&args.join(" "))?)
        }
        _ => bail!("{USAGE}"),
    }
    Ok(())
}
