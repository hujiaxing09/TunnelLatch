use anyhow::{Context, Result, bail};
use tunnellatch::{network, pipe, policy, wfp};

const USAGE: &str = "TunnelLatch 命令行工具。支持独立 TUN 和全隧道 TAP-Windows，不支持纯系统代理。\n\
tlctl doctor | interfaces | route <GUID> <IP> | id <EXE> | status | select <GUID> [auto|IPv4] | add <EXE> | scopes <EXE> | cover <目录前缀> <EXE> | remove <编号> | enable | disable\n\
tlctl scopes 列出可保护的安装目录，cover 按其中一项保护整个目录，程序更新后仍然有效。\n\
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
            println!("{}  App ID {} bytes", a.path, a.id().len());
        }
        ["scopes", path] => {
            let app = policy::App::resolve(path)?;
            let list = tunnellatch::scope::choices(&app.path);
            if list.is_empty() {
                println!("此程序所在目录由多个程序共用，只能按精确路径保护。");
            }
            for (i, scope) in list.iter().enumerate() {
                let mark = if i == 0 { "  推荐" } else { "" };
                println!("\"{scope}*\"{mark}");
            }
        }
        ["cover", scope, path] => {
            // A quoted argument cannot end in a backslash, so accept `folder\*`.
            let scope = scope.strip_suffix('*').unwrap_or(scope);
            print!("{}", pipe::request(&format!("cover {scope}|{path}"))?)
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
