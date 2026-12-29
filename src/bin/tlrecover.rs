use anyhow::{Result, bail, ensure};
use tunnellatch::{pipe, policy, wfp};
use windows_service::service::ServiceState;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let dir = policy::directory()?;
    let _lock = policy::lock(&dir)?;
    ensure!(
        pipe::service_status()?.is_none_or(|s| s.current_state == ServiceState::Stopped),
        "请先停止 TunnelLatch 服务"
    );
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["audit"] => {
            let (persistent, boot) = wfp::audit_denies()?;
            println!("persistent={persistent} boot={boot}");
        }
        ["restore"] => {
            let c = policy::load(&dir)?;
            ensure!(c.enabled, "配置未启用，拒绝按空策略恢复");
            let base = c.base();
            wfp::replace_base(&base.ids)?;
            if let Some(issue) = base.issue {
                bail!("{issue}。已恢复已知身份的拒绝，未授权。");
            }
            println!(
                "已核对并补齐 {} 个应用的运行期和开机拒绝。当前没有动态许可。",
                c.apps.len()
            );
        }
        ["cleanup", "--confirm"] => {
            wfp::cleanup()?;
            println!("已清理保护列表的持久规则，配置仍保留。");
        }
        _ => bail!("用法 tlrecover audit | restore | cleanup --confirm"),
    }
    Ok(())
}
