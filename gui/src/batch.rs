//! Never replay an ambiguous edit. A shared helper keeps its first owner.
use anyhow::{Context, Result, ensure};
use tunnellatch::policy::{AddRequest, Snapshot};

fn snapshot(send: &mut impl FnMut(&str) -> Result<String>) -> Result<Snapshot> {
    toml::from_str(&send("snapshot")?).context("无法读取保护列表，请核对界面与服务版本")
}

pub fn submit(command: &str, mut send: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let mut request = AddRequest::parse(command)?;
    let before = snapshot(&mut send)?;
    before.check_add(&mut request)?;
    let count = request.paths.len();
    if count == 0 {
        return Ok("程序已在保护列表中，无需重复加入".into());
    }
    if let Some(parent) = request.parent {
        ensure!(
            before.standard && before.families.is_some(),
            "当前服务不支持子程序分组，请更新标准版服务"
        );
        send(&format!(
            "add-children {parent}|{}",
            request.paths.join("|")
        ))?;
    } else if count == 1 {
        send(&format!("add {}", request.paths[0]))?;
    } else {
        send(&format!("add-many {}", request.paths.join("|")))?;
    }
    let state = snapshot(&mut send).context("已提交，但未能核对保护列表，请刷新")?;
    for &path in &request.paths {
        ensure!(
            state.contains(path),
            "服务列表中未找到 {path}，请刷新并核对"
        );
        if let Some(parent) = request.parent {
            ensure!(
                state.contains(parent)
                    && state
                        .families
                        .iter()
                        .flat_map(|f| f.values())
                        .any(|members| members
                            .iter()
                            .any(|p| tunnellatch::wfp::lower(p) == tunnellatch::wfp::lower(path))),
                "未能核对子程序分组，请刷新并检查保护列表"
            );
        }
    }
    if request.parent.is_some() {
        let restart = if state.enabled {
            "请完全退出并重启相关应用和子程序后生效"
        } else {
            "请先退出相关应用，开启保护后重启应用和子程序"
        };
        Ok(format!(
            "已保存 {count} 个子程序，无需重复加入。\n{restart}，无需重启电脑。"
        ))
    } else {
        Ok(format!("已核对，{count} 个程序已加入保护列表"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use tunnellatch::policy::Config;

    // Only exercise parsing, EXE identity resolution and in-memory edits.
    // No worker, installed service, policy files or network operations.
    fn empty() -> Config {
        toml::from_str("version = 1\nenabled = false\napps = []").unwrap()
    }

    fn paths() -> [String; 3] {
        let root = std::env::var("SystemRoot").unwrap();
        [
            std::env::current_exe()
                .unwrap()
                .to_str()
                .unwrap()
                .trim_start_matches(r"\\?\")
                .into(),
            format!(r"{root}\explorer.exe"),
            format!(r"{root}\System32\cmd.exe"),
        ]
    }

    #[test]
    fn shared_helper_is_saved_once_even_if_another_app_added_it_since_refresh() {
        let [first, second, helper] = paths();
        let mut config = empty().edit(&format!("add-many {first}|{second}")).unwrap();
        let first = config.apps[0].path.clone();
        let second = config.apps[1].path.clone();
        let mut writes = 0;
        for root in [&first, &second] {
            let result = submit(
                &format!("add-children {root}|{helper}|{}", helper.to_uppercase()),
                |cmd| {
                    if cmd == "snapshot" {
                        return Ok(toml::to_string(&config.snapshot(false, ""))?);
                    }
                    writes += 1;
                    assert_eq!(cmd, format!("add-children {first}|{helper}"));
                    config = config.edit(cmd)?;
                    Ok(String::new())
                },
            )
            .unwrap();
            assert!(result.contains(if root == &first {
                "重启"
            } else {
                "无需重复"
            }));
        }
        assert_eq!(writes, 1);
        assert_eq!(config.apps.len(), 3);
        assert_eq!(config.families.len(), 1);
    }

    #[test]
    fn another_group_can_win_the_race_without_a_second_write() {
        let [a, b, helper] = paths();
        let mut config = empty().edit(&format!("add-many {a}|{b}")).unwrap();
        let first = config.apps[0].path.clone();
        let second = config.apps[1].path.clone();
        let mut writes = 0;
        let msg = submit(&format!("add-children {second}|{helper}"), |cmd| {
            if cmd == "snapshot" {
                return Ok(toml::to_string(&config.snapshot(false, ""))?);
            }
            writes += 1;
            config = config
                .edit(&format!("add-children {first}|{helper}"))?
                .edit(cmd)?;
            Ok(String::new())
        })
        .unwrap();
        assert!(msg.contains("无需重复加入"));
        assert_eq!(writes, 1);
        assert_eq!(config.families.len(), 1);
        assert_eq!(config.families[&first].len(), 1);
    }
    #[test]
    fn active_group_gets_a_restart_reminder_and_keeps_its_children() {
        let [parent, child, _] = paths();
        let mut config = empty().edit(&format!("add {parent}")).unwrap();
        config.interface = Some(tunnellatch::network::Identity {
            guid: "test".into(),
            description: "TAP".into(),
            kind: 6,
        });
        config.enabled = true;
        let root = config.apps[0].path.clone();
        let command = format!("add-children {root}|{child}");
        let result = submit(&command, |cmd| {
            if cmd == "snapshot" {
                return Ok(toml::to_string(&config.snapshot(true, ""))?);
            }
            config = config.edit(cmd)?;
            Ok(String::new())
        })
        .unwrap();
        assert!(result.contains("重启相关应用和子程序") && result.contains("无需重复加入"));
        let restored: Config = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(restored.families[&root], [restored.apps[1].path.clone()]);
        assert_eq!(restored.edit(&command).unwrap(), restored);
    }
    #[test]
    fn verify_group_after_a_single_write() {
        let [parent, a, b] = paths();
        for grouped in [true, false] {
            let mut config = empty().edit(&format!("add {parent}")).unwrap();
            let root = config.apps[0].path.clone();
            let command = format!("add-children {root}|{a}|{b}");
            let mut writes = 0;
            let result = submit(&command, |cmd| {
                if cmd == "snapshot" {
                    return Ok(toml::to_string(&config.snapshot(false, ""))?);
                }
                assert_eq!(cmd, command);
                writes += 1;
                config = config.edit(cmd)?;
                if !grouped {
                    config.families.clear();
                }
                Ok(String::new())
            });
            assert_eq!(writes, 1);
            assert_eq!(result.is_ok(), grouped);
        }
    }

    #[test]
    fn never_replay_ambiguous_errors_or_report_unverified_success() {
        for error in ["管道中断", "无法添加程序", "无效命令", ""] {
            let mut attempts = 0;
            let command = r"add-many C:\应用 A\main.exe|C:\应用 A\helper.exe";
            let result = submit(command, |cmd| {
                if cmd == "snapshot" {
                    return Ok(toml::to_string(&Snapshot {
                        ..Default::default()
                    })?);
                }
                attempts += 1;
                if error.is_empty() {
                    Ok(String::new())
                } else {
                    bail!("{error}")
                }
            });
            assert!(result.is_err());
            assert_eq!(attempts, 1);
        }
    }

    #[test]
    fn missing_parent_or_capacity_error_never_reaches_edit() {
        for (cmd, n) in [
            (r"add-children C:\Gone.exe|C:\Helper.exe", 0),
            (r"add-many C:\Main.exe|C:\Helper.exe", 127),
        ] {
            assert!(
                submit(cmd, |op| {
                    assert_eq!(op, "snapshot");
                    Ok(toml::to_string(&Snapshot {
                        paths: vec!["old.exe".into(); n],
                        ..Default::default()
                    })?)
                })
                .is_err()
            );
        }
    }
}
