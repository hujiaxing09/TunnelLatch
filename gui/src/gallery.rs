//! Opt-in visual regression fixtures. Never opens the pipe or touches policy.
use super::*;
use process::Process;
use tasks::{Detail, Service, Target, key};
use tunnellatch::{network::Identity, policy::Snapshot};
use winit::platform::windows::EventLoopBuilderExtWindows;

const WINDOWS: &str = r"c:\windows";

fn fixture() -> Panel {
    let adapter = Adapter {
        identity: Identity {
            guid: "12345678-0000-0000-0000-000012345678".into(),
            description: "Virtual Adapter".into(),
            kind: 53,
        },
        alias: "Virtual Adapter".into(),
        luid: 1234,
        up: true,
        ipv4: true,
        addresses: vec!["10.8.0.2".parse().unwrap()],
    };
    let paths: Vec<String> = vec![
        r"C:\Program Files\TunnelLatch\tlprobe.exe".into(),
        r"D:\工作目录\测试程序 A\Example.exe".into(),
        r"C:\Apps\Browser\Browser.exe".into(),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
    ];
    let mut p = Panel {
        startup: Some(false),
        close_to_tray: true,
        ..Default::default()
    };
    let groups = process::monitor(
        [
            (3024, paths[0].clone(), true),
            (6088, paths[0].clone(), true),
            (8012, paths[2].clone(), true),
            (8120, paths[3].clone(), true),
            (8121, paths[3].clone(), true),
            (8122, paths[3].clone(), true),
            (9042, r"D:\Shared Tools\Renderer.exe".into(), false),
        ]
        .into_iter()
        .map(|(pid, path, protected)| Process {
            pid,
            parent: match pid {
                8121 | 8122 => 8120,
                9042 => 8012,
                _ => 1220,
            },
            created: 0,
            path,
            protected,
        })
        .collect(),
        &process::Families::new(),
        &[],
    );
    let details = groups
        .iter()
        .flat_map(|g| std::iter::once(&g.main).chain(&g.others))
        .map(|p| {
            let detail = Detail {
                session: Some(1),
                cpu: Some(p.pid as f32 % 7. / 2.),
                memory: Some(u64::from(p.pid) << 14),
                ..Default::default()
            };
            (key(p), detail)
        })
        .collect();
    let policy = Snapshot {
        enabled: true,
        granted: true,
        interface: Some(adapter.identity.clone()),
        paths,
        ..Default::default()
    };
    p.receive(
        Update {
            reply: None,
            report: Report {
                installed: true,
                owners: owner::read(&groups, &policy, WINDOWS),
                groups: Some(groups),
                details,
                unreadable: Vec::new(),
                policy: Some(policy),
                adapters: Some(vec![adapter]),
                error: String::new(),
            },
        },
        None,
    );
    p
}

/// Every text on the screen and its color.
fn texts(output: FullOutput) -> Vec<(String, Color32)> {
    let text = |shape| match shape {
        Shape::Text(text) => {
            let color = text.galley.job.sections[0].format.color;
            Some((text.galley.job.text.clone(), color))
        }
        _ => None,
    };
    let shapes = output.shapes.into_iter();
    shapes.filter_map(|s| text(s.shape)).collect()
}

/// What a window of this size shows, once it has measured itself.
fn look(ctx: &Context, panel: &mut Panel, size: Vec2) -> Vec<(String, Color32)> {
    let mut shown = Vec::new();
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            ..Default::default()
        };
        shown = texts(ctx.run(input, |ctx| panel.draw(ctx)));
    }
    shown
}

fn only(process: Process) -> Target {
    Target {
        process,
        service: None,
    }
}

/// egui can still answer with the positions of the frame before the last one.
fn settle(ctx: &Context, panel: &mut Panel) {
    for _ in 0..2 {
        frame(ctx, panel, vec![]);
    }
}

/// Clicks a control of one row of the process monitor, wherever it is now.
fn click_row(ctx: &Context, panel: &mut Panel, p: &Process, part: &str) {
    settle(ctx, panel);
    let shown = ctx.read_response(monitor::row_id(p, part));
    let shown = shown.expect("not on the screen");
    click(ctx, panel, shown.rect.center());
}

fn key_press(ctx: &Context, panel: &mut Panel, key: Key, modifiers: Modifiers) {
    for pressed in [true, false] {
        let event = Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        };
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1080., 720.))),
            events: vec![event],
            modifiers,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| panel.draw(ctx));
    }
}

#[test]
fn closing_hides_but_minimizing_stays_on_the_taskbar() {
    let commands = |close, minimized, enabled, startup| {
        let mut closed = false;
        let mut input = RawInput::default();
        let viewport = input.viewports.get_mut(&ViewportId::ROOT).unwrap();
        viewport.minimized = Some(minimized);
        if close {
            viewport.events.push(ViewportEvent::Close);
        }
        let output = Context::default().run(input, |ctx| {
            closed = tray_visibility(ctx, startup, enabled);
        });
        // Only this makes room for a tray icon without the interface.
        assert_eq!(closed, close && enabled);
        output.viewport_output[&ViewportId::ROOT].commands.clone()
    };
    let hide = ViewportCommand::Visible(false);
    let cancel = ViewportCommand::CancelClose;
    let close = commands(true, false, true, false);
    assert!(close.contains(&hide) && close.contains(&cancel));
    // winit may take the visible window for hidden and then skips `hide` alone.
    let show = close
        .iter()
        .position(|c| *c == ViewportCommand::Visible(true));
    assert!(show.unwrap() < close.iter().position(|c| *c == hide).unwrap());
    assert!(!commands(false, true, true, false).contains(&hide));
    assert!(!commands(true, false, false, false).contains(&cancel));
    assert!(commands(false, false, false, true).contains(&hide));
}

#[test]
fn changing_a_live_source_requires_confirmation() {
    let mut p = fixture();
    let a = p.adapters[0].clone();
    p.select(&a, None);
    assert!(p.next.is_none() && p.dialog.is_none());
    p.select(&a, Some(a.addresses[0]));
    assert!(p.next.is_none());
    assert!(
        matches!(p.dialog,Some(Dialog::Confirm(_,_,Action::Edit(ref cmd))) if cmd.ends_with(" 10.8.0.2"))
    );
}

#[test]
fn click_a_filtered_process_adds_its_path() {
    let mut panel = fixture();
    panel.report.policy = Some(Snapshot::default());
    let chrome = r"C:\TunnelLatchTestFixture\chrome.exe";
    panel.picker = Some(picker::Picker {
        apps: [r"D:\Other.exe", chrome]
            .into_iter()
            .map(|path| process::RunningApp {
                path: path.into(),
                pids: vec![42],
            })
            .collect(),
        focus: true,
        ..Default::default()
    });
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    for _ in 0..16 {
        frame(&ctx, &mut panel, vec![]);
    }
    frame(&ctx, &mut panel, vec![Event::Text("谷歌".into())]);
    assert_eq!(panel.picker.as_ref().unwrap().query, "谷歌");
    click(&ctx, &mut panel, pos2(700., 252.));
    let Some(Dialog::Coverage(edit)) = &panel.dialog else {
        panic!("no choice of what to protect");
    };
    let folder = chrome.strip_suffix("chrome.exe").unwrap();
    assert!(
        matches!(edit.job(), Ok(Action::Edit(cmd)) if cmd == format!("cover {folder}|{chrome}"))
    );
}

fn frame(ctx: &Context, panel: &mut Panel, events: Vec<Event>) {
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1080., 720.))),
            events,
            ..Default::default()
        },
        |ctx| panel.draw(ctx),
    );
}

fn click(ctx: &Context, panel: &mut Panel, pos: Pos2) {
    frame(ctx, panel, vec![Event::PointerMoved(pos)]);
    for pressed in [true, false] {
        frame(
            ctx,
            panel,
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                },
            ],
        );
    }
}

#[test]
fn short_dialog_can_grow_and_fit_after_resize() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    let mut measure = |dialog: Dialog, id: Id, size: Vec2| {
        panel.dialog = Some(dialog);
        let screen = Rect::from_min_size(Pos2::ZERO, size);
        for _ in 0..12 {
            let _ = ctx.run(
                RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ctx| panel.draw(ctx),
            );
        }
        let r = ctx.memory(|m| m.area_rect(id).unwrap());
        assert!(screen.contains_rect(r), "{r:?} outside {screen:?}");
        assert!(r.width() > 580., "{r:?} is too narrow");
        r.height()
    };
    let mut a = fixture().adapters.remove(0);
    let id = Id::new(("addresses", &a.identity.guid));
    let size = vec2(830., 540.);
    let short = measure(Dialog::Source(a.clone()), id, size);
    a.alias = "VeryLongAdapterName".repeat(6);
    a.addresses = (1..=24)
        .map(|n| std::net::Ipv4Addr::new(192, 168, 100, n))
        .collect();
    let tall = measure(Dialog::Source(a.clone()), id, size);
    assert!(tall > short + 100., "{short} -> {tall}");
    assert!(measure(Dialog::Source(a), id, vec2(1080., 720.)) > tall);
    measure(Dialog::Adapter, Id::new("adapters"), size);
    let edit = loopback::Edit::new(
        r"C:\App\main.exe",
        vec!["child.exe".into()],
        &"8080".parse().unwrap(),
    );
    let id = Id::new(("loopback", &edit.path));
    measure(Dialog::Loopback(edit), id, size);
    // The whole path stays readable without squeezing the dialog.
    let mut main = only(fixture().report.groups.unwrap().remove(0).main);
    let id = Id::new(("end", main.process.pid));
    let short = measure(Dialog::End(main.clone(), None), id, size);
    main.process.path = format!(r"C:\{}\tool.exe", "VeryLongFolderName".repeat(10));
    assert!(measure(Dialog::End(main.clone(), None), id, size) > short + 20.);
    let id = Id::new(("process", main.process.pid));
    measure(Dialog::Process(main, None), id, size);
}

#[test]
fn a_closed_group_tells_what_is_outside_and_programs_join_one_by_one() {
    let mut panel = fixture();
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    panel.page = Page::Processes;
    let group = &mut panel.report.groups.as_mut().unwrap()[0];
    let mut helper = group.others[0].clone();
    helper.pid += 1;
    helper.path = r"C:\Other\Renderer.exe".into();
    group.others.push(helper);
    let group = group.clone();
    let size = vec2(1080., 720.);
    let count =
        |list: &[(String, Color32)], text: &str| list.iter().filter(|(t, _)| t == text).count();
    let closed = look(&ctx, &mut panel, size);
    assert_eq!(
        (count(&closed, "2 个在范围外"), count(&closed, "加入保护")),
        (1, 0)
    );
    assert!(!closed.iter().any(|(t, _)| t.contains("一键")));
    click_row(&ctx, &mut panel, &group.main, "row");
    let open = look(&ctx, &mut panel, size);
    assert_eq!(count(&open, "加入保护"), 2);
    for p in &group.others {
        click_row(&ctx, &mut panel, p, "join");
        assert!(panel.dialog.is_none());
        let command = format!("add-children {}|{}", group.main.path, p.path);
        assert!(matches!(panel.next.take(), Some(Action::Batch(cmd)) if cmd == command));
    }
}

#[test]
fn a_program_in_a_shared_folder_is_added_by_its_path() {
    let mut panel = fixture();
    panel.report.policy.as_mut().unwrap().enabled = false;
    let root = r"C:\Program Files\editor.exe";
    panel.plan_app(root);
    assert!(matches!(panel.next.take(), Some(Action::Edit(cmd)) if cmd == format!("add {root}")));
}

#[test]
fn the_list_names_scope_and_loopback_in_plain_text() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = grouped_fixture();
    let s = panel.report.policy.as_mut().unwrap();
    let root = s.paths[0].clone();
    s.scopes = vec![String::new(); s.paths.len()];
    s.scopes[1] = r"D:\工作目录\测试程序 A\".into();
    s.loopback = ["8080,9000", "compatible", "strict", "strict", "443"]
        .map(|mode| mode.parse().unwrap())
        .into();
    s.loopback_granted = true;
    panel.expanded_families.insert(root.clone());
    let shown = look(&ctx, &mut panel, vec2(1500., 1000.));
    let dim = style::Colors::new(false).dim;
    for text in [
        format!("本机回环 自定义  ·  仅此路径  ·  {root}"),
        r"本机回环 兼容  ·  D:\工作目录\测试程序 A\*".into(),
        r"本机回环 严格  ·  仅此路径  ·  C:\Program Files\TunnelLatch\tlprobe.exe".into(),
        r"本机回环 自定义  ·  D:\Shared Tools\Renderer.exe".into(),
    ] {
        let found = shown.contains(&(text.clone(), dim));
        assert!(found, "{text} not in {shown:#?}");
    }
    for (text, _) in &shown {
        for gone in ["8080", "443", "更新后仍受保护"] {
            assert!(!text.contains(gone), "{text}");
        }
    }
    // The number of wider rules is still said above the list.
    let risk = "3 条规则可访问本机回环";
    assert!(shown.iter().any(|(t, _)| t.contains(risk)));
}

/// Where the second group is in every frame of 1/60 s, as long as the window
/// asks for more of them.
fn play(ctx: &Context, panel: &mut Panel, time: &mut f64) -> Vec<f32> {
    let below = panel.report.groups.as_ref().unwrap()[1].main.clone();
    let mut tops = Vec::new();
    loop {
        *time += 1. / 60.;
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1080., 720.))),
            time: Some(*time),
            ..Default::default()
        };
        let mut top = f32::NAN;
        let output = ctx.run(input, |ctx| {
            panel.draw(ctx);
            // Afterwards it would be the position in the frame before.
            if let Some(next) = ctx.read_response(monitor::row_id(&below, "row")) {
                top = next.rect.top();
            }
        });
        tops.push(top);
        if !output.viewport_output[&ViewportId::ROOT]
            .repaint_delay
            .is_zero()
        {
            return tops;
        }
        assert!(tops.len() < 60, "it never comes to rest");
    }
}

#[test]
fn groups_fold_smoothly_and_then_nothing_is_drawn() {
    for motion in [true, false] {
        let ctx = Context::default();
        style::fonts(&ctx).unwrap();
        let mut panel = fixture();
        (panel.page, panel.motion) = (Page::Processes, motion);
        // A program that exists has an icon, which is drawn as soon as another
        // thread has loaded it.
        let groups = panel.report.groups.as_mut().unwrap();
        groups.retain(|g| !g.root.ends_with("chrome.exe"));
        for p in groups.iter().flat_map(|g| g.others.iter().chain([&g.main])) {
            assert!(!std::path::Path::new(&p.path).exists(), "{}", p.path);
        }
        let root = groups[0].root.clone();
        let child = groups[0].others[0].clone();
        let mut time = 0.;
        let closed = *play(&ctx, &mut panel, &mut time).last().unwrap();
        for open in [true, false, true] {
            if open {
                panel.expanded.insert(root.clone());
            } else {
                panel.expanded.remove(&root);
            }
            let before = time;
            let tops = play(&ctx, &mut panel, &mut time);
            // The last one confirms that nothing else is to be drawn.
            let moving = time - before - 1. / 60.;
            let end = *tops.last().unwrap();
            assert_eq!(end, if open { closed + 56. } else { closed });
            if motion {
                assert!((0.12..=0.18).contains(&moving), "{moving} s");
                let forth = |w: &[f32]| if open { w[0] <= w[1] } else { w[0] >= w[1] };
                assert!(tops.windows(2).all(forth), "{tops:?}");
                let between = |y: &&f32| **y > closed && **y < closed + 56.;
                assert!(tops.iter().filter(between).count() > 5, "{tops:?}");
            } else {
                assert!(tops.len() <= 2 && tops[0] == end, "{tops:?}");
            }
            assert_eq!(play(&ctx, &mut panel, &mut time), [end], "still moving");
            let row = ctx.read_response(monitor::row_id(&child, "row"));
            assert_eq!(row.is_some(), open);
        }
        // Changes of a search are no reason to move.
        for query in ["renderer", "", "nothing", ""] {
            panel.query = query.into();
            let frames = play(&ctx, &mut panel, &mut time).len();
            assert!(frames <= 2, "{query}: {frames} frames");
        }
    }
}

#[test]
fn loopback_dialog_saves_the_chosen_mode_for_one_image() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = grouped_fixture();
    let button = pos2(1048. - 171., 475.);
    let policy = panel.report.policy.as_mut().unwrap();
    let root = policy.paths[0].clone();
    policy.loopback = vec![Default::default(); policy.paths.len()];
    for _ in 0..3 {
        frame(&ctx, &mut panel, vec![]);
    }
    click(&ctx, &mut panel, button);
    let Some(Dialog::Loopback(edit)) = &mut panel.dialog else {
        panic!("no loopback dialog");
    };
    assert_eq!((edit.mode, edit.children.len()), (0, 1));
    edit.mode = 2;
    let id = Id::new(("loopback", &root));
    for ports in ["", "8080"] {
        let Some(Dialog::Loopback(edit)) = &mut panel.dialog else {
            panic!("dialog closed without a valid port");
        };
        edit.ports = ports.into();
        for _ in 0..3 {
            frame(&ctx, &mut panel, vec![]);
        }
        let area = ctx.memory(|m| m.area_rect(id).unwrap());
        click(
            &ctx,
            &mut panel,
            area.right_bottom() - vec2(24. + 55., 24. + 18.),
        );
        assert_eq!(panel.next.is_some(), !ports.is_empty());
    }
    assert!(matches!(panel.next.take(), Some(Action::Edit(cmd))
        if cmd == format!("loopback 8080 {root}")));
}

fn grouped_fixture() -> Panel {
    let mut panel = fixture();
    let group = &mut panel.report.groups.as_mut().unwrap()[0];
    group.others[0].protected = true;
    let child = group.others[0].path.clone();
    let policy = panel.report.policy.as_mut().unwrap();
    policy.paths.swap(0, 2);
    policy.paths.push(child.clone());
    policy.families.insert(group.main.path.clone(), vec![child]);
    let groups = panel.report.groups.as_ref().unwrap();
    panel.report.owners = owner::read(groups, policy, WINDOWS);
    panel
}

fn multiple_families() -> Panel {
    let mut panel = grouped_fixture();
    let s = panel.report.policy.as_mut().unwrap();
    for (i, count) in [(0, 5), (1, 2)] {
        let children = s.families.entry(s.paths[i].clone()).or_default();
        for n in 0..count {
            let path = format!(r"C:\Tools\App{i}\bin{n}\helper.exe");
            s.paths.push(path.clone());
            children.push(path);
        }
    }
    panel
}

#[test]
fn protection_groups_collapse_after_add_and_toggle_independently() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = multiple_families();
    let paths = panel.report.policy.as_ref().unwrap().paths.clone();
    panel.expanded.insert(tunnellatch::wfp::lower(&paths[0]));
    frame(&ctx, &mut panel, vec![]);
    let first = pos2(674., 475.);
    let second = pos2(674., 558.);
    // The second row is another application, even with six saved children above it.
    click(&ctx, &mut panel, second);
    assert!(panel.expanded_families.contains(&paths[1]));
    click(&ctx, &mut panel, first);
    assert_eq!(panel.expanded_families.len(), 2);
    click(&ctx, &mut panel, first);
    assert!(!panel.expanded_families.contains(&paths[0]));
    assert_eq!(panel.expanded.len(), 1);
    assert!(panel.page == Page::Home && panel.next.is_none());

    let mut report = panel.report.clone();
    report.groups = Some(Vec::new());
    panel.receive(
        Update {
            report: report.clone(),
            reply: None,
        },
        None,
    );
    assert!(panel.expanded_families.contains(&paths[1]));
    let s = report.policy.as_mut().unwrap();
    let child = r"C:\Added\helper.exe".to_owned();
    s.paths.push(child.clone());
    s.families.get_mut(&paths[1]).unwrap().push(child);
    panel.receive(
        Update {
            report,
            reply: Some(Ok(Reply::Done(String::new()))),
        },
        None,
    );
    assert!(panel.expanded_families.is_empty());
}

fn scroll_list(ctx: &Context, panel: &mut Panel, delta: f32) {
    frame(
        ctx,
        panel,
        vec![
            Event::PointerMoved(pos2(500., 500.)),
            Event::MouseWheel {
                unit: MouseWheelUnit::Point,
                delta: vec2(0., delta),
                modifiers: Modifiers::NONE,
            },
        ],
    );
    for _ in 0..24 {
        frame(ctx, panel, vec![]);
    }
}

#[test]
fn scrolling_never_retargets_a_protection_button() {
    // Same file names, different directories. Scroll past the first row
    // while the third stays visible, then activate the focused control.
    for children in [false, true] {
        for index in [0, 2] {
            let ctx = Context::default();
            style::fonts(&ctx).unwrap();
            let mut panel = fixture();
            let paths: Vec<_> = (0..24).map(|i| format!(r"C:\App{i}\tool.exe")).collect();
            let s = panel.report.policy.as_mut().unwrap();
            s.paths = paths.clone();
            let action = if children {
                let root = r"C:\Main.exe".to_owned();
                s.paths.insert(0, root.clone());
                s.families.insert(root.clone(), paths.clone());
                panel.expanded_families.insert(root);
                "remove-child"
            } else {
                "remove"
            };
            let id = view::protection_id(&paths[index], action);
            frame(&ctx, &mut panel, vec![]);
            let original = ctx.read_response(id).unwrap();
            original.request_focus();
            scroll_list(&ctx, &mut panel, if children { -560. } else { -500. });
            assert!(
                ctx.read_response(view::protection_id(&paths[0], action))
                    .is_none()
            );
            if index == 2 {
                let moved = ctx.read_response(id).unwrap();
                assert!(moved.has_focus() && moved.rect.top() < original.rect.top() - 450.);
            }
            frame(
                &ctx,
                &mut panel,
                vec![Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
            );
            assert!(panel.next.is_none() && panel.page == Page::Home);
            if index == 0 {
                assert!(panel.dialog.is_none());
            } else {
                assert!(
                    matches!(panel.dialog, Some(Dialog::Confirm(_, _, Action::Edit(cmd)))
                    if cmd == format!("remove-path {}", paths[index]))
                );
            }
        }
    }
}

#[test]
fn hidden_header_of_an_expanded_group_cannot_receive_enter() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = multiple_families();
    let root = panel.report.policy.as_ref().unwrap().paths[0].clone();
    let id = view::protection_id(&root, "remove");
    panel.expanded_families.insert(root);
    frame(&ctx, &mut panel, vec![]);
    ctx.read_response(id).unwrap().request_focus();
    scroll_list(&ctx, &mut panel, -500.);
    let hidden = ctx.read_response(id).unwrap();
    assert!(!hidden.interact_rect.is_positive());
    assert!(!hidden.has_focus() && !hidden.sense.senses_click());
}

#[test]
fn protection_center_confirms_one_child_or_the_exact_group() {
    let root = r"C:\Apps\Browser\Browser.exe";
    let child = r"D:\Shared Tools\Renderer.exe";
    for (pos, command) in [
        (pos2(1000., 546.), format!("remove-path {child}")),
        (pos2(1010., 475.), format!("remove-family {root}|{child}")),
    ] {
        let ctx = Context::default();
        style::fonts(&ctx).unwrap();
        let mut panel = grouped_fixture();
        frame(&ctx, &mut panel, vec![]);
        if command.starts_with("remove-path ") {
            click(&ctx, &mut panel, pos2(674., 475.));
        }
        click(&ctx, &mut panel, pos);
        assert!(
            matches!(panel.dialog, Some(Dialog::Confirm(_,detail,Action::Edit(cmd))) if cmd == command && detail.contains(child)),
            "{pos:?}"
        );
    }
}

#[test]
fn animation_only_runs_when_visible_and_wanted() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    let idle = |panel: &mut Panel, focused, minimized| {
        let mut delay = Duration::ZERO;
        for n in 0..12 {
            let mut input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1080., 720.))),
                time: Some(n as f64),
                focused,
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&ViewportId::ROOT)
                .unwrap()
                .minimized = Some(minimized);
            let output = ctx.run(input, |ctx| panel.draw(ctx));
            delay = output.viewport_output[&ViewportId::ROOT].repaint_delay;
        }
        delay > Duration::from_secs(1)
    };
    assert!(idle(&mut panel, true, false));
    panel.motion = true;
    assert!(!idle(&mut panel, true, false));
    assert!(idle(&mut panel, false, false));
    panel.exposed = true;
    assert!(!idle(&mut panel, false, false));
    assert!(idle(&mut panel, false, true));
    assert!(idle(&mut panel, true, true));
    // Other pages stay still, unless the red warning has to be seen.
    panel.page = Page::Settings;
    assert!(idle(&mut panel, true, false));
    panel.report.policy.as_mut().unwrap().granted = false;
    assert!(!idle(&mut panel, true, false));
}

#[test]
fn a_failed_adapter_read_is_not_a_disconnect() {
    use control::Link;
    let mut panel = fixture();
    let id = panel.adapters[0].identity.clone();
    let events = panel.logs.len();
    let mut read = |adapters: Option<Vec<Adapter>>| {
        let report = Report {
            adapters,
            ..panel.report.clone()
        };
        panel.receive(
            Update {
                report,
                reply: None,
            },
            None,
        );
        (panel.report.link(&id), panel.logs.len() - events)
    };
    let list = fixture().adapters;
    assert_eq!(read(None), (Link::Unknown, 0));
    // The same adapter after the failure is not news either.
    assert_eq!(read(Some(list.clone())), (Link::Ready, 0));
    let mut waiting = list;
    waiting[0].ipv4 = false;
    assert_eq!(read(Some(waiting)), (Link::Waiting, 1));
    assert_eq!(read(None), (Link::Unknown, 1));
    assert_eq!(read(Some(Vec::new())), (Link::Missing, 2));
}

/// The next process reads everything again, which is no news.
#[test]
fn a_process_that_takes_over_only_reports_changes() {
    let mut old = fixture();
    old.page = Page::Events;
    let state = relay::State::new(&old, None);
    let mut new = Panel {
        resumed: true,
        report: Report {
            installed: state.installed,
            policy: state.policy.clone(),
            ..Default::default()
        },
        logs: state.logs.into(),
        ..Default::default()
    };
    let count = new.logs.len();
    assert!(count > 1 && state.page == Page::Events);
    let mut light = old.report.clone();
    light.groups = None;
    let mut receive = |report: &Report| {
        let report = report.clone();
        new.receive(
            Update {
                report,
                reply: None,
            },
            None,
        );
        new.logs.len()
    };
    assert_eq!(receive(&light), count);
    // The processes come with the window.
    assert_eq!(receive(&old.report), count);
    light.adapters = Some(Vec::new());
    assert_eq!(receive(&light), count + 1);
    light.policy.as_mut().unwrap().granted = false;
    assert_eq!(receive(&light), count + 2);
}

/// An update keeps the rule with its old path, and another file runs.
#[test]
fn a_running_new_version_and_a_failed_read_cost_no_icon() {
    let mut panel = fixture();
    let old = panel.report.policy.as_ref().unwrap().paths[0].clone();
    let new = old.replace(r"C:\", r"C:\New\");
    assert_ne!(old, new);
    let groups = panel.report.groups.as_mut().unwrap();
    let group = groups.iter_mut().find(|g| g.main.path == old).unwrap();
    group.main.path = new.clone();
    panel.prune_icons();
    assert!(panel.icons.keeps(&old) && panel.icons.keeps(&new));
    for failed in [
        |r: &mut Report| r.groups = None,
        |r: &mut Report| r.policy = None,
    ] {
        let mut report = panel.report.clone();
        failed(&mut report);
        panel.receive(
            Update {
                report,
                reply: None,
            },
            None,
        );
        assert!(panel.icons.keeps(&old) && panel.icons.keeps(&new));
    }
}

#[test]
fn without_motion_a_status_change_is_complete_in_one_frame() {
    for motion in [false, true] {
        let ctx = Context::default();
        style::fonts(&ctx).unwrap();
        let mut panel = fixture();
        panel.motion = motion;
        let mut time = 0.;
        let mut draw = |panel: &mut Panel| {
            time += 0.02;
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1080., 720.))),
                time: Some(time),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| panel.draw(ctx));
            (output.shapes, output.textures_delta.set.len())
        };
        for _ in 0..20 {
            draw(&mut panel);
        }
        // Colors, the shackle, the window edge and an opening dialog.
        panel.report.policy.as_mut().unwrap().granted = false;
        for step in 0..3 {
            match step {
                1 => panel.report.policy.as_mut().unwrap().enabled = false,
                2 => panel.dialog = Some(Dialog::Adapter),
                _ => {}
            }
            // New text may load glyphs and a dialog measures itself first.
            if step == 2 {
                draw(&mut panel);
            }
            let first = draw(&mut panel).0;
            let next = draw(&mut panel).0;
            assert_eq!(first == next, !motion, "motion {motion}, step {step}");
        }
    }
}

#[test]
fn an_unavailable_launch_looks_blocked_and_says_why() {
    let launch = pos2(943., 475.);
    let hover = |ctx: &Context, panel: &mut Panel| {
        let mut shown = String::new();
        let mut cursor = CursorIcon::Default;
        for n in 0..10 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1080., 720.))),
                time: Some(n as f64),
                events: if n < 2 {
                    vec![Event::PointerMoved(launch)]
                } else {
                    vec![]
                },
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| panel.draw(ctx));
            cursor = output.platform_output.cursor_icon;
            shown.clear();
            for (text, _) in texts(output) {
                shown.push_str(&text);
                shown.push('\n');
            }
        }
        (cursor, shown)
    };
    for (enabled, granted, busy, cursor, text) in [
        (
            true,
            true,
            false,
            CursorIcon::PointingHand,
            "启动一个新实例",
        ),
        (true, false, false, CursorIcon::NotAllowed, "网卡已断开"),
        (false, false, false, CursorIcon::NotAllowed, "请先点击上方"),
        (true, true, true, CursorIcon::Progress, "正在处理"),
    ] {
        let ctx = Context::default();
        style::fonts(&ctx).unwrap();
        let mut panel = grouped_fixture();
        panel.busy = busy;
        let s = panel.report.policy.as_mut().unwrap();
        (s.enabled, s.granted, s.reason) = (enabled, granted, "网卡已断开".into());
        let (icon, shown) = hover(&ctx, &mut panel);
        assert_eq!(icon, cursor);
        assert!(shown.contains(text), "{text} not in {shown}");
        let denied = shown.contains('\u{E733}');
        assert_eq!(denied, cursor == CursorIcon::NotAllowed);
        click(&ctx, &mut panel, launch);
        assert_eq!(panel.next.is_some(), enabled && granted && !busy);
    }
}

#[test]
fn enter_confirms_only_harmless_dialogs_and_f5_refreshes() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    let press = |panel: &mut Panel, key| {
        for _ in 0..3 {
            frame(&ctx, panel, vec![]);
        }
        for pressed in [true, false] {
            let event = Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers: Modifiers::NONE,
            };
            frame(&ctx, panel, vec![event]);
        }
        panel.next.take()
    };
    panel.plan_app(r"C:\Apps\Editor\editor.exe");
    assert!(
        matches!(press(&mut panel, Key::Enter), Some(Action::Edit(cmd)) if cmd.starts_with("cover "))
    );
    assert!(panel.dialog.is_none());
    let main = panel.report.groups.as_ref().unwrap()[0].main.clone();
    panel.dialog = Some(Dialog::End(only(main), None));
    assert!(press(&mut panel, Key::Enter).is_none());
    assert!(press(&mut panel, Key::F5).is_none());
    assert!(panel.dialog.is_some());
    assert!(press(&mut panel, Key::Escape).is_none());
    assert!(panel.dialog.is_none());
    assert!(matches!(press(&mut panel, Key::F5), Some(Action::Refresh)));
}

/// egui turns Enter on a focused button into a click, so the default button
/// rule alone does not protect the dangerous ones.
#[test]
fn enter_never_confirms_danger_even_with_the_button_focused() {
    let path = r"C:\Apps\Browser\Browser.exe";
    let main = only(fixture().report.groups.unwrap().remove(0).main);
    let edit =
        |command: String| Dialog::Confirm("title".into(), "text".into(), Action::Edit(command));
    // Open a dialog, walk to the button with Tab and press one key on it.
    let run = |dialog: Dialog, tabs: usize, key: Key| {
        let ctx = Context::default();
        style::fonts(&ctx).unwrap();
        let mut panel = fixture();
        panel.dialog = Some(dialog);
        for _ in 0..3 {
            frame(&ctx, &mut panel, vec![]);
        }
        let mut send = |key, pressed, repeat| {
            // A submitted or closed dialog must not receive further keys.
            if panel.next.is_none() && panel.dialog.is_some() {
                let event = Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat,
                    modifiers: Modifiers::NONE,
                };
                frame(&ctx, &mut panel, vec![event]);
            }
        };
        for _ in 0..tabs {
            send(Key::Tab, true, false);
            send(Key::Tab, false, false);
        }
        // Holding the key repeats it.
        send(key, true, false);
        send(key, true, true);
        send(key, false, false);
        (panel.next.is_some(), panel.dialog.is_some())
    };
    let cases: [(&dyn Fn() -> Dialog, bool); 6] = [
        (&|| edit("disable".into()), true),
        (&|| edit(format!("remove-path {path}")), true),
        (
            &|| edit(format!("remove-family {path}|C:\\child.exe")),
            true,
        ),
        (&|| Dialog::End(main.clone(), None), true),
        (&|| edit(format!("add {path}")), false),
        (&|| edit("select id auto".into()), false),
    ];
    for (n, (open, danger)) in cases.into_iter().enumerate() {
        // Space submits only from the confirm button, which proves the focus.
        let tabs = (1..12)
            .find(|&tabs| run(open(), tabs, Key::Space).0)
            .expect("the confirm button cannot be reached by keyboard");
        let (submitted, kept) = run(open(), tabs, Key::Enter);
        assert_eq!((submitted, kept), (!danger, danger), "case {n}");
    }
}

#[test]
fn a_click_beside_a_dialog_keeps_choices_made_in_it() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = grouped_fixture();
    let edit = loopback::Edit::new(r"C:\a.exe", vec![], &"80".parse().unwrap());
    for (dialog, stays) in [(Dialog::Loopback(edit), true), (Dialog::Adapter, false)] {
        panel.dialog = Some(dialog);
        for _ in 0..3 {
            frame(&ctx, &mut panel, vec![]);
        }
        click(&ctx, &mut panel, pos2(20., 700.));
        assert_eq!(panel.dialog.is_some(), stays);
    }
}

#[test]
fn a_notice_is_as_wide_as_its_own_text() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let show = |text: &str, width: f32| {
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(width, 540.));
        let input = RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut r = Rect::NOTHING;
        let _ = ctx.run(input, |ctx| r = view::notice(ctx, text));
        assert!(screen.contains_rect(r));
        r.size()
    };
    let long = "已请求启动 RemoteMaintenanceWorkstation.exe";
    let first = show(long, 1080.);
    // A short message before the long one must not leave its width behind.
    let short = show("已移除 a.exe", 1080.);
    assert!(short.x + 100. < first.x);
    assert_eq!(show(long, 1080.), first);
    assert_eq!(short.y, first.y, "one line each");
    let wrapped = show(&long.repeat(6), 830.);
    assert!(wrapped.y > first.y && wrapped.x > 600.);
}

#[test]
fn a_posted_wakeup_reaches_the_handler_without_a_window_frame() {
    use windows::Win32::UI::WindowsAndMessaging::*;
    let seen = Rc::new(RefCell::new(Vec::new()));
    let inbox = desktop::Inbox::new().unwrap();
    let log = seen.clone();
    use desktop::Ask;
    inbox.handle(move |ask| log.borrow_mut().push(ask));
    let send = inbox.sender();
    let wake = move || send(Ask::Wake);
    std::thread::spawn(wake.clone()).join().unwrap();
    let pump = || unsafe {
        let mut message = MSG::default();
        while PeekMessageW(&mut message, None, 0, 0, PM_REMOVE).as_bool() {
            DispatchMessageW(&message);
        }
    };
    pump();
    assert_eq!(*seen.borrow(), [Ask::Wake]);
    desktop::quit_others();
    pump();
    // It says so more than once, for one that has just started.
    seen.borrow_mut().dedup();
    assert_eq!(*seen.borrow(), [Ask::Wake, Ask::Quit]);
    // The same request that a second start sends.
    inbox.sender()(Ask::Show);
    pump();
    assert_eq!(seen.borrow().last(), Some(&Ask::Show));
    // The worker may still be running when the window is gone.
    drop(inbox);
    wake();
    pump();
    assert_eq!(seen.borrow().len(), 3);
}

#[test]
fn adding_while_enabled_confirms_only_the_chosen_image() {
    let mut panel = fixture();
    let root = r"C:\Program Files\editor.exe";
    panel.plan_app(root);
    assert!(
        matches!(panel.dialog, Some(Dialog::Confirm(_, _, Action::Edit(cmd))) if cmd == format!("add {root}"))
    );
}

#[test]
fn process_groups_expand_independently_and_actions_target_one_row() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    panel.page = Page::Processes;
    frame(&ctx, &mut panel, vec![]);
    assert!(panel.expanded.is_empty());
    let groups = panel.report.groups.clone().unwrap();
    let (main, child) = (&groups[0].main, &groups[0].others[0]);
    click_row(&ctx, &mut panel, main, "row");
    assert_eq!(panel.expanded.len(), 1);
    assert!(panel.expanded.contains(r"c:\apps\browser\browser.exe"));
    panel.receive(
        Update {
            report: panel.report.clone(),
            reply: None,
        },
        None,
    );
    assert_eq!(panel.expanded.len(), 1);
    click_row(&ctx, &mut panel, child, "join");
    assert!(matches!(
        panel.next.take(),
        Some(Action::Batch(cmd)) if cmd == r"add-children C:\Apps\Browser\Browser.exe|D:\Shared Tools\Renderer.exe"
    ));
    frame(&ctx, &mut panel, vec![]);
    // A program outside the rules is still part of the application.
    click_row(&ctx, &mut panel, child, "end");
    assert!(matches!(panel.dialog.take(), Some(Dialog::End(t, _)) if t.process.pid == 9042));
    click_row(&ctx, &mut panel, main, "row");
    assert!(panel.expanded.is_empty());
    click_row(&ctx, &mut panel, main, "end");
    assert!(matches!(panel.dialog, Some(Dialog::End(ref t, _)) if t.process.pid == 8012));
    assert!(panel.next.is_none());
}

#[test]
fn a_service_is_stopped_and_what_must_stay_cannot_be_ended() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    panel.page = Page::Processes;
    let groups = panel.report.groups.clone().unwrap();
    let (service, shared) = (&groups[1].main, &groups[2].main);
    let details = &mut panel.report.details;
    let agent = Service {
        name: "VendorAgent".into(),
        title: "远程维护代理".into(),
        own: true,
    };
    details.get_mut(&key(service)).unwrap().services = vec![agent.clone()];
    details.get_mut(&key(shared)).unwrap().refusal = Some("多个服务共用".into());
    settle(&ctx, &mut panel);
    let keys = [(Key::Delete, Modifiers::NONE), (Key::E, Modifiers::ALT)];
    for by_key in [None, Some(keys[0]), Some(keys[1])] {
        for (p, allowed) in [(service, true), (shared, false)] {
            match by_key {
                None => click_row(&ctx, &mut panel, p, "end"),
                Some((key, modifiers)) => {
                    let row = ctx.read_response(monitor::row_id(p, "row")).unwrap();
                    row.request_focus();
                    key_press(&ctx, &mut panel, key, modifiers);
                }
            }
            let dialog = panel.dialog.take();
            assert_eq!(dialog.is_some(), allowed, "{by_key:?}");
            if let Some(dialog) = dialog {
                let wanted = Target {
                    process: p.clone(),
                    service: Some(agent.clone()),
                };
                let Dialog::End(target, owner) = dialog else {
                    panic!("another dialog");
                };
                assert_eq!(Action::End(target.clone()).verb(), "停止服务");
                assert_eq!(target, wanted);
                assert_eq!(owner.unwrap().app, p.path);
            } else if by_key.is_some() {
                assert_eq!(panel.notice.take().unwrap().1, "多个服务共用");
            }
            settle(&ctx, &mut panel);
        }
    }
    // Nothing is known about a process that was not checked.
    panel.report.details.clear();
    click_row(&ctx, &mut panel, service, "end");
    assert!(panel.dialog.is_none() && panel.next.is_none());
}

const PACKAGE: &str = r"C:\Program Files\WindowsApps\Vendor.Suite_2.0.0.0_x64__0123456789abc";

fn choice() -> package::Choice {
    let entry = |app: &str, title: &str, exe: &str, refusal: Option<&str>| package::Entry {
        id: format!("Vendor.Suite_0123456789abc!{app}"),
        title: title.into(),
        exe: match exe {
            "" => String::new(),
            exe => format!(r"{PACKAGE}\{exe}"),
        },
        refusal: refusal.map(str::to_owned),
    };
    package::Choice {
        path: format!(r"{PACKAGE}\Viewer.exe"),
        entries: vec![
            entry("Viewer", "Vendor 查看器", "Viewer.exe", None),
            entry("Editor", "Vendor 编辑器", r"bin\Editor.exe", None),
            entry("Web", "Vendor Web", "", Some("无法确认它启动的程序")),
        ],
    }
}

#[test]
fn several_entries_are_a_question_that_only_a_choice_answers() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    panel.busy = true;
    let ask = |panel: &mut Panel| {
        let update = Update {
            report: panel.report.clone(),
            reply: Some(Ok(Reply::Choose(choice()))),
        };
        panel.receive(update, None);
    };
    ask(&mut panel);
    assert!(!panel.busy && panel.next.is_none());
    let shown = look(&ctx, &mut panel, vec2(1080., 720.));
    for text in [
        "Vendor 查看器",
        "Vendor 编辑器",
        "Vendor Web",
        "Viewer  ·  Viewer.exe",
        "Editor  ·  Editor.exe",
        "Web  ·  无法确认它启动的程序",
    ] {
        assert!(shown.iter().any(|(t, _)| t == text), "{text}");
    }
    let row = |ctx: &Context, n: usize| {
        let id = Id::new(("entry", &choice().entries[n].id));
        ctx.read_response(id).unwrap()
    };
    // No key answers by itself, and the one that cannot start stays.
    for key in [Key::Enter, Key::Space] {
        key_press(&ctx, &mut panel, key, Modifiers::NONE);
        assert!(panel.next.is_none() && panel.dialog.is_some());
    }
    click(&ctx, &mut panel, row(&ctx, 2).rect.center());
    assert!(panel.next.is_none() && panel.dialog.is_some());
    let wanted = choice().entries[1].id.clone();
    for by_key in [false, true] {
        settle(&ctx, &mut panel);
        if by_key {
            row(&ctx, 1).request_focus();
            key_press(&ctx, &mut panel, Key::Enter, Modifiers::NONE);
        } else {
            click(&ctx, &mut panel, row(&ctx, 1).rect.center());
        }
        assert!(panel.dialog.is_none());
        let Some(Action::Launch(path, Some(id))) = panel.next.take() else {
            panic!("nothing was chosen");
        };
        assert_eq!((path, &id), (choice().path, &wanted));
        ask(&mut panel);
    }
    // Leaving it starts nothing. Nothing can be chosen while something runs.
    panel.busy = true;
    settle(&ctx, &mut panel);
    click(&ctx, &mut panel, row(&ctx, 1).rect.center());
    assert!(panel.next.is_none());
    key_press(&ctx, &mut panel, Key::Escape, Modifiers::NONE);
    assert!(panel.dialog.is_none() && panel.next.is_none());
}

#[test]
fn rows_and_confirmations_say_whose_process_it_is() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    panel.page = Page::Processes;
    let group = panel.report.groups.as_ref().unwrap()[0].clone();
    let (main, child) = (&group.main, &group.others[0]);
    let agent = Service {
        name: "VendorAgent".into(),
        title: "远程维护代理".into(),
        own: true,
    };
    let details = &mut panel.report.details;
    details.get_mut(&key(child)).unwrap().services = vec![agent.clone()];
    panel.expanded.insert(group.root.clone());
    let size = vec2(1500., 900.);
    let c = style::Colors::new(false);
    let shown = look(&ctx, &mut panel, size);
    for (text, color) in [
        ("Renderer.exe", c.fg),
        ("所属 Browser.exe", c.dim),
        (
            r"PID 9042  ·  服务 远程维护代理  ·  D:\Shared Tools\Renderer.exe",
            c.blue,
        ),
        ("主程序", c.dim),
    ] {
        assert!(
            shown.contains(&(text.into(), color)),
            "{text} in {shown:#?}"
        );
    }
    assert!(!shown.iter().any(|(t, _)| t == "归属未知"));
    // The smallest window has less room, but leaves none of it out.
    let small = look(&ctx, &mut panel, vec2(830., 540.));
    for (text, color) in [
        ("Renderer.exe", c.fg),
        ("PID 9042  ·  服务 远程维护代理", c.blue),
        ("所属 Browser.exe", c.dim),
    ] {
        assert!(
            small.contains(&(text.into(), color)),
            "{text} in {small:#?}"
        );
    }
    click_row(&ctx, &mut panel, child, "end");
    let shown = look(&ctx, &mut panel, size);
    let Some(Dialog::End(target, owner)) = panel.dialog.take() else {
        panic!("no confirmation");
    };
    assert_eq!(target.service, Some(agent));
    let facts = panel.facts(&target, owner.as_ref());
    assert_eq!(
        facts
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect::<Vec<_>>(),
        [
            ("程序", "Renderer.exe"),
            ("服务", "远程维护代理（VendorAgent）"),
            ("PID", "9042"),
            ("父进程", "Browser.exe（PID 8012）"),
            ("会话", "1，桌面"),
            ("完整路径", child.path.as_str()),
            ("所属应用", "Browser.exe"),
            ("主程序", main.path.as_str()),
            ("归属依据", "由它的进程 Browser.exe（PID 8012）启动"),
        ]
    );
    for (name, value) in &facts {
        let has = |text: &str| shown.iter().any(|(t, _)| t == text);
        assert!(has(name) && has(value), "{name} {value}");
    }
    // Whatever cannot be told is said, and nothing can be ended then.
    panel.report.owners.remove(&key(child));
    let shown = look(&ctx, &mut panel, size);
    assert!(shown.contains(&("归属未知".into(), c.amber)));
    click_row(&ctx, &mut panel, child, "end");
    assert!(panel.dialog.is_none() && panel.next.is_none());
    let row = ctx.read_response(monitor::row_id(child, "row")).unwrap();
    row.request_focus();
    key_press(&ctx, &mut panel, Key::Delete, Modifiers::NONE);
    assert!(panel.dialog.is_none());
    assert!(panel.notice.take().unwrap().1.contains("归属未知"));
}

#[test]
fn searching_and_sorting_keep_every_button_with_its_process() {
    let ctx = Context::default();
    style::fonts(&ctx).unwrap();
    let mut panel = fixture();
    panel.page = Page::Processes;
    let groups = panel.report.groups.clone().unwrap();
    let find = |pid: u32| {
        let mut all = groups
            .iter()
            .flat_map(|g| std::iter::once(&g.main).chain(&g.others));
        all.find(|p| p.pid == pid).unwrap().clone()
    };
    let top = |ctx: &Context, p: &Process| {
        let shown = ctx.read_response(monitor::row_id(p, "row"));
        shown.map(|r| r.rect.top())
    };
    settle(&ctx, &mut panel);
    let (browser, probe) = (find(8012), find(3024));
    assert!(top(&ctx, &browser) < top(&ctx, &probe));
    for (label, first, second) in [("内存", 8120, 8012), ("名称", 8012, 8120)] {
        let title = ctx
            .read_response(Id::new(("monitor-sort", label)))
            .unwrap()
            .rect;
        click(&ctx, &mut panel, title.center());
        settle(&ctx, &mut panel);
        assert!(
            top(&ctx, &find(first)) < top(&ctx, &find(second)),
            "{label}"
        );
    }
    // A hidden child is found, together with the application it belongs to.
    key_press(&ctx, &mut panel, Key::F, Modifiers::COMMAND);
    frame(&ctx, &mut panel, vec![Event::Text("renderer".into())]);
    settle(&ctx, &mut panel);
    assert_eq!(panel.query, "renderer");
    assert!(top(&ctx, &browser).is_some() && top(&ctx, &probe).is_none());
    assert!(panel.expanded.is_empty());
    click_row(&ctx, &mut panel, &find(9042), "end");
    assert!(matches!(panel.dialog, Some(Dialog::End(ref t, _)) if t.process.pid == 9042));
}

#[test]
#[ignore = "interactive Windows desktop required, emits test screenshots"]
fn render_gallery() {
    let mut opts = options();
    opts.event_loop_builder = Some(Box::new(|b| {
        b.with_any_thread(true);
    }));
    eframe::run_native(
        "TunnelLatch Test",
        opts,
        Box::new(|cc| {
            style::fonts(&cc.egui_ctx)?;
            Ok(Box::new(Gallery(fixture(), 0, 0)))
        }),
    )
    .unwrap();
}
struct Gallery(Panel, usize, usize);
impl eframe::App for Gallery {
    fn clear_color(&self, visuals: &Visuals) -> [f32; 4] {
        style::backdrop(visuals)
    }

    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        let names = [
            "overview",
            "dark",
            "processes",
            "source",
            "settings",
            "add",
            "adapter",
            "offline",
            "picker",
            "children",
            "adapter-many",
            "source-many",
            "end-child",
            "loopback",
            "unknown",
            "blocked",
            "end",
            "entries",
        ];
        if self.1 >= names.len() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if self.2 == 0 {
            self.0 = fixture();
            match self.1 {
                0 => {
                    self.0 = grouped_fixture();
                    self.0
                        .expanded_families
                        .insert(self.0.report.groups.as_ref().unwrap()[0].main.path.clone());
                }
                1 => {
                    self.0 = multiple_families();
                    self.0.dark = true;
                }
                2 => {
                    self.0.page = Page::Processes;
                    self.0
                        .expanded
                        .insert(r"c:\apps\browser\browser.exe".into());
                }
                3 => self.0.dialog = Some(Dialog::Source(self.0.adapters[0].clone())),
                4 => self.0.page = Page::Settings,
                5 => self.0.report.policy = Some(Snapshot::default()),
                6 => self.0.dialog = Some(Dialog::Adapter),
                7 => {
                    self.0.report = Report {
                        error: "请运行 TunnelLatch 安装程序以安装后台服务".into(),
                        ..Default::default()
                    }
                }
                8 => {
                    let paths = [
                        (r"C:\Program Files\Google\Chrome\Application\chrome.exe", 12),
                        (r"D:\工作目录\测试程序 A\Example.exe", 1),
                        (r"C:\Program Files\Mozilla Firefox\firefox.exe", 4),
                        (
                            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                            6,
                        ),
                        (r"D:\Tools\Editor.exe", 1),
                    ];
                    self.0.picker = Some(picker::Picker {
                        apps: paths
                            .into_iter()
                            .map(|(path, n)| process::RunningApp {
                                path: path.into(),
                                pids: (1..=n).collect(),
                            })
                            .collect(),
                        ..Default::default()
                    });
                }
                9 => {
                    self.0 = grouped_fixture();
                    self.0.page = Page::Processes;
                    self.0
                        .expanded
                        .insert(self.0.report.groups.as_ref().unwrap()[0].root.clone());
                }
                10 | 11 => {
                    ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(830., 540.)));
                    let list = self.0.report.adapters.as_mut().unwrap();
                    let mut a = list[0].clone();
                    a.alias = "办公网络  ·  Virtual Adapter  /  Long virtual adapter name for layout testing  ·  多地址网卡".into();
                    a.addresses = (1..=16)
                        .map(|n| std::net::Ipv4Addr::new(192, 168, 118, 100 + n))
                        .collect();
                    list[0] = a.clone();
                    for i in 1..6 {
                        let mut next = a.clone();
                        next.alias = format!("Virtual Adapter {i}");
                        next.identity.guid = format!("12345678-0000-0000-0000-00001234567{i}");
                        next.addresses.truncate(1);
                        list.push(next);
                    }
                    self.0.dialog = Some(if self.1 == 10 {
                        Dialog::Adapter
                    } else {
                        Dialog::Source(a)
                    });
                }
                12 => {
                    self.0.page = Page::Processes;
                    let child = self.0.report.groups.as_ref().unwrap()[0].others[0].clone();
                    let owner = self.0.report.owners.get(&key(&child)).cloned();
                    self.0.dialog = Some(Dialog::End(only(child), owner));
                }
                13 | 14 => {
                    self.0 = grouped_fixture();
                    let s = self.0.report.policy.as_mut().unwrap();
                    let mut modes = vec![Default::default(); s.paths.len()];
                    modes[0] = "8080,9000".parse().unwrap();
                    modes[1] = "compatible".parse().unwrap();
                    s.loopback = modes;
                    s.loopback_granted = true;
                    if self.1 == 13 {
                        let path = s.paths[0].clone();
                        self.0.edit_loopback(&path);
                    } else {
                        self.0.report.groups = None;
                    }
                }
                15 => {
                    let s = self.0.report.policy.as_mut().unwrap();
                    s.granted = false;
                    s.reason = "所选网卡已断开".into();
                    self.0.report.adapters = Some(Vec::new());
                }
                17 => self.0.dialog = Some(Dialog::Launch(choice())),
                16 => {
                    self.0.page = Page::Processes;
                    let main = self.0.report.groups.as_ref().unwrap()[0].main.clone();
                    self.0.dialog = Some(Dialog::End(only(main), None));
                }
                _ => {}
            }
        }
        self.0.draw(ctx);
        self.2 += 1;
        if self.2 == 12 {
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(Default::default()));
        }
        ctx.input(|i| {
            for event in &i.events {
                if let Event::Screenshot { image, .. } = event {
                    let file = format!("../target/ui-{}.png", names[self.1]);
                    image::save_buffer(
                        file,
                        image.as_raw(),
                        image.width() as u32,
                        image.height() as u32,
                        image::ColorType::Rgba8,
                    )
                    .unwrap();
                    self.1 += 1;
                    self.2 = 0;
                }
            }
        });
        assert!(self.2 < 300, "No screenshot callback");
        ctx.request_repaint();
    }
}
