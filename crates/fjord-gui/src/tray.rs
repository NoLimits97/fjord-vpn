//! Системный трей Windows с иконкой полярной лисички Fjord.
//! Позволяет сворачивать окно в трей, оставляя VPN работать в фоне с минимальным расходом RAM.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    TogglePower,
    ToggleSystemProxy,
    Quit,
}

#[cfg(windows)]
mod imp {
    use super::TrayAction;
    use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    const ICON_RGBA: &[u8] = include_bytes!("../assets/fjord-tray.rgba");

    pub struct TrayController {
        _tray: TrayIcon,
        items: [MenuItem; 4],
        id_show: MenuId,
        id_power: MenuId,
        id_sysproxy: MenuId,
        id_quit: MenuId,
    }

    impl TrayController {
        pub fn new() -> Result<Self, String> {
            let icon = Icon::from_rgba(ICON_RGBA.to_vec(), 32, 32)
                .map_err(|e| format!("иконка трея: {e}"))?;

            let menu = Menu::new();
            let item_show = MenuItem::new("Открыть Fjord VPN", true, None);
            let item_power = MenuItem::new("Подключить / Отключить", true, None);
            let item_sysproxy = MenuItem::new("Системный прокси Windows", true, None);
            let item_quit = MenuItem::new("Выход", true, None);

            let id_show = item_show.id().clone();
            let id_power = item_power.id().clone();
            let id_sysproxy = item_sysproxy.id().clone();
            let id_quit = item_quit.id().clone();

            let _ = menu.append(&item_show);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_power);
            let _ = menu.append(&item_sysproxy);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_quit);

            let tray = TrayIconBuilder::new()
                .with_tooltip("Fjord VPN")
                .with_icon(icon)
                .with_menu(Box::new(menu))
                .build()
                .map_err(|e| format!("системный трей: {e}"))?;

            Ok(Self {
                _tray: tray,
                items: [item_show, item_power, item_sysproxy, item_quit],
                id_show,
                id_power,
                id_sysproxy,
                id_quit,
            })
        }

        pub fn set_language(&self, en: bool) {
            let titles = if en {
                [
                    "Open Fjord VPN",
                    "Connect / Disconnect",
                    "Windows system proxy",
                    "Quit",
                ]
            } else {
                [
                    "Открыть Fjord VPN",
                    "Подключить / Отключить",
                    "Системный прокси Windows",
                    "Выход",
                ]
            };
            for (item, title) in self.items.iter().zip(titles) {
                item.set_text(title);
            }
        }

        pub fn poll_actions(&self) -> Vec<TrayAction> {
            let mut out = Vec::new();
            while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = ev
                {
                    out.push(TrayAction::ShowWindow);
                }
            }
            while let Ok(ev) = MenuEvent::receiver().try_recv() {
                if ev.id == self.id_show {
                    out.push(TrayAction::ShowWindow);
                } else if ev.id == self.id_power {
                    out.push(TrayAction::TogglePower);
                } else if ev.id == self.id_sysproxy {
                    out.push(TrayAction::ToggleSystemProxy);
                } else if ev.id == self.id_quit {
                    out.push(TrayAction::Quit);
                }
            }
            out
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::TrayAction;
    pub struct TrayController;
    impl TrayController {
        pub fn set_language(&self, _en: bool) {}
    }
    impl TrayController {
        pub fn new() -> Result<Self, String> {
            Err("системный трей поддерживается только на Windows".into())
        }
        pub fn poll_actions(&self) -> Vec<TrayAction> {
            Vec::new()
        }
    }
}

pub use imp::TrayController;
