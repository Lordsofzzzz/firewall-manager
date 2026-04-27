use relm4::prelude::*;
use adw::prelude::*;
use std::sync::Arc;
use crate::backend::{AppState, BackendInfo};
use crate::ui::sidebar::ZoneSidebar;
use crate::ui::rules_view::{RulesView, RulesViewMsg};
use crate::ui::rule_editor::RuleEditor;

pub struct App {
    state: Arc<AppState>,
    backend_info: Option<BackendInfo>,
    sidebar_visible: bool,
    sidebar: Controller<ZoneSidebar>,
    rules_view: Controller<RulesView>,
    rule_editor: Controller<RuleEditor>,
    selected_zone: Option<String>,
}

#[derive(Debug)]
pub enum AppMsg {
    ToggleSidebar,
    Refresh,
    SelectZone(String),
    AddRule,
    RuleEditorClosed(Option<crate::models::Rule>),
    ShowToast(String),
    BackendInfoReceived(BackendInfo),
}

#[relm4::component(pub)]
impl Component for App {
    type Init = Arc<AppState>;
    type Input = AppMsg;
    type Output = ();
    type CommandOutput = AppMsg;

    view! {
        adw::ApplicationWindow {
            set_default_size: (900, 600),
            set_title: Some("Firewall Manager"),

        #[wrap(Some)]
        set_content = &adw::ToastOverlay {
            adw::Leaflet {
                set_can_unfold: model.sidebar_visible,

                    append = &adw::Bin {
                        set_width_request: 250,
                        #[wrap(Some)]
                        set_child = model.sidebar.widget(),
                    },

                    append = &gtk::Separator {
                        set_orientation: gtk::Orientation::Vertical,
                    },

                    append = &gtk::Box {
                        set_orientation: gtk::Orientation::Vertical,
                        set_hexpand: true,

                        append = &adw::HeaderBar {
                            pack_start = &gtk::ToggleButton {
                                set_icon_name: "sidebar-show-symbolic",
                                set_active: model.sidebar_visible,
                                connect_clicked => AppMsg::ToggleSidebar,
                            },

                            #[wrap(Some)]
                            set_title_widget = &adw::WindowTitle {
                                set_title: "Firewall Manager",
                                #[watch]
                                set_subtitle: model.selected_zone.as_deref().unwrap_or("No Zone Selected"),
                            },

                            pack_end = &gtk::Button {
                                set_icon_name: "view-refresh-symbolic",
                                connect_clicked => AppMsg::Refresh,
                                set_tooltip_text: Some("Refresh Configuration"),
                            },

                            pack_end = &gtk::Button {
                                set_icon_name: "list-add-symbolic",
                                add_css_class: "suggested-action",
                                connect_clicked => AppMsg::AddRule,
                                set_tooltip_text: Some("Add New Rule"),
                            },

                            pack_end = &gtk::MenuButton {
                                set_icon_name: "view-more-symbolic",
                            }
                        },

                        // Content Area
                        append = &gtk::Box {
                            set_orientation: gtk::Orientation::Vertical,
                            set_vexpand: true,
                            set_hexpand: true,

                            append = model.rules_view.widget(),
                        },

                        // Status Bar
                        append = &adw::Bin {
                            add_css_class: "card",
                            set_margin_all: 6,
                            #[wrap(Some)]
                            set_child = &gtk::CenterBox {
                                #[wrap(Some)]
                                set_start_widget = &gtk::Label {
                                    #[watch]
                                    set_label: &format!("Backend: {}", model.backend_info.as_ref().map(|i| i.name.as_str()).unwrap_or("Detecting...")),
                                    set_margin_start: 12,
                                    add_css_class: "caption",
                                },
                                #[wrap(Some)]
                                set_end_widget = &gtk::Label {
                                    set_label: "● Connected",
                                    set_margin_end: 12,
                                    add_css_class: "success",
                                    add_css_class: "caption",
                                },
                            }
                        }
                    }
                }
            }
        }
    }

    fn init(
        state: Self::Init,
        _root: Self::Root,
        sender: ComponentSender<Self>,
    ) -> ComponentParts<Self> {
        relm4::set_global_css(include_str!("style.css"));

        let sidebar = ZoneSidebar::builder()
            .launch(state.clone())
            .forward(sender.input_sender(), AppMsg::SelectZone);
        
        let rules_view = RulesView::builder()
            .launch(state.clone())
            .forward(sender.input_sender(), |msg| match msg {
                RulesViewMsg::TriggerAddRule => AppMsg::AddRule,
                _ => AppMsg::Refresh,
            });

        let rule_editor = RuleEditor::builder()
            .launch(crate::models::Rule::new())
            .forward(sender.input_sender(), AppMsg::RuleEditorClosed);

        let model = App {
            state: state.clone(),
            backend_info: None,
            sidebar_visible: true,
            sidebar,
            rules_view,
            rule_editor,
            selected_zone: None,
        };

        // Fetch backend info asynchronously
        let state_clone = state.clone();
        sender.command(move |out, _shutdown| async move {
            let info = state_clone.backend.info().await;
            out.send(AppMsg::BackendInfoReceived(info)).unwrap();
        });

        let widgets = view_output!();

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>, _root: &Self::Root) {
        match msg {
            AppMsg::ToggleSidebar => {
                self.sidebar_visible = !self.sidebar_visible;
            }
            AppMsg::Refresh => {
                self.sidebar.emit(crate::ui::sidebar::ZoneSidebarMsg::Refresh);
                if let Some(ref zone) = self.selected_zone {
                    self.rules_view.emit(crate::ui::rules_view::RulesViewMsg::LoadZone(zone.clone()));
                }
                sender.input(AppMsg::ShowToast("Refreshed configuration".to_string()));
            }
            AppMsg::SelectZone(zone) => {
                self.selected_zone = Some(zone.clone());
                self.rules_view.emit(crate::ui::rules_view::RulesViewMsg::LoadZone(zone));
            }
            AppMsg::AddRule => {
                self.rule_editor.widget().set_visible(true);
            }
            AppMsg::RuleEditorClosed(rule) => {
                self.rule_editor.widget().set_visible(false);
                if let Some(rule) = rule {
                    if let Some(ref zone) = self.selected_zone {
                        let state = self.state.clone();
                        let zone = zone.clone();
                        sender.command(move |out, _shutdown| async move {
                            match state.backend.add_rule(&rule, &zone).await {
                                Ok(_) => {
                                    out.send(AppMsg::Refresh).unwrap();
                                    out.send(AppMsg::ShowToast("Rule added successfully".to_string())).unwrap();
                                }
                                Err(e) => {
                                    out.send(AppMsg::ShowToast(format!("Error: {}", e))).unwrap();
                                }
                            }
                        });
                    }
                }
            }
            AppMsg::ShowToast(text) => {
                tracing::info!("{}", text);
            }
            AppMsg::BackendInfoReceived(info) => {
                self.backend_info = Some(info);
            }
        }
    }

    fn update_cmd(&mut self, msg: Self::CommandOutput, sender: ComponentSender<Self>, _root: &Self::Root) {
        sender.input(msg);
    }
}
