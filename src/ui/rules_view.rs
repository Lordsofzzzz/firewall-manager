use relm4::prelude::*;
use adw::prelude::*;
use std::sync::Arc;
use crate::backend::AppState;
use crate::models::Rule;

#[derive(Debug)]
pub enum RulesViewMsg {
    LoadZone(String),
    RulesReceived(Vec<Rule>),
    ToggleRule(String, bool),
    DeleteRule(String),
    EditRule(String),
    TriggerAddRule,
}

pub struct RulesView {
    state: Arc<AppState>,
    rules: FactoryVecDeque<RuleItem>,
    current_zone: Option<String>,
}

#[derive(Debug)]
pub struct RuleItem {
    rule: Rule,
}

#[relm4::factory(pub)]
impl FactoryComponent for RuleItem {
    type Init = Rule;
    type Input = ();
    type Output = RulesViewMsg;
    type CommandOutput = ();
    type ParentWidget = gtk::ListBox;

    fn init_model(rule: Self::Init, _index: &DynamicIndex, _sender: FactorySender<Self>) -> Self {
        Self { rule }
    }

    view! {
        #[root]
        adw::ActionRow {
            #[watch]
            set_title: self.rule.name.as_deref().unwrap_or("Unnamed Rule"),
            #[watch]
            set_subtitle: &format!("{} → {}:{}", self.rule.protocol, self.rule.dst_addr.as_deref().unwrap_or("*"), self.rule.dst_port.as_deref().unwrap_or("*")),
            set_activatable: false,
            set_selectable: false,

            add_prefix = &gtk::Image {
                #[watch]
                set_icon_name: Some(match self.rule.action {
                    crate::models::RuleAction::Accept => "emblem-ok-symbolic",
                    crate::models::RuleAction::Drop | crate::models::RuleAction::Reject => "dialog-error-symbolic",
                    _ => "dialog-information-symbolic",
                }),
                #[watch]
                add_css_class: match self.rule.action {
                    crate::models::RuleAction::Accept => "success",
                    crate::models::RuleAction::Drop | crate::models::RuleAction::Reject => "error",
                    _ => "warning",
                },
            },

            add_suffix = &gtk::Switch {
                #[watch]
                set_active: self.rule.enabled,
                set_valign: gtk::Align::Center,
                connect_state_set[sender, id = self.rule.id.clone()] => move |_, state| {
                    let _ = sender.output(RulesViewMsg::ToggleRule(id.clone(), state));
                    glib::Propagation::Proceed
                }
            },

            add_suffix = &gtk::Button {
                set_icon_name: "edit-symbolic",
                add_css_class: "flat",
                set_valign: gtk::Align::Center,
                set_tooltip_text: Some("Edit Rule"),
                connect_clicked[sender, id = self.rule.id.clone()] => move |_| {
                    let _ = sender.output(RulesViewMsg::EditRule(id.clone()));
                }
            },

            add_suffix = &gtk::Button {
                set_icon_name: "user-trash-symbolic",
                add_css_class: "flat",
                set_valign: gtk::Align::Center,
                set_tooltip_text: Some("Delete Rule"),
                connect_clicked[sender, id = self.rule.id.clone()] => move |_| {
                    let _ = sender.output(RulesViewMsg::DeleteRule(id.clone()));
                }
            }
        }
    }
}

#[relm4::component(pub)]
impl Component for RulesView {
    type Init = Arc<AppState>;
    type Input = RulesViewMsg;
    type Output = RulesViewMsg;
    type CommandOutput = Vec<Rule>;

    view! {
        gtk::Box {
            set_orientation: gtk::Orientation::Vertical,
            set_vexpand: true,
            set_hexpand: true,

            append = &adw::StatusPage {
                set_title: "No Rules Found",
                #[watch]
                set_description: Some(if model.current_zone.is_some() { 
                    "There are no rules in this zone yet." 
                } else { 
                    "Select a zone from the sidebar to view its firewall rules." 
                }),
                set_icon_name: Some("security-low-symbolic"),
                set_vexpand: true,
                #[watch]
                set_visible: model.rules.is_empty(),
                
                #[wrap(Some)]
                set_child = &gtk::Button {
                    set_label: "Add First Rule",
                    set_halign: gtk::Align::Center,
                    add_css_class: "suggested-action",
                    #[watch]
                    set_visible: model.current_zone.is_some(),
                    connect_clicked => RulesViewMsg::TriggerAddRule,
                }
            },

            append = &gtk::ScrolledWindow {
                set_vexpand: true,
                #[watch]
                set_visible: !model.rules.is_empty(),
                
                #[wrap(Some)]
                set_child = &gtk::ListBox {
                    add_css_class: "boxed-list",
                    set_margin_all: 12,
                    #[local_ref]
                    rules_box -> gtk::ListBox {}
                }
            }
        }
    }

    fn init(
        state: Self::Init,
        _root: Self::Root,
        sender: ComponentSender<Self>,
    ) -> ComponentParts<Self> {
        let rules = FactoryVecDeque::builder()
            .launch(gtk::ListBox::default())
            .forward(sender.input_sender(), |msg| msg);

        let model = RulesView {
            state,
            rules,
            current_zone: None,
        };

        let rules_box = model.rules.widget();
        let widgets = view_output!();

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>, _root: &Self::Root) {
        match msg {
            RulesViewMsg::LoadZone(zone_id) => {
                self.current_zone = Some(zone_id.clone());
                let state = self.state.clone();
                sender.command(move |out, _shutdown| async move {
                    if let Ok(rules) = state.backend.list_rules(Some(&zone_id)).await {
                        out.send(rules).unwrap();
                    }
                });
            }
            RulesViewMsg::RulesReceived(rules) => {
                let mut guard = self.rules.guard();
                guard.clear();
                for rule in rules {
                    guard.push_back(rule);
                }
            }
            RulesViewMsg::ToggleRule(id, enabled) => {
                let state = self.state.clone();
                sender.command(move |_out, _shutdown| async move {
                    let _ = state.backend.set_rule_enabled(&id, enabled).await;
                });
            }
            RulesViewMsg::DeleteRule(id) => {
                let state = self.state.clone();
                let zone = self.current_zone.clone();
                sender.command(move |out, _shutdown| async move {
                    if let Ok(_) = state.backend.delete_rule(&id).await {
                         if let Some(zone_id) = zone {
                             if let Ok(rules) = state.backend.list_rules(Some(&zone_id)).await {
                                 out.send(rules).unwrap();
                             }
                         }
                    }
                });
            }
            RulesViewMsg::EditRule(_id) => {
                // TODO: Implement editing
            }
            RulesViewMsg::TriggerAddRule => {
                let _ = sender.output(RulesViewMsg::TriggerAddRule);
            }
        }
    }

    fn update_cmd(&mut self, message: Self::CommandOutput, sender: ComponentSender<Self>, _root: &Self::Root) {
        sender.input(RulesViewMsg::RulesReceived(message));
    }
}
