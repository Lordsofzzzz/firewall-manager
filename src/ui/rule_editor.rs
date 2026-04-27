use relm4::prelude::*;
use adw::prelude::*;
use crate::models::{Rule, Protocol, RuleAction};

#[derive(Debug)]
pub enum RuleEditorMsg {
    Save,
    Cancel,
}

pub struct RuleEditor {
    pub rule: Rule,
}

#[relm4::component(pub)]
impl Component for RuleEditor {
    type Init = Rule;
    type Input = RuleEditorMsg;
    type Output = Option<Rule>;
    type CommandOutput = ();

    view! {
        adw::Window {
            set_title: Some("Edit Rule"),
            set_modal: true,
            set_resizable: false,
            set_default_size: (400, -1),

            gtk::Box {
                set_orientation: gtk::Orientation::Vertical,

                adw::HeaderBar {
                    pack_start = &gtk::Button {
                        set_label: "Cancel",
                        connect_clicked => RuleEditorMsg::Cancel,
                    },
                    pack_end = &gtk::Button {
                        set_label: "Save",
                        add_css_class: "suggested-action",
                        connect_clicked => RuleEditorMsg::Save,
                    },
                },

                adw::PreferencesPage {
                    adw::PreferencesGroup {
                        adw::ActionRow {
                            set_title: "Name",
                            add_suffix = &gtk::Entry {
                                set_text: model.rule.name.as_deref().unwrap_or(""),
                                set_valign: gtk::Align::Center,
                            },
                        },
                        adw::ComboRow {
                            set_title: "Protocol",
                            set_model: Some(&gtk::StringList::new(&["TCP", "UDP", "ICMP", "Any"])),
                            set_selected: match model.rule.protocol {
                                Protocol::Tcp => 0,
                                Protocol::Udp => 1,
                                Protocol::Icmp => 2,
                                Protocol::Any => 3,
                            },
                        },
                        adw::ActionRow {
                            set_title: "Destination Port",
                            add_suffix = &gtk::Entry {
                                set_text: model.rule.dst_port.as_deref().unwrap_or(""),
                                set_valign: gtk::Align::Center,
                            },
                        },
                        adw::ComboRow {
                            set_title: "Action",
                            set_model: Some(&gtk::StringList::new(&["Accept", "Drop", "Reject"])),
                            set_selected: match model.rule.action {
                                RuleAction::Accept => 0,
                                RuleAction::Drop => 1,
                                RuleAction::Reject => 2,
                                _ => 0,
                            },
                        },
                    }
                }
            }
        }
    }

    fn init(
        rule: Self::Init,
        _root: Self::Root,
        _sender: ComponentSender<Self>,
    ) -> ComponentParts<Self> {
        let model = RuleEditor { rule };
        let widgets = view_output!();
        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>, _root: &Self::Root) {
        match msg {
            RuleEditorMsg::Save => {
                sender.output(Some(self.rule.clone())).unwrap();
            }
            RuleEditorMsg::Cancel => {
                sender.output(None).unwrap();
            }
        }
    }
}
