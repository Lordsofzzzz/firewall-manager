use relm4::prelude::*;
use adw::prelude::*;
use std::sync::Arc;
use crate::backend::AppState;
use crate::models::Zone;

#[derive(Debug)]
pub enum ZoneSidebarMsg {
    Refresh,
    ZonesReceived(Vec<Zone>),
    SelectZone(String),
}

pub struct ZoneSidebar {
    state: Arc<AppState>,
    zones: FactoryVecDeque<ZoneItem>,
    selected_id: Option<String>,
}

#[derive(Debug)]
pub struct ZoneItem {
    zone: Zone,
    is_selected: bool,
}

#[relm4::factory(pub)]
impl FactoryComponent for ZoneItem {
    type Init = (Zone, bool);
    type Input = ();
    type Output = String;
    type CommandOutput = ();
    type ParentWidget = gtk::ListBox;

    fn init_model(init: Self::Init, _index: &DynamicIndex, _sender: FactorySender<Self>) -> Self {
        Self { 
            zone: init.0,
            is_selected: init.1,
        }
    }

    view! {
        #[root]
        adw::ActionRow {
            #[watch]
            set_title: &self.zone.name,
            set_activatable: true,
            #[watch]
            set_css_classes: if self.is_selected {
                &["zone-row", "zone-row-selected"]
            } else {
                &["zone-row"]
            },
            
            add_prefix = &gtk::Image {
                set_icon_name: Some("network-workgroup-symbolic"),
            },

            #[watch]
            set_subtitle: if self.is_selected { "Active Zone" } else { "" },

            connect_activated[sender, id = self.zone.name.clone()] => move |_| {
                let _ = sender.output(id.clone());
            }
        }
    }
}

#[relm4::component(pub)]
impl Component for ZoneSidebar {
    type Init = Arc<AppState>;
    type Input = ZoneSidebarMsg;
    type Output = String;
    type CommandOutput = Vec<Zone>;

    view! {
        gtk::Box {
            set_orientation: gtk::Orientation::Vertical,
            set_width_request: 250,
            add_css_class: "sidebar",

            append = &adw::HeaderBar {
                set_show_end_title_buttons: false,
                #[wrap(Some)]
                set_title_widget = &gtk::Label {
                    set_label: "Zones",
                    add_css_class: "heading",
                },
            },

            append = &gtk::ScrolledWindow {
                set_vexpand: true,
                #[wrap(Some)]
                set_child = &gtk::ListBox {
                    add_css_class: "navigation-sidebar",
                    #[local_ref]
                    zones_box -> gtk::ListBox {}
                }
            }
        }
    }

    fn init(
        state: Self::Init,
        _root: Self::Root,
        sender: ComponentSender<Self>,
    ) -> ComponentParts<Self> {
        let zones = FactoryVecDeque::builder()
            .launch(gtk::ListBox::default())
            .forward(sender.input_sender(), |msg| ZoneSidebarMsg::SelectZone(msg));

        let model = ZoneSidebar {
            state,
            zones,
            selected_id: None,
        };

        let zones_box = model.zones.widget();
        let widgets = view_output!();

        // Initial load
        sender.input(ZoneSidebarMsg::Refresh);

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: Self::Input, sender: ComponentSender<Self>, _root: &Self::Root) {
        match msg {
            ZoneSidebarMsg::Refresh => {
                let state = self.state.clone();
                sender.command(move |out, _shutdown| async move {
                    if let Ok(zones) = state.backend.list_zones().await {
                        out.send(zones).unwrap();
                    }
                });
            }
            ZoneSidebarMsg::ZonesReceived(zones) => {
                let mut guard = self.zones.guard();
                guard.clear();
                for zone in zones {
                    let is_selected = self.selected_id.as_ref() == Some(&zone.name);
                    guard.push_back((zone, is_selected));
                }
            }
            ZoneSidebarMsg::SelectZone(zone_id) => {
                if self.selected_id.as_ref() != Some(&zone_id) {
                    self.selected_id = Some(zone_id.clone());
                    // Efficiently update selection state
                    let mut guard = self.zones.guard();
                    for i in 0..guard.len() {
                        let item = guard.get_mut(i).unwrap();
                        item.is_selected = Some(&item.zone.name) == self.selected_id.as_ref();
                    }
                    sender.output(zone_id).unwrap();
                }
            }
        }
    }

    fn update_cmd(&mut self, message: Self::CommandOutput, sender: ComponentSender<Self>, _root: &Self::Root) {
        sender.input(ZoneSidebarMsg::ZonesReceived(message));
    }
}
