//! The Certmesh destination shows what the daemon provides: the machine
//! state and its reason, the roster and the links, or "not a member".

use koi_ui::operator::{CertmeshLinkView, CertmeshView, CertmeshWaitingView};
use koi_ui::{
    Destination, EndpointActions, Links, OperatorActions, OperatorSnapshot, UiState, View,
};
use scraper::{Html, Selector};

fn page(certmesh: Option<CertmeshView>) -> Html {
    let operator = OperatorSnapshot {
        certmesh,
        ..Default::default()
    };
    let state = UiState {
        destination: Destination::PrivateSpace,
        ..Default::default()
    };
    Html::parse_document(&koi_ui::render_with_operator_state(
        View::Unavailable,
        Some(&operator),
        Links {
            refresh: None,
            endpoint_actions: EndpointActions::None,
            preference_actions: false,
            operator_actions: OperatorActions::Browser,
        },
        &state,
    ))
}

fn text(doc: &Html, query: &str) -> String {
    doc.select(&Selector::parse(query).unwrap())
        .map(|e| e.text().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn a_machine_with_no_mesh_says_it_is_not_a_member() {
    let doc = page(Some(CertmeshView {
        state: "outside".into(),
        state_reason: "Not a member: this machine has not been given a mesh".into(),
        ..Default::default()
    }));
    let section = text(&doc, "#private-space");
    assert!(section.contains("Not a member"), "{section}");
    assert!(section.contains("has not been given a mesh"));
    assert_eq!(text(&doc, ".certmesh-links"), "");
}

#[test]
fn a_member_shows_its_state_reason_roster_and_each_link_with_its_call_bits() {
    let doc = page(Some(CertmeshView {
        state: "member".into(),
        state_reason: "A member, joined with 1 of the other 2 members. 1 member cannot call \
                       this machine: it keeps its links by calling. If a firewall closes this \
                       machine's peer port to calls from the local network, open it"
            .into(),
        key: Some("ab".repeat(32)),
        roster: Some("cd".repeat(32)),
        epoch: Some(0),
        number: Some(3),
        freshness_reason: Some("Fresh: signed or stamped within the window".into()),
        keeper: true,
        listener: Some("0.0.0.0:5642".into()),
        links: vec![
            CertmeshLinkView {
                name: "b".into(),
                key: "11".repeat(32),
                state: "joined".into(),
                address: Some("192.0.2.2:5642".into()),
                answered: true,
                peer_answered: Some(false),
            },
            CertmeshLinkView {
                name: "c".into(),
                key: "22".repeat(32),
                state: "calling".into(),
                address: None,
                answered: false,
                peer_answered: None,
            },
        ],
        account: "koi (uid 990)".into(),
        protects: vec!["No security key co-signs changes.".into()],
        can_take_over: vec!["Anyone holding the 24 recovery words can take over the mesh".into()],
        ..Default::default()
    }));
    assert_eq!(text(&doc, "#certmesh-state"), "Member");
    // Gate 3: status says what protects the mesh and what can take it over.
    let protection = text(&doc, ".certmesh-protection");
    assert!(
        protection.contains("No security key") && protection.contains("24 recovery words"),
        "{protection}"
    );
    assert!(text(&doc, ".certmesh-reason").contains("open it"));
    let facts = text(&doc, ".certmesh-facts");
    assert!(
        facts.contains("Number 3, epoch 0") && facts.contains("Keeper"),
        "{facts}"
    );
    let rows: Vec<String> = Html::parse_document(&doc.html())
        .select(&Selector::parse("tr.certmesh-link").unwrap())
        .map(|r| r.text().collect())
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].contains("joined") && rows[0].contains("It cannot call this machine."));
    assert!(rows[1].contains("unknown") && rows[1].contains("No answer from here."));
}

/// Gate 4: the UI shows the waiting list read-only. Each request with the
/// address it came from and whether its peer port answers, and nothing on
/// the page can admit one.
#[test]
fn a_keeper_shows_the_waiting_list_read_only() {
    let doc = page(Some(CertmeshView {
        state: "member".into(),
        window_deadline_ms: Some(1),
        waiting: vec![CertmeshWaitingView {
            name: "nas".into(),
            from: "192.0.2.9".into(),
            port_answers: false,
            fingerprint: "ef".repeat(32),
            invite: true,
        }],
        ..Default::default()
    }));
    let waiting = text(&doc, ".certmesh-waiting");
    assert!(
        waiting.contains("nas")
            && waiting.contains("192.0.2.9")
            && waiting.contains("Does not answer"),
        "{waiting}"
    );
    let controls = Selector::parse(
        ".certmesh-waiting form, .certmesh-waiting button, .certmesh-waiting input",
    )
    .unwrap();
    assert_eq!(doc.select(&controls).count(), 0);
}
