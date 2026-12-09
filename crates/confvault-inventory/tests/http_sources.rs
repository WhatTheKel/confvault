//! NetBox and LibreNMS against small mock HTTP servers.

use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use confvault_core::Drivers;
use confvault_inventory::{Context, fetch};
use confvault_store::Source;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

fn source(kind: &str, config: Value) -> Source {
    serde_json::from_value::<SourceShim>(json!({"kind": kind, "config": config}))
        .unwrap()
        .into()
}

// Source has no Deserialize; build it from the fields that matter.
#[derive(serde::Deserialize)]
struct SourceShim {
    kind: String,
    config: Value,
}
impl From<SourceShim> for Source {
    fn from(s: SourceShim) -> Source {
        Source {
            id: 1,
            name: "t".into(),
            kind: s.kind,
            config: s.config,
            has_secret: true,
            has_webhook_secret: false,
            syncing: false,
            enabled: true,
            interval_secs: 900,
            max_retire_percent: 50,
            next_sync_at: chrono::Utc::now(),
            last_sync_at: None,
            last_status: None,
            last_error: None,
            last_report: None,
            device_count: 0,
        }
    }
}

fn ctx() -> Context {
    Context {
        drivers: Arc::new(confvault_core::LiveDrivers::new(
            Drivers::builtin().unwrap(),
        )),
        sources_dir: std::env::temp_dir(),
    }
}

const TOTAL: usize = 2500;

fn nb_device(i: usize) -> Value {
    let platform = match i % 5 {
        0 => json!({"id": 1, "slug": "ios", "name": "IOS"}),
        1 => json!({"id": 2, "slug": "junos", "name": "Junos"}),
        2 => json!({"id": 3, "slug": "eos", "name": "EOS"}),
        3 => json!({"id": 4, "slug": "panos", "name": "PAN-OS"}),
        _ => Value::Null,
    };
    json!({
        "id": i,
        "name": format!("dev{i}"),
        "primary_ip": if i == 7 { Value::Null } else { json!({"address": format!("10.{}.{}.1/24", i / 256, i % 256)}) },
        "platform": platform,
        "site": {"id": i % 3, "slug": format!("site-{}", i % 3)},
        "role": {"slug": "access"},
        "custom_fields": {"backup_credential": if i.is_multiple_of(2) { json!("netops") } else { Value::Null }},
    })
}

async fn netbox(
    headers: HeaderMap,
    Query(q): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, StatusCode> {
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Token s3cret") {
        return Err(StatusCode::FORBIDDEN);
    }
    let q: HashMap<_, _> = q.into_iter().collect();
    assert_eq!(
        q.get("status").map(String::as_str),
        Some("active"),
        "default filter sent"
    );
    assert_eq!(q.get("exclude").map(String::as_str), Some("config_context"));
    assert_eq!(q.get("ordering").map(String::as_str), Some("id"));
    let limit: usize = q["limit"].parse().unwrap();
    let offset: usize = q["offset"].parse().unwrap();
    let results: Vec<Value> = (offset..TOTAL.min(offset + limit)).map(nb_device).collect();
    Ok(Json(
        json!({"count": TOTAL, "next": null, "previous": null, "results": results}),
    ))
}

#[tokio::test]
async fn netbox_pages_maps_and_reports() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let url = serve(Router::new().route("/api/dcim/devices/", get(netbox))).await;
    let src = source(
        "netbox",
        json!({"url": url, "credential_field": "cf:backup_credential", "driver_map": {"PANOS": "cisco_ios"}}),
    );
    let (devices, report) = fetch(&ctx(), &src, Some("s3cret")).await.unwrap();

    // 1/5 have no platform; dev7 has no IP (and platform junos? 7%5=2 -> eos).
    assert_eq!(
        devices.len(),
        TOTAL - TOTAL / 5 - 1,
        "{:?}",
        &report.skipped_items[..3]
    );
    assert_eq!(report.unmapped_platforms.get("(none)"), Some(&(TOTAL / 5)));
    assert!(
        report
            .skipped_items
            .iter()
            .any(|s| s.name == "dev7" && s.reason.contains("address"))
    );
    let d0 = devices.iter().find(|d| d.hostname == "dev0").unwrap();
    assert_eq!(
        (
            d0.host.as_str(),
            d0.driver.as_str(),
            d0.device_group.as_str()
        ),
        ("10.0.0.1", "cisco_ios", "site-0")
    );
    assert_eq!(
        (d0.credential.as_deref(), d0.source_ref.as_str()),
        (Some("netops"), "0")
    );
    let d3 = devices.iter().find(|d| d.hostname == "dev3").unwrap();
    assert_eq!(
        d3.driver, "cisco_ios",
        "driver_map matches case-insensitively"
    );
    assert_eq!(
        devices
            .iter()
            .find(|d| d.hostname == "dev1")
            .unwrap()
            .credential,
        None
    );
    // Every page arrived exactly once.
    let mut names: Vec<_> = devices.iter().map(|d| d.hostname.clone()).collect();
    names.dedup();
    assert_eq!(names.len(), devices.len());

    let err = fetch(&ctx(), &src, Some("wrong")).await.unwrap_err();
    assert!(err.to_string().contains("403"), "{err}");
}

async fn librenms(headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
    if headers.get("x-auth-token").and_then(|v| v.to_str().ok()) != Some("lnms") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(json!({"status": "ok", "count": 4, "devices": [
        {"device_id": 1, "hostname": "10.1.0.1", "sysName": "core1", "os": "iosxe", "location": "DC1", "disabled": 0, "ignore": 0},
        {"device_id": 2, "hostname": "10.1.0.2", "sysName": "", "os": "junos", "location": "DC2", "disabled": 0, "ignore": 0},
        {"device_id": 3, "hostname": "10.1.0.3", "sysName": "off", "os": "ios", "location": "DC1", "disabled": 1, "ignore": 0},
        {"device_id": 4, "hostname": "10.1.0.4", "sysName": "printer", "os": "printer", "location": "DC1", "disabled": 0, "ignore": 0},
    ]})))
}

#[tokio::test]
async fn librenms_maps_and_filters() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let url = serve(Router::new().route("/api/v0/devices", get(librenms))).await;
    let src = source("librenms", json!({"url": url}));
    let (devices, report) = fetch(&ctx(), &src, Some("lnms")).await.unwrap();
    let got: Vec<_> = devices
        .iter()
        .map(|d| {
            (
                d.hostname.as_str(),
                d.host.as_str(),
                d.driver.as_str(),
                d.device_group.as_str(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("core1", "10.1.0.1", "cisco_ios", "DC1"),
            ("10.1.0.2", "10.1.0.2", "juniper_junos", "DC2")
        ]
    );
    assert_eq!(report.unmapped_platforms.get("printer"), Some(&1));
}
