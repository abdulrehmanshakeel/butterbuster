use axum::body::Body;
use axum::http::{Request, StatusCode};
use butterbuster_api::{build_router, ApiState};
use http_body_util::BodyExt;
use tower::ServiceExt;

#[tokio::test]
async fn account_create_webhook_activation_and_max_5_devices() {
    let app = build_router(ApiState::new("test-webhook-secret"));

    // 1. Create anonymous 16-digit account code
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/create")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let code = body
        .split("\"account_code\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();

    // 2. Initially Free (pro_active = false)
    let st1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/status")
                .header("content-type", "application/json")
                .body(Body::from(format!("{{\"account_code\":\"{code}\"}}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(st1.status(), StatusCode::OK);
    let st1_body =
        String::from_utf8(st1.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(st1_body.contains("\"pro_active\":false"));

    // 3. Mock Google Play webhook activates Pro
    let wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/webhooks/play")
                .header("content-type", "application/json")
                .header("x-webhook-secret", "test-webhook-secret")
                .body(Body::from(format!(
                    "{{\"account_code\":\"{code}\",\"duration_days\":30}}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wh.status(), StatusCode::OK);
    let wh_body =
        String::from_utf8(wh.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(wh_body.contains("\"pro_active\":true"));

    // 4. Register up to 5 device public keys; 6th returns 409 Conflict
    for i in 1..=5 {
        let reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/device/register")
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        "{{\"account_code\":\"{code}\",\"device_pubkey\":\"pk-{i}\"}}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::OK);
    }
    let reg6 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/device/register")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    "{{\"account_code\":\"{code}\",\"device_pubkey\":\"pk-6\"}}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg6.status(), StatusCode::CONFLICT);
}
