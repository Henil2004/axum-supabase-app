// main.rs
use axum::{
    extract::Json,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use serde::{Deserialize, Serialize};
use dotenvy::dotenv;
use std::env;
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use rand::rngs::OsRng;
use reqwest::Client;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header as JwtHeader, Validation};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, Duration};
use uuid::Uuid;
use base64::{engine::general_purpose, Engine as _};

#[derive(Deserialize)]
struct RegisterPayload {
    email: String,
    password: String,
    full_name: Option<String>,
    role: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct LoginPayload {
    email: String,
    password: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct JwtClaims {
    sub: String,
    role: String,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct AskPayload {
    question: String,
    // either provide image_base64 (upload to Supabase) OR image_url (public URL)
    image_base64: Option<String>,
    image_url: Option<String>,
}

#[derive(Serialize)]
struct AskResponse {
    answer: String,
    image_url: Option<String>,
}

#[derive(Deserialize)]
struct PromotePayload {
    user_id: String,
    new_role: String, // "admin" / "manager" / "employee"
}

#[derive(Deserialize)]
struct DeletePayload {
    user_id: String,
}

#[tokio::main]
async fn main() {
    dotenv().ok();

    let app = Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/ask", post(ask))
        .route("/logout", post(logout))
        .route("/list_users", post(list_users))
        .route("/promote_user", post(promote_user))
        .route("/delete_user", post(delete_user));

    let addr: std::net::SocketAddr = "0.0.0.0:3000".parse().unwrap();
    println!("Server listening on {}", addr);

    hyper::Server::bind(&addr)
        .serve(app.into_make_service())
        .await
        .unwrap();
}

// ----------------- Helpers -----------------

fn extract_token(headers: &HeaderMap) -> Result<String, (StatusCode, String)> {
    let hdr = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "Missing Authorization header".to_string()))?;
    if !hdr.starts_with("Bearer ") {
        return Err((StatusCode::UNAUTHORIZED, "Invalid Authorization".to_string()));
    }
    Ok(hdr.trim_start_matches("Bearer ").trim().to_string())
}

fn decode_token(token: &str) -> Result<JwtClaims, (StatusCode, String)> {
    let jwt_secret = env::var("JWT_SECRET").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "JWT_SECRET missing".to_string()))?;
    decode::<JwtClaims>(
        token,
        &DecodingKey::from_secret(jwt_secret.as_bytes()),
        &Validation::default(),
    )
    .map(|d| d.claims)
    .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid token".to_string()))
}

async fn is_token_revoked(client: &Client, supabase_url: &str, service_key: &str, token: &str) -> Result<bool, (StatusCode, String)> {
    // Query revoked_tokens where token = eq.<token>
    let q = format!("{}/rest/v1/revoked_tokens?token=eq.{}", supabase_url, urlencoding::encode(token));
    let res = client.get(&q)
        .header("apikey", service_key)
        .header("Authorization", format!("Bearer {}", service_key))
        .send()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("reqwest error: {}", e)))?;

    if !res.status().is_success() {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Supabase error: {}", res.status())));
    }
    let body = res.text().await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(v.as_array().map(|a| !a.is_empty()).unwrap_or(false))
}

// ----------------- Register -----------------

async fn register(Json(payload): Json<RegisterPayload>) -> impl IntoResponse {
    if payload.email.trim().is_empty() || payload.password.len() < 8 {
        return (StatusCode::BAD_REQUEST, "invalid input").into_response();
    }

    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let password_hash = match argon2.hash_password(payload.password.as_bytes(), &salt) {
        Ok(ph) => ph.to_string(),
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "hash error").into_response(),
    };

    // role decide करो
    let role = payload.role.clone().unwrap_or("employee".to_string());

    let supabase_url = env::var("SUPABASE_URL").expect("SUPABASE_URL missing");
    let service_key = env::var("SUPABASE_SERVICE_KEY").expect("SUPABASE_SERVICE_KEY missing");
    let client = Client::new();

    let record = serde_json::json!({
        "email": payload.email,
        "password_hash": password_hash,
        "full_name": payload.full_name,
        "role": role
    });

    let res = client.post(format!("{}/rest/v1/users", supabase_url))
        .header("apikey", &service_key)
        .header("Authorization", format!("Bearer {}", &service_key))
        .header("Prefer", "return=representation")
        .json(&record)
        .send()
        .await;

    match res {
        Ok(r) => {
            if r.status().is_success() {
                (StatusCode::CREATED, "registered").into_response()
            } else {
                let txt = r.text().await.unwrap_or_default();
                eprintln!("supabase insert failed: {}", txt);
                (StatusCode::INTERNAL_SERVER_ERROR, "db insert failed").into_response()
            }
        }
        Err(e) => {
            eprintln!("reqwest error: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "request failed").into_response()
        }
    }
}

// ----------------- Login -----------------

async fn login(Json(payload): Json<LoginPayload>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let supabase_url = env::var("SUPABASE_URL").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_URL missing".to_string()))?;
    let service_key = env::var("SUPABASE_SERVICE_KEY").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_SERVICE_KEY missing".to_string()))?;
    let client = Client::new();

    let url = format!(
        "{}/rest/v1/users?email=eq.{}&select=id,email,password_hash,full_name,role",
        supabase_url,
        urlencoding::encode(&payload.email)
    );

    let res = client.get(&url)
        .header("apikey", &service_key)
        .header("Authorization", format!("Bearer {}", &service_key))
        .send()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if !res.status().is_success() {
        return Err((StatusCode::UNAUTHORIZED, "invalid credentials".to_string()));
    }

    let body = res.text().await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let user_row: serde_json::Value = serde_json::from_str(&body).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let user = user_row.as_array().and_then(|arr| arr.get(0)).cloned().ok_or((StatusCode::UNAUTHORIZED, "invalid credentials".to_string()))?;

    let password_hash = user.get("password_hash").and_then(|v| v.as_str()).unwrap_or("");
    let parsed = PasswordHash::new(password_hash).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "password parse error".to_string()))?;
    let argon2 = Argon2::default();
    argon2.verify_password(payload.password.as_bytes(), &parsed).map_err(|_| (StatusCode::UNAUTHORIZED, "invalid credentials".to_string()))?;

    let jwt_secret = env::var("JWT_SECRET").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "JWT_SECRET missing".to_string()))?;
    let now = OffsetDateTime::now_utc();
    let exp = now + Duration::seconds(env::var("JWT_EXP_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(3600));
    let sub = user.get("id").and_then(|v| v.as_str()).unwrap_or(&Uuid::new_v4().to_string()).to_string();
    let role = user.get("role").and_then(|v| v.as_str()).unwrap_or("employee").to_string();

    let claims = JwtClaims {
        sub,
        role: role.clone(),
        iat: now.unix_timestamp(),
        exp: exp.unix_timestamp(),
    };

    let token = encode(&JwtHeader::default(), &claims, &EncodingKey::from_secret(jwt_secret.as_bytes()))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("jwt encode error: {}", e)))?;

    let resp_body = serde_json::json!({
        "access_token": token,
        "token_type": "bearer",
        "role": role,
        "expires_in": exp.unix_timestamp()
    });

    Ok((StatusCode::OK, Json(resp_body)).into_response())
}

// ----------------- Logout -----------------

async fn logout(headers: HeaderMap, Json(_payload): Json<serde_json::Value>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let token = extract_token(&headers)?;
    let supabase_url = env::var("SUPABASE_URL").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_URL missing".to_string()))?;
    let service_key = env::var("SUPABASE_SERVICE_KEY").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_SERVICE_KEY missing".to_string()))?;
    let client = Client::new();

    // Save token to revoked_tokens table with RFC3339 timestamp
    let revoked_at = OffsetDateTime::now_utc().format(&Rfc3339).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let record = serde_json::json!({
        "token": token,
        "revoked_at": revoked_at
    });

    let res = client.post(format!("{}/rest/v1/revoked_tokens", supabase_url))
        .header("apikey", &service_key)
        .header("Authorization", format!("Bearer {}", &service_key))
        .header("Prefer", "return=representation")
        .json(&record)
        .send()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if res.status().is_success() {
        Ok((StatusCode::OK, "Logged out").into_response())
    } else {
        let txt = res.text().await.unwrap_or_default();
        Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to revoke token: {}", txt)))
    }
}

// ----------------- Ask (Gemini + optional image upload) -----------------

async fn ask(headers: HeaderMap, Json(payload): Json<AskPayload>) -> Result<impl IntoResponse, (StatusCode, String)> {
    // auth
    let token = extract_token(&headers)?;
    let claims = decode_token(&token)?;

    // check revoked
    let supabase_url = env::var("SUPABASE_URL").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_URL missing".to_string()))?;
    let service_key = env::var("SUPABASE_SERVICE_KEY").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_SERVICE_KEY missing".to_string()))?;
    let client = Client::new();

    if is_token_revoked(&client, &supabase_url, &service_key, &token).await? {
        return Err((StatusCode::UNAUTHORIZED, "Token revoked".to_string()));
    }

    // handle optional image_base64 upload -> store in Supabase storage (public path)
    let mut final_image_url: Option<String> = None;
    if let Some(img_b64) = &payload.image_base64 {
        if let Ok(bytes) = general_purpose::STANDARD.decode(img_b64) {
            let filename = format!("{}.png", Uuid::new_v4());
            let upload_url = format!("{}/storage/v1/object/images/{}", supabase_url, filename);

            let upload_res = client.put(&upload_url)
                .header("apikey", &service_key)
                .header("Authorization", format!("Bearer {}", &service_key))
                .header("Content-Type", "image/png")
                .body(bytes)
                .send()
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("upload error: {}", e)))?;

            if upload_res.status().is_success() {
                final_image_url = Some(format!("{}/storage/v1/object/public/images/{}", supabase_url, filename));
            } else {
                let txt = upload_res.text().await.unwrap_or_default();
                return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("upload failed: {}", txt)));
            }
        }
    } else if let Some(url) = &payload.image_url {
        final_image_url = Some(url.clone());
    }

    // Gemini API call (same model)
    let gemini_key = env::var("GEMINI_API_KEY").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "GEMINI_API_KEY missing".to_string()))?;
    // Build content parts: text + optional inline_data (we'll pass image as inline_data if base64 was provided)
    let mut parts = vec![serde_json::json!({ "text": payload.question })];
    if let Some(img_b64) = &payload.image_base64 {
        // pass inline_data
        parts.push(serde_json::json!({
            "inline_data": {
                "mime_type": "image/png",
                "data": img_b64
            }
        }));
    } else if let Some(url) = &final_image_url {
        // pass file/url if available
        parts.push(serde_json::json!({
            "file_data": {
                "file_uri": url,
                "mime_type": "image/png"
            }
        }));
    }

    let gemini_req = serde_json::json!({
        "contents": [{ "parts": parts }]
    });

    let gemini_url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={}",
        gemini_key
    );

    let gres = client.post(&gemini_url).json(&gemini_req).send().await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("gemini req error: {}", e)))?;
    let answer_text = if gres.status().is_success() {
        let body: serde_json::Value = gres.json().await.unwrap_or_default();
        body["candidates"][0]["content"]["parts"][0]["text"].as_str().unwrap_or("No answer").to_string()
    } else {
        format!("Gemini request failed: {}", gres.status())
    };

    // Save question into Supabase questions table
    let question_record = serde_json::json!({
        "user_id": claims.sub,
        "question": payload.question,
        "answer": answer_text,
        "image_url": final_image_url.clone()
    });

    let insert_res = client.post(format!("{}/rest/v1/questions", supabase_url))
        .header("apikey", &service_key)
        .header("Authorization", format!("Bearer {}", &service_key))
        .header("Prefer", "return=representation")
        .json(&question_record)
        .send()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db insert error: {}", e)))?;

    if !insert_res.status().is_success() {
        let txt = insert_res.text().await.unwrap_or_default();
        // not fatal for the user answer, just log and continue
        eprintln!("Supabase insert failed: {}", txt);
    }

    let resp = AskResponse { answer: answer_text, image_url: final_image_url };
    Ok((StatusCode::OK, Json(resp)).into_response())
}

// ----------------- Admin endpoints -----------------

async fn list_users(headers: HeaderMap) -> Result<impl IntoResponse, (StatusCode, String)> {
    let token = extract_token(&headers)?;
    let claims = decode_token(&token)?;

    if claims.role != "admin" {
        return Err((StatusCode::FORBIDDEN, "Admins only".to_string()));
    }

    let supabase_url = env::var("SUPABASE_URL").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_URL missing".to_string()))?;
    let service_key = env::var("SUPABASE_SERVICE_KEY").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_SERVICE_KEY missing".to_string()))?;
    let client = Client::new();

    let res = client.get(format!("{}/rest/v1/users?select=id,email,full_name,role,created_at", supabase_url))
        .header("apikey", &service_key)
        .header("Authorization", format!("Bearer {}", &service_key))
        .send()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if res.status().is_success() {
        let v = res.json::<serde_json::Value>().await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Ok((StatusCode::OK, Json(v)).into_response())
    } else {
        let txt = res.text().await.unwrap_or_default();
        Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Supabase error: {}", txt)))
    }
}

async fn promote_user(headers: HeaderMap, Json(payload): Json<PromotePayload>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let token = extract_token(&headers)?;
    let claims = decode_token(&token)?;
    if claims.role != "admin" {
        return Err((StatusCode::FORBIDDEN, "Admins only".to_string()));
    }

    let supabase_url = env::var("SUPABASE_URL").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_URL missing".to_string()))?;
    let service_key = env::var("SUPABASE_SERVICE_KEY").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_SERVICE_KEY missing".to_string()))?;
    let client = Client::new();

    let url = format!("{}/rest/v1/users?id=eq.{}", supabase_url, urlencoding::encode(&payload.user_id));
    let body = serde_json::json!({ "role": payload.new_role });

    let res = client.patch(&url)
        .header("apikey", &service_key)
        .header("Authorization", format!("Bearer {}", &service_key))
        .json(&body)
        .send()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if res.status().is_success() {
        Ok((StatusCode::OK, "Role updated").into_response())
    } else {
        let txt = res.text().await.unwrap_or_default();
        Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Supabase error: {}", txt)))
    }
}

async fn delete_user(headers: HeaderMap, Json(payload): Json<DeletePayload>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let token = extract_token(&headers)?;
    let claims = decode_token(&token)?;
    if claims.role != "admin" {
        return Err((StatusCode::FORBIDDEN, "Admins only".to_string()));
    }

    let supabase_url = env::var("SUPABASE_URL").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_URL missing".to_string()))?;
    let service_key = env::var("SUPABASE_SERVICE_KEY").map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "SUPABASE_SERVICE_KEY missing".to_string()))?;
    let client = Client::new();

    let url = format!("{}/rest/v1/users?id=eq.{}", supabase_url, urlencoding::encode(&payload.user_id));
    let res = client.delete(&url)
        .header("apikey", &service_key)
        .header("Authorization", format!("Bearer {}", &service_key))
        .send()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if res.status().is_success() {
        Ok((StatusCode::OK, "User deleted").into_response())
    } else {
        let txt = res.text().await.unwrap_or_default();
        Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Supabase error: {}", txt)))
    }
}
