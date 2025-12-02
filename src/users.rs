use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
    Argon2,
};

use axum::{
    extract::{FromRequestParts, State},
    http::request::Parts,
    Json, RequestPartsExt,
};
use axum_extra::{
    extract::{cookie::Cookie, PrivateCookieJar},
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use jsonwebtoken::{decode, encode, errors::Error, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

use crate::{db::run_in_pool, errors::AppError};

use diesel::prelude::*;

use crate::models::NewUser;

static SECRET: LazyLock<String> =
    LazyLock::new(|| std::env::var("JWT_SECRET").expect("JWT_SECRET must be set"));
static KEYS: LazyLock<Keys> = LazyLock::new(|| Keys::new(SECRET.as_bytes()));

pub const COOKIE_SECRET: [u8; 64] = [
    95, 82, 213, 165, 222, 217, 52, 48, 235, 159, 12, 173, 27, 51, 80, 104, 115, 18, 157, 59, 68,
    250, 94, 180, 99, 11, 149, 34, 90, 92, 188, 225, 166, 17, 245, 226, 95, 128, 22, 196, 219, 64,
    169, 230, 141, 208, 46, 106, 158, 247, 9, 69, 98, 9, 157, 65, 29, 245, 218, 228, 179, 35, 198,
    226,
];

fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    general_purpose::URL_SAFE_NO_PAD.encode(&bytes)
}

fn create_password_hash(
    raw_password: &str,
    salt: Option<&str>,
) -> Result<(String, String), AppError> {
    if raw_password.chars().count() < 6 {
        return Err(AppError::PasswordTooShort);
    }
    let salt_string: SaltString;
    match salt {
        Some(s) => {
            salt_string = SaltString::from_b64(s).map_err(|_| AppError::OtherPasswordError)?;
        }
        None => {
            salt_string = SaltString::generate(&mut OsRng);
        }
    }
    let argon2 = Argon2::default();

    let password_hash = argon2
        .hash_password(raw_password.as_bytes(), &salt_string)
        .map_err(|_| AppError::OtherPasswordError)?;

    Ok((password_hash.to_string(), salt_string.to_string()))
}

pub struct Keys {
    pub encoding: EncodingKey,
    pub decoding: DecodingKey,
}

impl Keys {
    fn new(secret: &[u8]) -> Self {
        Self {
            encoding: EncodingKey::from_secret(secret),
            decoding: DecodingKey::from_secret(secret),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    sub: String,
    company: String,
    exp: i64,
}

fn create_jwt_token(sub: &str) -> Result<String, Error> {
    let claims = Claims {
        sub: sub.to_owned(),
        company: "Digime".to_owned(),
        exp: Utc::now().timestamp() + 3600,
    };

    let token = encode(&Header::default(), &claims, &KEYS.encoding)?;

    Ok(token)
}

#[derive(Deserialize)]
pub struct CreateUser {
    email: String,
    password: String,
}

impl<S> FromRequestParts<S> for Claims
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let TypedHeader(Authorization(bearer)) = parts
            .extract::<TypedHeader<Authorization<Bearer>>>()
            .await
            .map_err(|_| AppError::InvalidToken)?;

        let token_data = decode::<Claims>(bearer.token(), &KEYS.decoding, &Validation::default())
            .map_err(|_| AppError::InvalidToken)?;

        Ok(token_data.claims)
    }
}

#[derive(Serialize)]
pub struct AuthBody {
    access_token: String,
    token_type: String,
}

impl AuthBody {
    fn new(access_token: String) -> Self {
        Self {
            access_token,
            token_type: "Bearer".to_string(),
        }
    }
}

fn create_token(sub: &str) -> Result<String, AppError> {
    let token = create_jwt_token(&sub).map_err(|_| AppError::TokenCreation)?;

    Ok(token)
}

pub async fn create_user(
    State(db_pool): State<deadpool_diesel::sqlite::Pool>,
    jar: PrivateCookieJar,
    Json(payload): Json<CreateUser>,
) -> Result<(PrivateCookieJar, Json<AuthBody>), AppError> {
    use crate::schema::users;

    let (password, salt) = create_password_hash(&payload.password, None)?;
    let refresh_token = generate_token();
    let updated_jar = jar.add(Cookie::new("secret", refresh_token.clone()));
    let new_user = NewUser {
        email: payload.email.to_lowercase(),
        password: password,
        salt: salt,
        refresh_token: refresh_token,
    };
    run_in_pool(&db_pool, |conn| {
        diesel::insert_into(users::table)
            .values(new_user)
            .execute(conn)
    })
    .await?;
    let token = create_token(&payload.email)?;

    Ok((updated_jar, Json(AuthBody::new(token))))
}

#[derive(Deserialize)]
pub struct LoginUser {
    email: String,
    password: String,
}

pub async fn auth_login(
    State(db_pool): State<deadpool_diesel::sqlite::Pool>,
    jar: PrivateCookieJar,
    Json(payload): Json<LoginUser>,
) -> Result<(PrivateCookieJar, Json<AuthBody>), AppError> {
    let email = payload.email.to_lowercase();
    let users = run_in_pool(&db_pool, |conn| {
        use crate::schema::users;
        users::table
            .select((users::password, users::salt))
            .filter(users::email.eq(email))
            .load::<(String, String)>(conn)
    })
    .await?;

    let password_hash = match users.as_slice() {
        [pw_and_salt] => pw_and_salt.clone(),
        [] => return Err(AppError::WrongCredentials),
        _ => {
            return Err(AppError::DbError(
                "Mutiple users with same token".to_string(),
            ))
        }
    };
    let (new_hash, _) = create_password_hash(&payload.password, Some(&password_hash.1))?;
    match new_hash == password_hash.0 {
        true => {
            let refresh_token = generate_token();
            let updated_jar = jar.add(Cookie::new("secret", refresh_token.clone()));
            let token = create_token(&payload.email)?;
            run_in_pool(&db_pool, move |conn| {
                use crate::schema::users;
                diesel::update(users::table)
                    .filter(users::email.eq(payload.email))
                    .set(users::refresh_token.eq(refresh_token))
                    .execute(conn)
            })
            .await?;
            Ok((updated_jar, Json(AuthBody::new(token))))
        }
        false => Err(AppError::WrongCredentials),
    }
}

pub async fn auth_refresh(
    State(db_pool): State<deadpool_diesel::sqlite::Pool>,
    jar: PrivateCookieJar,
) -> Result<(PrivateCookieJar, Json<AuthBody>), AppError> {
    let last_token = jar.get("secret").ok_or(AppError::MissingCredentials)?;
    let last_token_value = last_token.value().to_string();
    let users = run_in_pool(&db_pool, |conn| {
        use crate::schema::users;
        users::table
            .select((users::id, users::email))
            .filter(users::refresh_token.eq(last_token_value))
            .load::<(i32, String)>(conn)
    })
    .await?;

    let (id, email) = match users.as_slice() {
        [(user_id, user_email)] => (*user_id, user_email.clone()),
        [] => return Err(AppError::InvalidToken),
        _ => {
            return Err(AppError::DbError(
                "Mutiple users with same token".to_string(),
            ))
        }
    };
    let refresh_token = generate_token();
    let updated_jar = jar.add(Cookie::new("secret", refresh_token.clone()));
    run_in_pool(&db_pool, move |conn| {
        use crate::schema::users;
        diesel::update(users::table)
            .filter(users::id.eq(id))
            .set(users::refresh_token.eq(refresh_token))
            .execute(conn)
    })
    .await?;
    let token = create_token(&email)?;
    Ok((updated_jar, Json(AuthBody::new(token))))
}
