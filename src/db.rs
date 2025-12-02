use dotenvy::dotenv;
use std::env;

use crate::errors::AppError;

pub fn create_pool() -> deadpool_diesel::sqlite::Pool {
    dotenv().ok();

    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let manager =
        deadpool_diesel::sqlite::Manager::new(database_url, deadpool_diesel::Runtime::Tokio1);

    deadpool_diesel::sqlite::Pool::builder(manager)
        .build()
        .unwrap_or_else(|_| panic!("Error creating database pool"))
}

pub async fn run_in_pool<F, R>(db_pool: &deadpool_diesel::sqlite::Pool, f: F) -> Result<R, AppError>
where
    F: FnOnce(&mut diesel::sqlite::SqliteConnection) -> Result<R, diesel::result::Error>
        + Send
        + 'static,
    R: Send + 'static,
{
    let conn = db_pool
        .get()
        .await
        .map_err(|err| AppError::DbError(err.to_string()))?;

    conn.interact(f)
        .await
        .map_err(|err| AppError::DbError(err.to_string()))?
        .map_err(|err| AppError::DbError(err.to_string()))
}
