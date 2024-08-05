use crate::infrastructure::Database;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
}
