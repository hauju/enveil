use mongodb::options::ClientOptions;
use pilax_backend::{
    domain::{
        EnvironmentEntity, EnvironmentForCreate, FileEntity, NewProject, ProjectEntity,
        SecretEntity,
    },
    infrastructure::Database,
};
use reqwest::Client;

const DB_NAME: &str = "oxconf";
// const DB_COLLECTION_ENVIRONMENTS: &str = "environments";
// const DB_COLLECTION_PROJECTS: &str = "projects";
const PORT_KEY: &str = "PORT";

pub type Result<T> = core::result::Result<T, Error>;
pub type Error = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<()> {
    // let db_url = std::env::var("MONGO_DB_URL").unwrap();
    let db_url = "mongodb://root:example@localhost:27017/";
    let options = ClientOptions::parse(db_url).await.unwrap();
    let db_client = mongodb::Client::with_options(options).unwrap();
    // Clean database
    let db = db_client.database(DB_NAME);
    db.drop().await.unwrap();

    // Reqwest Client
    let port = match std::env::var(PORT_KEY) {
        Ok(val) => val,
        Err(_) => String::from("3000"),
    };
    let client = Client::new();

    // let db = db_client.database(DB_NAME);
    // let projects = db.collection::<ProjectEntity>("projects");
    // let environments = db.collection::<EnvironmentEntity>("environments");
    // let files = db.collection::<FileEntity>("files");
    // let secrets = db.collection::<SecretEntity>("secrets");

    // let db = Database::new(projects, environments, files, secrets);

    let request_body = NewProject {
        name: "My Project".to_string(),
        description: Some("My Project Description".to_string()),
    };
    let url = format!("http://127.0.0.1:{port}/projects");
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .json(&request_body)
        .send()
        .await;
    println!("{:?}", response);

    Ok(())
}
