use dashboard::App;

fn main() {
    #[cfg(feature = "web")]
    {
        dioxus::launch(App);
    }

    #[cfg(feature = "server")]
    {
        // dioxus::launch(App);
        dashboard::infrastructure::server_start(App)
            .map_err(|e| tracing::error! {"Failed to start server: {:?}", e})
            .expect("Failed to start server");
    }
}
