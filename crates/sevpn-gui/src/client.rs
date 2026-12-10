//! Calls to the sevpnd daemon (run on relm4's tokio runtime).

use sevpn_core::api::{ConnectionSummary, Manager1Proxy, SevpnError, Status};
use tokio::sync::OnceCell;

static BUS: OnceCell<zbus::Connection> = OnceCell::const_new();

async fn bus() -> Result<&'static zbus::Connection, SevpnError> {
    BUS.get_or_try_init(|| async {
        // SEVPN_BUS=session talks to a development daemon started with `sevpnd --session`.
        if std::env::var("SEVPN_BUS").as_deref() == Ok("session") {
            zbus::Connection::session().await
        } else {
            zbus::Connection::system().await
        }
    })
    .await
    .map_err(SevpnError::ZBus)
}

pub async fn proxy() -> Result<Manager1Proxy<'static>, SevpnError> {
    Manager1Proxy::new(bus().await?).await.map_err(SevpnError::ZBus)
}

/// Localized error text.
pub fn message(e: &SevpnError) -> String {
    e.localized()
}

pub async fn list() -> Result<Vec<ConnectionSummary>, String> {
    async {
        let text = proxy().await?.list_connections().await?;
        Ok::<_, SevpnError>(serde_json::from_str(&text).unwrap_or_default())
    }
    .await
    .map_err(|e| message(&e))
}

pub async fn status(name: String) -> Result<Status, String> {
    async {
        let text = proxy().await?.get_status(&name).await?;
        Ok::<_, SevpnError>(serde_json::from_str(&text).unwrap_or_default())
    }
    .await
    .map_err(|e| message(&e))
}

/// Run a call and turn the error into a message.
pub async fn call<T, F, Fut>(f: F) -> Result<T, String>
where
    F: FnOnce(Manager1Proxy<'static>) -> Fut,
    Fut: std::future::Future<Output = Result<T, SevpnError>>,
{
    match proxy().await {
        Ok(p) => f(p).await.map_err(|e| message(&e)),
        Err(e) => Err(message(&e)),
    }
}
