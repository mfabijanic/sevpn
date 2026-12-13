//! D-Bus interface `net.sevpn.Manager1` with polkit authorization.

use std::collections::HashMap;
use std::sync::Arc;

use sevpn_core::api::{ErrorCode, SevpnError};
use sevpn_core::{ACTION_CONFIGURE, ACTION_CONNECT};
use tracing::info;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, interface};
use zbus_polkit::policykit1::{AuthorityProxy, CheckAuthorizationFlags, Subject};

use crate::manager::Manager;

pub struct Service {
    pub manager: Arc<Manager>,
    /// Skip polkit (development: `--no-polkit`).
    pub no_polkit: bool,
}

fn json<T: serde::Serialize>(v: &T) -> Result<String, SevpnError> {
    serde_json::to_string(v).map_err(|e| SevpnError::new(ErrorCode::Failed, e.to_string()))
}

impl Service {
    async fn authorize(&self, conn: &Connection, header: &Header<'_>, action: &str) -> Result<(), SevpnError> {
        if self.no_polkit {
            return Ok(());
        }
        let sender = header
            .sender()
            .ok_or_else(|| SevpnError::new(ErrorCode::NotAuthorized, action))?;

        // root may do everything.
        let dbus = zbus::fdo::DBusProxy::new(conn).await?;
        if dbus
            .get_connection_unix_user(sender.clone().into())
            .await
            .map(|uid| uid == 0)
            .unwrap_or(false)
        {
            return Ok(());
        }

        let subject = Subject::new_for_message_header(header)
            .map_err(|e| SevpnError::new(ErrorCode::NotAuthorized, e.to_string()))?;
        let authority = AuthorityProxy::new(conn).await?;
        let result = authority
            .check_authorization(
                &subject,
                action,
                &HashMap::new(),
                CheckAuthorizationFlags::ALLOW_USER_INTERACTION,
                "",
            )
            .await?;
        if result.is_authorized {
            Ok(())
        } else {
            Err(SevpnError::new(ErrorCode::NotAuthorized, action))
        }
    }

    /// After a change to the connection list: tell clients, if it succeeded.
    async fn list_changed<T>(&self, result: &Result<T, SevpnError>) {
        if result.is_ok() {
            self.manager.connections_changed().await;
        }
    }
}

#[interface(name = "net.sevpn.Manager1")]
impl Service {
    async fn list_connections(&self) -> Result<String, SevpnError> {
        json(&self.manager.list())
    }

    async fn get_connection(
        &self,
        name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, SevpnError> {
        self.authorize(conn, &header, ACTION_CONNECT).await?;
        self.manager.load_text(name)
    }

    async fn save_connection(
        &self,
        name: &str,
        toml: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), SevpnError> {
        self.authorize(conn, &header, ACTION_CONFIGURE).await?;
        let result = self.manager.save_text(name, toml);
        self.list_changed(&result).await;
        result
    }

    async fn delete_connection(
        &self,
        name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), SevpnError> {
        self.authorize(conn, &header, ACTION_CONFIGURE).await?;
        let result = self.manager.delete(name).await;
        self.list_changed(&result).await;
        result
    }

    async fn import_vpn_file(
        &self,
        name: &str,
        contents: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, SevpnError> {
        self.authorize(conn, &header, ACTION_CONFIGURE).await?;
        let result = self.manager.import_vpn(name, contents).await;
        self.list_changed(&result).await;
        result
    }

    async fn import_legacy(
        &self,
        name: &str,
        contents: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, SevpnError> {
        self.authorize(conn, &header, ACTION_CONFIGURE).await?;
        let result = self.manager.import_legacy(name, contents);
        self.list_changed(&result).await;
        result
    }

    async fn export_vpn_file(
        &self,
        name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, SevpnError> {
        self.authorize(conn, &header, ACTION_CONFIGURE).await?;
        self.manager.export_vpn(name).await
    }

    async fn set_password(
        &self,
        name: &str,
        password: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), SevpnError> {
        self.authorize(conn, &header, ACTION_CONFIGURE).await?;
        self.manager.set_password(name, password).await
    }

    async fn connect(
        &self,
        name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), SevpnError> {
        self.authorize(conn, &header, ACTION_CONNECT).await?;
        info!("Connect {name} requested by {:?}", header.sender().map(|s| s.to_string()));
        self.manager.connect(name).await
    }

    async fn disconnect(
        &self,
        name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), SevpnError> {
        self.authorize(conn, &header, ACTION_CONNECT).await?;
        info!("Disconnect {name} requested by {:?}", header.sender().map(|s| s.to_string()));
        self.manager.disconnect(name).await
    }

    async fn set_bypass(
        &self,
        name: &str,
        enabled: bool,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), SevpnError> {
        // Not more than disconnecting, which the same users may do.
        self.authorize(conn, &header, ACTION_CONNECT).await?;
        info!(
            "Internet bypass {} for {name} requested by {:?}",
            if enabled { "on" } else { "off" },
            header.sender().map(|s| s.to_string())
        );
        self.manager.set_bypass(name, enabled).await
    }

    async fn get_status(&self, name: &str) -> Result<String, SevpnError> {
        json(&self.manager.status(name).await?)
    }

    async fn get_log(
        &self,
        name: &str,
        lines: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, SevpnError> {
        self.authorize(conn, &header, ACTION_CONNECT).await?;
        self.manager.log(name, lines).await
    }

    async fn diagnose(
        &self,
        name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, SevpnError> {
        self.authorize(conn, &header, ACTION_CONNECT).await?;
        self.manager.diagnose(name).await
    }

    /// A connection was saved, deleted or imported: clients read the list again.
    #[zbus(signal)]
    pub async fn connections_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    pub async fn state_changed(
        emitter: &SignalEmitter<'_>,
        name: &str,
        state: &str,
        error_code: &str,
        error_param: &str,
    ) -> zbus::Result<()>;

    #[zbus(property)]
    async fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }
}
